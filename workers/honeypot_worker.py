"""
workers/honeypot_worker.py
==========================
Section 5.5 Dynamic Low-Interaction Honeypot / Cyber Deception Worker.

Opens a small rotating set of low-interaction decoy listeners (fake SSH,
HTTP /admin, Redis, MySQL) using pure Python asyncio — zero shell or command
execution. Default bind is strictly `127.0.0.1` (opt-in `--enable-honeypot`).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import random
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Sequence

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.correlation_engine import correlate
from core.event_bus import (
    STREAM_PENDING_VALIDATION,
    STREAM_ZEEK_HONEYPOT,
    EventBus,
)
from core.redis_correlator import RedisCorrelator

DEFAULT_PORT_POOL: tuple[int, ...] = (
    2222, 2323, 3307, 5433, 5901, 6380,
    8081, 8088, 8444, 8889, 9201, 9443,
)

# Minimal fake MySQL 5.7 handshake greeting bytes (pure static bytes)
_MYSQL_GREETING = (
    b"\x4a\x00\x00\x00\x0a5.7.42-0ubuntu0.18.04.1\x00"
    b"\x01\x00\x00\x00"
    b"abcdefgh\x00\xff\xf7\x08\x02\x00\xff\x81\x15"
    b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    b"ijklmnopqrst\x00mysql_native_password\x00"
)

_HTTP_ADMIN_REPLY = (
    b"HTTP/1.1 401 Unauthorized\r\n"
    b"WWW-Authenticate: Basic realm=\"Internal Admin Portal\"\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n"
    b"Content-Length: 45\r\n"
    b"Connection: close\r\n\r\n"
    b"<html><body><h1>401 Unauthorized</h1></body></html>"
)

DECOY_PROFILES: dict[str, dict[str, Any]] = {
    "ssh": {
        "banner_first": True,
        "banner": b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
        "reply": b"Permission denied, please try again.\r\n",
    },
    "http_admin": {
        "banner_first": False,
        "banner": b"",
        "reply": _HTTP_ADMIN_REPLY,
    },
    "redis": {
        "banner_first": False,
        "banner": b"",
        "reply": b"-NOAUTH Authentication required.\r\n",
    },
    "mysql": {
        "banner_first": True,
        "banner": _MYSQL_GREETING,
        "reply": b"\x17\x00\x00\x02\xff\x15\x04#28000Access denied",
    },
}


def _safe_ascii_preview(raw: bytes, limit: int = 512) -> str:
    if not raw:
        return ""
    clipped = raw[:limit]
    return "".join(chr(b) if 32 <= b < 127 or b in (9, 10, 13) else "." for b in clipped)


def _select_mitre_id(profile: str, raw: bytes) -> str:
    if not raw:
        return "T1046"
    upper = raw.upper()
    if profile == "http_admin":
        if any(tok in upper for tok in (b"POST", b"SELECT", b"../", b"<SCRIPT", b"UNION", b"CMD=", b"${JNDI", b"__SCHEMA")):
            return "T1190"
        return "T1190" if len(raw) >= 16 else "T1046"
    if profile in ("ssh", "redis", "mysql"):
        return "T1110"
    return "T1046"


class DynamicHoneypotWorker:
    """Async low-interaction canary port server with periodic port rotation."""

    def __init__(
        self,
        bus: EventBus,
        correlator: RedisCorrelator,
        bind_host: str | None = None,
        port_pool: Sequence[int] | None = None,
        active_count: int = 3,
        rotation_interval_seconds: float | None = None,
        socket_timeout: float = 3.0,
        max_read_bytes: int = 2048,
        max_concurrent_connections: int = 32,
        per_ip_rate_limit: int = 20,
        on_interaction: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.bus = bus
        self.correlator = correlator
        self.bind_host = str(bind_host or os.getenv("HONEYPOT_BIND_HOST", "127.0.0.1")).strip() or "127.0.0.1"
        self.port_pool = tuple(port_pool) if port_pool is not None else DEFAULT_PORT_POOL
        self.active_count = max(1, min(int(active_count), max(1, len(self.port_pool))))
        env_rot = os.getenv("HONEYPOT_ROTATE_SECONDS")
        self.rotation_interval_seconds = float(
            rotation_interval_seconds if rotation_interval_seconds is not None else (env_rot or 1200.0)
        )
        self.socket_timeout = max(0.2, float(socket_timeout))
        self.max_read_bytes = max(128, min(4096, int(max_read_bytes)))
        self.max_concurrent_connections = max(1, int(max_concurrent_connections))
        self.per_ip_rate_limit = max(1, int(per_ip_rate_limit))
        self.on_interaction = on_interaction

        self._profile_names = tuple(DECOY_PROFILES.keys())
        self._servers: list[tuple[asyncio.AbstractServer, int, str]] = []
        self._active_conns = 0
        self._conn_lock = threading.Lock()
        self._ip_hits: dict[str, deque[float]] = defaultdict(deque)
        self._rate_lock = threading.Lock()
        self._rng = random.Random()
        self._rotation_idx = 0

    @property
    def active_listeners(self) -> list[tuple[int, str]]:
        """Return currently bound [(port, profile), ...] decoy listeners."""
        return [(port, profile) for _, port, profile in self._servers]

    def _allow_ip_connection(self, src_ip: str, now: float) -> bool:
        with self._rate_lock:
            q = self._ip_hits[src_ip]
            cutoff = now - 60.0
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= self.per_ip_rate_limit:
                return False
            q.append(now)
            return True

    def _acquire_slot(self) -> bool:
        with self._conn_lock:
            if self._active_conns >= self.max_concurrent_connections:
                return False
            self._active_conns += 1
            return True

    def _release_slot(self) -> None:
        with self._conn_lock:
            self._active_conns = max(0, self._active_conns - 1)

    def _record_interaction_sync(
        self,
        *,
        src_ip: str,
        src_port: int,
        dst_port: int,
        profile: str,
        raw: bytes,
    ) -> str | None:
        now = time.time()
        mitre_id = _select_mitre_id(profile, raw)
        preview = _safe_ascii_preview(raw, limit=512)
        payload_sha256 = hashlib.sha256(raw).hexdigest() if raw else ""
        uid = f"Choney_{dst_port}_{int(now * 1000) % 1000000}"

        event_rec = {
            "ts": datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "uid": uid,
            "id.orig_h": src_ip,
            "id.orig_p": src_port,
            "id.resp_h": self.bind_host,
            "id.resp_p": dst_port,
            "proto": "tcp",
            "service": f"honeypot_{profile}",
            "profile": profile,
            "bytes_received": len(raw),
            "payload_preview": preview,
            "payload_b64": base64.b64encode(raw[:512]).decode("ascii") if raw else "",
            "payload_sha256": payload_sha256,
            "mitre_hint": mitre_id,
        }
        self.bus.publish(STREAM_ZEEK_HONEYPOT, event_rec)
        if self.on_interaction is not None:
            try:
                self.on_interaction(event_rec)
            except Exception:
                pass

        if self.correlator.should_suppress_burst(src_ip, str(dst_port), f"honeypot:{profile}"):
            return None

        evidence = {
            "profile": profile,
            "decoy_port": dst_port,
            "bytes_received": len(raw),
            "payload_preview": preview[:256],
            "payload_sha256": payload_sha256,
        }
        behavioral_findings = [
            {
                "behavior": "honeypot_interaction",
                "score": 48,
                "confidence": 0.98,
                "mitre": mitre_id,
                "evidence": evidence,
            }
        ]
        corr_summary = correlate(
            {"label": "Honeypot_Tripwire", "confidence": 0.98},
            payload_result={"status": "analyzed", "score": 48, "findings": [f"honeypot_{profile}"]},
            behavioral_findings=behavioral_findings,
        )

        merged_rec = {
            "ts": now,
            "uid": uid,
            "id.orig_h": src_ip,
            "id.orig_p": src_port,
            "id.resp_h": self.bind_host,
            "id.resp_p": dst_port,
            "proto": "tcp",
            "service": f"honeypot_{profile}",
            "orig_pkts": 2 if raw else 1,
            "resp_pkts": 1,
            "orig_bytes": len(raw),
        }
        alert_id, _, _ = self.correlator.build_and_persist_alert(
            decision="ALERT",
            label="Honeypot_Tripwire",
            confidence=0.98,
            conn_or_record=merged_rec,
            correlation_summary=corr_summary,
            behavioral_findings=behavioral_findings,
            source_activity={"honeypot_profile": profile, "decoy_port": dst_port},
            protocol_evidence={"log": "honeypot", **evidence},
            retained_reason=f"dynamic_honeypot_{profile}",
        )
        self.correlator.mark_uid_alerted(uid, alert_id)
        self.bus.publish(STREAM_PENDING_VALIDATION, {"alert_id": alert_id})
        q_len = self.bus.pending_count(STREAM_PENDING_VALIDATION, "cg:llm")
        print(
            f"[HONEYPOT]   {src_ip}:{src_port} -> {self.bind_host}:{dst_port} ({profile}) "
            f"| bytes={len(raw)} | {mitre_id} | {alert_id} | llm_queue={q_len}",
            flush=True,
        )
        self.bus.notify_alert(
            {
                "alert_id": alert_id,
                "decision": "ALERT",
                "label": "Honeypot_Tripwire",
                "honeypot_profile": profile,
                "decoy_port": dst_port,
                "src_ip": src_ip,
                "dst_ip": self.bind_host,
                "status": "queued",
                "llm_queue": q_len,
            }
        )
        return alert_id

    async def _handle_client(
        self,
        profile: str,
        decoy_port: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if not self._acquire_slot():
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return

        peer = writer.get_extra_info("peername") or ("0.0.0.0", 0)
        src_ip = str(peer[0])
        src_port = int(peer[1]) if len(peer) > 1 else 0
        raw = b""
        spec = DECOY_PROFILES[profile]

        try:
            if not self._allow_ip_connection(src_ip, time.time()):
                return

            if spec["banner_first"] and spec["banner"]:
                writer.write(spec["banner"])
                await writer.drain()

            try:
                raw = await asyncio.wait_for(
                    reader.read(self.max_read_bytes),
                    timeout=self.socket_timeout,
                )
            except asyncio.TimeoutError:
                raw = b""

            if not spec["banner_first"] and spec["reply"]:
                writer.write(spec["reply"])
                await writer.drain()
            elif spec["banner_first"] and raw and spec["reply"]:
                writer.write(spec["reply"])
                await writer.drain()

            self._record_interaction_sync(
                src_ip=src_ip,
                src_port=src_port,
                dst_port=decoy_port,
                profile=profile,
                raw=raw[: self.max_read_bytes],
            )
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            self._release_slot()

    def _pick_ports(self) -> list[int]:
        if all(p == 0 for p in self.port_pool):
            return list(self.port_pool[: self.active_count])
        current_ports = {p for _, p, _ in self._servers}
        fresh = [p for p in self.port_pool if p not in current_ports]
        if len(fresh) >= self.active_count:
            return self._rng.sample(fresh, self.active_count)
        candidates = list(self.port_pool)
        self._rng.shuffle(candidates)
        return candidates[: self.active_count]

    async def rotate_once(self) -> list[tuple[int, str]]:
        """Open a fresh batch of decoy listeners, then close the previous set."""
        old_servers = list(self._servers)
        new_servers: list[tuple[asyncio.AbstractServer, int, str]] = []
        chosen_ports = self._pick_ports()

        for idx, req_port in enumerate(chosen_ports):
            profile = self._profile_names[(self._rotation_idx + idx) % len(self._profile_names)]

            def _make_cb(prof: str, srv_port_ref: list[int]):
                async def _cb(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
                    await self._handle_client(prof, srv_port_ref[0], r, w)
                return _cb

            port_holder = [int(req_port)]
            try:
                srv = await asyncio.start_server(
                    _make_cb(profile, port_holder),
                    host=self.bind_host,
                    port=int(req_port),
                    reuse_address=True,
                )
                sock = srv.sockets[0] if srv.sockets else None
                bound_port = int(sock.getsockname()[1]) if sock is not None else int(req_port)
                port_holder[0] = bound_port
                new_servers.append((srv, bound_port, profile))
            except OSError:
                continue

        self._rotation_idx = (self._rotation_idx + max(1, len(new_servers))) % len(self._profile_names)
        self._servers = new_servers

        for old_srv, _, _ in old_servers:
            try:
                old_srv.close()
                await old_srv.wait_closed()
            except Exception:
                pass

        return self.active_listeners

    async def close_all(self) -> None:
        old = list(self._servers)
        self._servers = []
        for srv, _, _ in old:
            try:
                srv.close()
                await srv.wait_closed()
            except Exception:
                pass

    async def serve_async(self, stop_event: threading.Event | None = None) -> None:
        stop = stop_event or threading.Event()
        await self.rotate_once()
        active_desc = ", ".join(f"{prof}:{port}" for port, prof in self.active_listeners)
        print(f"[HONEYPOT]   Canary listeners active on {self.bind_host} [{active_desc}]", flush=True)
        last_rot = time.monotonic()
        try:
            while not stop.is_set():
                await asyncio.sleep(0.25)
                if (time.monotonic() - last_rot) >= self.rotation_interval_seconds:
                    await self.rotate_once()
                    active_desc = ", ".join(f"{prof}:{port}" for port, prof in self.active_listeners)
                    print(f"[HONEYPOT]   Rotated canary listeners on {self.bind_host} [{active_desc}]", flush=True)
                    last_rot = time.monotonic()
        finally:
            await self.close_all()

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        try:
            asyncio.run(self.serve_async(stop_event=stop_event))
        except Exception as exc:
            print(f"[honeypot_worker error] {exc!r}")
