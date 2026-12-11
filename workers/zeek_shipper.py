"""
workers/zeek_shipper.py
=======================
Tails Zeek JSON logs (`conn.log`, `http.log`, `dns.log`) with rotation safety
and publishes events into Redis Streams (`zeek:conn`, `zeek:http`, `zeek:dns`).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.event_bus import (
    STREAM_ZEEK_CONN,
    STREAM_ZEEK_DNS,
    STREAM_ZEEK_HTTP,
    STREAM_ZEEK_PROTO,
    STREAM_ZEEK_SSL,
    EventBus,
    create_event_bus,
)

SIMULATED_PORT_MIN = 44000
SIMULATED_PORT_MAX = 51600
SIMULATED_ATTACKER_RANGES = (
    (44000, 44300, "185.220.101.46"),
    (44300, 44600, "45.155.205.233"),
    (44600, 44900, "91.240.118.172"),
    (44900, 45200, "193.32.162.159"),
    (45200, 45500, "103.145.13.88"),
    (45500, 45750, "194.26.29.114"),
    (45750, 46000, "162.142.125.10"),
    (46000, 46300, "77.91.124.55"),
    (46300, 46600, "94.156.177.21"),
    (46600, 46900, "178.128.90.44"),
    (46900, 47200, "45.142.212.100"),
    (47200, 47500, "141.98.11.77"),
    (47500, 47800, "91.132.147.205"),
    (47800, 48000, "198.98.57.12"),
    (48000, 48300, "195.54.160.149"),
    (48300, 48600, "185.156.73.54"),
    (48600, 48900, "45.95.147.226"),
    (48900, 49200, "89.248.165.184"),
    (49200, 49500, "109.206.240.15"),
    (49500, 49800, "185.234.217.91"),
    (49800, 50100, "91.215.85.140"),
    (50100, 50400, "185.191.171.12"),
    (50400, 50700, "45.134.26.189"),
    (50700, 51000, "91.241.19.84"),
    (51000, 51300, "194.169.175.41"),
    (51300, 51600, "185.129.62.203"),
)
_LOOPBACK = ("127.0.0.1", "::1")
_IGNORED_PORTS = (6379, 11434)


def _detect_local_server_ip() -> str:
    import socket

    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    return "192.168.1.10"


LOCAL_SERVER_IP = _detect_local_server_ip()


def _attacker_ip_for_port(port: int) -> str:
    for lo, hi, ip in SIMULATED_ATTACKER_RANGES:
        if lo <= port < hi:
            return ip
    return SIMULATED_ATTACKER_RANGES[0][2]


def _to_int(v: Any) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def normalize_zeek_record(record: dict[str, Any]) -> dict[str, Any] | None:
    """Drop self-traffic and map loopback simulated ports to external attacker IPs."""
    orig_h = str(record.get("id.orig_h") or "")
    resp_h = str(record.get("id.resp_h") or "")
    orig_p = _to_int(record.get("id.orig_p"))
    resp_p = _to_int(record.get("id.resp_p"))
    if orig_p in _IGNORED_PORTS or resp_p in _IGNORED_PORTS:
        return None
    if orig_h in _LOOPBACK or resp_h in _LOOPBACK:
        out = dict(record)
        if SIMULATED_PORT_MIN <= orig_p < SIMULATED_PORT_MAX:
            out["id.orig_h"] = _attacker_ip_for_port(orig_p)
            out["id.resp_h"] = LOCAL_SERVER_IP
            return out
        if SIMULATED_PORT_MIN <= resp_p < SIMULATED_PORT_MAX:
            out["id.orig_h"] = LOCAL_SERVER_IP
            out["id.resp_h"] = _attacker_ip_for_port(resp_p)
            return out
        return None
    return dict(record)


LOG_STREAM_MAP: dict[str, str] = {
    "conn.log": STREAM_ZEEK_CONN,
    "http.log": STREAM_ZEEK_HTTP,
    "dns.log": STREAM_ZEEK_DNS,
    "ssl.log": STREAM_ZEEK_SSL,
    "ssh.log": STREAM_ZEEK_PROTO,
    "smb_mapping.log": STREAM_ZEEK_PROTO,
    "smb_files.log": STREAM_ZEEK_PROTO,
    "kerberos.log": STREAM_ZEEK_PROTO,
    "rdp.log": STREAM_ZEEK_PROTO,
    "arp.log": STREAM_ZEEK_PROTO,
}


_SHIP_BATCH_SIZE = 128


def ship_directory_once(log_dir: Path | str, bus: EventBus) -> dict[str, int]:
    """Read complete Zeek JSON logs from a directory once (for replay / tests)."""
    log_path = Path(log_dir)
    counts: dict[str, int] = {k: 0 for k in LOG_STREAM_MAP}

    for filename, stream_name in LOG_STREAM_MAP.items():
        fp_path = log_path / filename
        if not fp_path.is_file():
            continue
        batch: list[dict[str, Any]] = []
        with fp_path.open("r", encoding="utf-8", errors="ignore") as fp:
            for line in fp:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    continue
                record = normalize_zeek_record(record)
                if record is None:
                    continue
                if stream_name == STREAM_ZEEK_PROTO:
                    record["_proto_log"] = filename.removesuffix(".log")
                batch.append(record)
                counts[filename] += 1
                if len(batch) >= _SHIP_BATCH_SIZE:
                    bus.publish_batch(stream_name, batch)
                    batch.clear()
        if batch:
            bus.publish_batch(stream_name, batch)
    return counts


class _RotatingJsonTailer:
    """Inode-aware non-blocking file tailer for Zeek JSON log files."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.inode: int | None = None
        self.offset: int = 0
        self._buf: str = ""

    def read_new_records(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        try:
            st = self.path.stat()
        except OSError:
            return []

        if self.inode != st.st_ino or st.st_size < self.offset:
            self.inode = st.st_ino
            self.offset = 0
            self._buf = ""

        if st.st_size == self.offset:
            return []

        records: list[dict[str, Any]] = []
        try:
            with self.path.open("r", encoding="utf-8", errors="ignore") as fp:
                fp.seek(self.offset)
                chunk = fp.read()
                self.offset = fp.tell()
        except OSError:
            return []

        if not chunk:
            return []

        self._buf += chunk
        lines = self._buf.splitlines(keepends=True)
        if lines and not lines[-1].endswith(("\n", "\r")):
            self._buf = lines.pop()
        else:
            self._buf = ""

        for raw in lines:
            s = raw.strip()
            if not s or s.startswith("#"):
                continue
            try:
                obj = json.loads(s)
                if isinstance(obj, dict):
                    records.append(obj)
            except json.JSONDecodeError:
                continue
        return records


def tail_zeek_logs(
    log_dir: Path | str,
    bus: EventBus,
    stop_event: threading.Event | None = None,
    poll_interval: float = 0.2,
    from_beginning: bool = True,
) -> None:
    """Continuously tail Zeek JSON logs into the configured EventBus."""
    base = Path(log_dir)
    base.mkdir(parents=True, exist_ok=True)
    tailers = {name: _RotatingJsonTailer(base / name) for name in LOG_STREAM_MAP}

    if not from_beginning:
        for t in tailers.values():
            if t.path.is_file():
                try:
                    st = t.path.stat()
                    t.inode = st.st_ino
                    t.offset = st.st_size
                except OSError:
                    pass

    stop = stop_event or threading.Event()
    while not stop.is_set():
        sent_any = False
        for filename, tailer in tailers.items():
            stream_name = LOG_STREAM_MAP[filename]
            recs = tailer.read_new_records()
            batch: list[dict[str, Any]] = []
            for rec in recs:
                rec = normalize_zeek_record(rec)
                if rec is None:
                    continue
                if stream_name == STREAM_ZEEK_PROTO:
                    rec["_proto_log"] = filename.removesuffix(".log")
                batch.append(rec)
                if len(batch) >= _SHIP_BATCH_SIZE:
                    bus.publish_batch(stream_name, batch)
                    batch.clear()
                    sent_any = True
            if batch:
                bus.publish_batch(stream_name, batch)
                sent_any = True
        if not sent_any:
            stop.wait(poll_interval)


def spawn_zeek_capture(
    interface: str,
    log_dir: Path | str | None = None,
    clean_existing: bool = True,
) -> tuple[subprocess.Popen[Any], Path]:
    """Start a live Zeek process logging JSON + HTTP POST bodies into log_dir."""
    if not isinstance(interface, str) or interface.startswith("-") or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,32}", interface):
        raise ValueError(f"Invalid capture interface: {interface!r}")
    zeek_bin = shutil.which("zeek") or "/opt/homebrew/bin/zeek"
    if not Path(zeek_bin).exists():
        raise FileNotFoundError(f"Zeek binary not found: {zeek_bin}")

    out_dir = Path(log_dir) if log_dir else (BASE_DIR / "logs" / "zeek_live")
    out_dir.mkdir(parents=True, exist_ok=True)
    local_zeek = BASE_DIR / "zeek" / "local.zeek"
    if clean_existing:
        for stale in out_dir.glob("*.log"):
            try:
                stale.unlink()
            except OSError:
                pass

    proc = subprocess.Popen(
        [zeek_bin, "-C", "-i", interface, "-f", "not port 6379 and not port 11434", str(local_zeek)],
        cwd=str(out_dir),
    )
    return proc, out_dir


def main() -> None:
    parser = argparse.ArgumentParser(description="Ship Zeek JSON logs into Redis Streams")
    parser.add_argument("--log-dir", default=str(BASE_DIR / "logs" / "zeek_live"), help="Directory containing Zeek JSON logs")
    parser.add_argument("--redis-url", default=os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0"))
    parser.add_argument("--once", action="store_true", help="Ship existing files once and exit")
    parser.add_argument("--spawn-zeek-interface", default=None, help="Optionally spawn zeek -C -i <iface> zeek/local.zeek")
    args = parser.parse_args()

    bus = create_event_bus(redis_url=args.redis_url)
    zeek_proc = None

    try:
        if args.spawn_zeek_interface:
            zeek_proc, log_dir = spawn_zeek_capture(args.spawn_zeek_interface, args.log_dir)
            print(f"[zeek_shipper] Spawned live Zeek on {args.spawn_zeek_interface} -> {log_dir}")
        else:
            log_dir = Path(args.log_dir)

        if args.once:
            counts = ship_directory_once(log_dir, bus)
            print(f"[zeek_shipper] Shipped once from {log_dir}: {counts}")
            return

        stop_event = threading.Event()
        print(f"[zeek_shipper] Tailing Zeek JSON logs in {log_dir} -> Redis Streams")
        tail_zeek_logs(log_dir, bus, stop_event=stop_event, from_beginning=True)
    except KeyboardInterrupt:
        print("\n[zeek_shipper] Stopping...")
    finally:
        if zeek_proc is not None and zeek_proc.poll() is None:
            zeek_proc.terminate()
            try:
                zeek_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                zeek_proc.kill()


if __name__ == "__main__":
    main()
