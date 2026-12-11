"""
services/security_guards.py
===========================
Abuse, cost-control ("Denial of Wallet"), and input-safety guards for the
public PCAP Web Demo:
  - Client IP extraction honoring Envoy/proxy `X-Forwarded-For`
  - Chunked streaming size enforcement (HTTP 413, zero full-file RAM buffering)
  - Magic-byte verification for `.pcap` / `.pcapng` (HTTP 400)
  - UUIDv4 `/tmp/mitre_<uuid4>.pcap` safe temp path lifecycle
  - Per-IP hourly + global daily rate limits (HTTP 429)
  - Cloudflare Turnstile & optional `DEMO_ACCESS_CODE` verification (HTTP 403)
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import threading
import time
import urllib.parse
import urllib.request
import uuid
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from fastapi import HTTPException, Request, UploadFile

VALID_PCAP_MAGICS: frozenset[bytes] = frozenset({
    b"\xd4\xc3\xb2\xa1",  # libpcap little-endian (us)
    b"\xa1\xb2\xc3\xd4",  # libpcap big-endian (us)
    b"\x4d\x3c\xb2\xa1",  # libpcap little-endian (ns)
    b"\xa1\xb2\x3c\x4d",  # libpcap big-endian (ns)
    b"\x0a\x0d\x0d\x0a",  # pcapng section header block
})
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
TMP_DIR = Path("/tmp")
_CHUNK_BYTES = 64 * 1024
_MAX_TRACKED_IPS = 10_000


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off")


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except ValueError:
        return default


def _env_float(name: str, default: float, minimum: float = 0.1) -> float:
    try:
        return max(minimum, float(os.getenv(name, str(default))))
    except ValueError:
        return default


def get_client_ip(request: Request) -> str:
    """
    Resolve client IP safely behind reverse proxies (e.g., Azure Container Apps Envoy).
    When TRUSTED_PROXY_HOPS > 0, selects the right-most untrusted hop appended by
    the proxy (`valid_ips[-trusted_hops]`), defeating client-spoofed left-most XFF entries.
    """
    trusted_hops = _env_int("TRUSTED_PROXY_HOPS", 1, minimum=0)
    if trusted_hops > 0:
        xff = str(request.headers.get("x-forwarded-for") or "").strip()
        if xff:
            valid_ips: list[str] = []
            for token in xff.split(","):
                cand = token.strip()
                if not cand:
                    continue
                try:
                    valid_ips.append(str(ipaddress.ip_address(cand)))
                except ValueError:
                    continue
            if valid_ips:
                return valid_ips[-trusted_hops] if len(valid_ips) >= trusted_hops else valid_ips[0]
    if request.client and request.client.host:
        return str(request.client.host)
    return "127.0.0.1"


def safe_unlink_temp_pcap(path: Path | str | None) -> None:
    """Safely remove `/tmp/mitre_*.pcap` temporary upload files."""
    if path is None:
        return
    p = Path(path)
    try:
        resolved = p.resolve()
    except OSError:
        resolved = p
    if resolved.name.startswith("mitre_") and resolved.parent == TMP_DIR.resolve():
        try:
            resolved.unlink(missing_ok=True)
        except OSError:
            pass


async def stream_validate_and_save_pcap(
    upload_file: UploadFile,
    max_size_mb: float | None = None,
) -> tuple[Path, int, bytes]:
    """
    Stream UploadFile in 64 KB chunks to `/tmp/mitre_<uuid4>.pcap`, validating
    magic bytes on chunk 1 and enforcing MAX_PCAP_SIZE_MB without buffering
    oversized uploads into RAM. Never touches user-supplied filename.
    """
    limit_mb = max_size_mb if max_size_mb is not None else _env_float("MAX_PCAP_SIZE_MB", 20.0, minimum=0.01)
    max_bytes = int(limit_mb * 1024 * 1024)
    temp_path = TMP_DIR / f"mitre_{uuid.uuid4().hex}.pcap"
    total_bytes = 0
    magic_header = b""

    try:
        fd = os.open(str(temp_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as out_fp:
            while True:
                chunk = await upload_file.read(_CHUNK_BYTES)
                if not chunk:
                    break
                if not magic_header:
                    head = chunk[:4]
                    if len(head) < 4 or head not in VALID_PCAP_MAGICS:
                        raise HTTPException(
                            status_code=400,
                            detail="Invalid file signature. Only .pcap and .pcapng files are accepted.",
                        )
                    magic_header = head

                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"PCAP exceeds maximum allowed size of {limit_mb:g} MB.",
                    )
                out_fp.write(chunk)

        if total_bytes < 24:
            raise HTTPException(status_code=400, detail="PCAP file is empty or truncated.")
        return temp_path, total_bytes, magic_header
    except Exception:
        safe_unlink_temp_pcap(temp_path)
        raise


class RateLimiter:
    """Thread-safe in-memory IP/hour + UTC global/day limiter (layer 1 cost control)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._pcap_ip_hits: dict[str, deque[float]] = defaultdict(deque)
        self._llm_ip_hits: dict[str, deque[float]] = defaultdict(deque)
        self._day_key: str = ""
        self._global_pcaps: int = 0
        self._global_llm: int = 0

    def reset(self) -> None:
        with self._lock:
            self._pcap_ip_hits.clear()
            self._llm_ip_hits.clear()
            self._day_key = ""
            self._global_pcaps = 0
            self._global_llm = 0

    def _rollover_day_locked(self) -> None:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if self._day_key != today:
            self._day_key = today
            self._global_pcaps = 0
            self._global_llm = 0

    @staticmethod
    def _prune_hour(q: deque[float], now: float) -> None:
        cutoff = now - 3600.0
        while q and q[0] < cutoff:
            q.popleft()

    @classmethod
    def _prune_map_locked(cls, buckets: dict[str, deque[float]], now: float) -> None:
        if len(buckets) < _MAX_TRACKED_IPS:
            return
        stale_keys: list[str] = []
        for ip, q in list(buckets.items()):
            cls._prune_hour(q, now)
            if not q:
                stale_keys.append(ip)
        for ip in stale_keys:
            del buckets[ip]
        while len(buckets) >= _MAX_TRACKED_IPS:
            oldest_ip = next(iter(buckets))
            del buckets[oldest_ip]

    def check_pcap_limit(self, client_ip: str) -> None:
        ip_cap = _env_int("RATE_LIMIT_IP_PER_HOUR", 3)
        global_cap = _env_int("RATE_LIMIT_GLOBAL_PCAPS_PER_DAY", 20)
        now = time.time()

        with self._lock:
            self._rollover_day_locked()
            self._prune_map_locked(self._pcap_ip_hits, now)
            q = self._pcap_ip_hits[client_ip]
            self._prune_hour(q, now)
            if len(q) >= ip_cap:
                raise HTTPException(
                    status_code=429,
                    detail=f"Hourly PCAP upload limit ({ip_cap}/hour) exceeded for this IP.",
                )
            if self._global_pcaps >= global_cap:
                raise HTTPException(
                    status_code=429,
                    detail=f"Daily global PCAP demo quota ({global_cap}/day) reached.",
                )
            q.append(now)
            self._global_pcaps += 1

    def check_llm_limit(self, client_ip: str) -> None:
        ip_cap = _env_int("RATE_LIMIT_IP_PER_HOUR", 3) * 2
        global_cap = _env_int("RATE_LIMIT_GLOBAL_LLM_PER_DAY", 40)
        now = time.time()

        with self._lock:
            self._rollover_day_locked()
            self._prune_map_locked(self._llm_ip_hits, now)
            q = self._llm_ip_hits[client_ip]
            self._prune_hour(q, now)
            if len(q) >= ip_cap:
                raise HTTPException(
                    status_code=429,
                    detail=f"Hourly AI analysis limit ({ip_cap}/hour) exceeded for this IP.",
                )
            if self._global_llm >= global_cap:
                raise HTTPException(
                    status_code=429,
                    detail=f"Daily global AI analysis quota ({global_cap}/day) reached.",
                )
            q.append(now)
            self._global_llm += 1


RATE_LIMITER = RateLimiter()


def verify_demo_access_code(provided_code: str | None) -> None:
    """Enforce optional DEMO_ACCESS_CODE using constant-time comparison."""
    expected = os.getenv("DEMO_ACCESS_CODE", "").strip()
    if not expected:
        return
    supplied = str(provided_code or "").strip()
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=403, detail="Invalid or missing demo access code.")


def verify_turnstile(
    token: str | None,
    client_ip: str,
    post_fn: Callable[[str, dict[str, str]], dict[str, Any]] | None = None,
) -> None:
    """Verify Cloudflare Turnstile token when TURNSTILE_ENABLED=true."""
    if not _env_bool("TURNSTILE_ENABLED", False):
        return

    secret = os.getenv("TURNSTILE_SECRET_KEY", "").strip()
    if not secret:
        raise HTTPException(status_code=503, detail="Turnstile verification is misconfigured.")

    tok = str(token or "").strip()
    if not tok:
        raise HTTPException(status_code=403, detail="Bot verification token (Turnstile) is required.")

    verify_url = "https://challenges.cloudflare.com/turnstile/v0/siteverify"
    form_data = {"secret": secret, "response": tok, "remoteip": client_ip}

    if post_fn is not None:
        result = post_fn(verify_url, form_data)
    else:
        encoded = urllib.parse.urlencode(form_data).encode("utf-8")
        req = urllib.request.Request(
            verify_url,
            data=encoded,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                result = json.loads(resp.read().decode("utf-8"))
        except Exception:
            raise HTTPException(status_code=502, detail="Bot verification service unreachable.")

    if not isinstance(result, dict) or not result.get("success"):
        raise HTTPException(status_code=403, detail="Bot verification (Turnstile) failed.")
