"""Tests for Section 5.5 Dynamic Low-Interaction Honeypot Worker."""

from __future__ import annotations

import asyncio
import json
import socket
import sys
from pathlib import Path

import fakeredis
import pytest

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import core.action_agent as action_agent
from core.action_agent import run_action_agent
from core.event_bus import STREAM_PENDING_VALIDATION, STREAM_ZEEK_HONEYPOT, RedisStreamBus
from core.redis_correlator import RedisCorrelator
from core.threat_validator import context_from_alert, validate_threat
from workers.honeypot_worker import DynamicHoneypotWorker


def _make_worker(tmp_path: Path, **kwargs):
    fc = fakeredis.FakeRedis(decode_responses=True)
    bus = RedisStreamBus(client=fc)
    corr = RedisCorrelator(fc, alerts_dir=tmp_path / "alerts", dedup_ttl_seconds=30)
    worker = DynamicHoneypotWorker(bus, corr, **kwargs)
    return fc, bus, corr, worker


def _pick_free_ports(n: int = 4) -> list[int]:
    ports: list[int] = []
    sockets: list[socket.socket] = []
    try:
        for _ in range(n):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            ports.append(s.getsockname()[1])
            sockets.append(s)
    finally:
        for s in sockets:
            s.close()
    return ports


def test_honeypot_safe_defaults_and_decoys(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    alerts_tmp = tmp_path / "alerts"
    monkeypatch.setattr(action_agent, "ALERTS_DIR", alerts_tmp)
    monkeypatch.setattr(action_agent, "ACTIONS_LEDGER_FILE", alerts_tmp / "actions_ledger.json")
    monkeypatch.setattr(action_agent, "WAF_RULES_FILE", alerts_tmp / "waf_rules.json")
    monkeypatch.setattr(action_agent, "BLOCKED_IPS_FILE", alerts_tmp / "blocked_ips.json")
    monkeypatch.setattr(action_agent, "RATE_LIMITS_FILE", alerts_tmp / "rate_limits.json")
    monkeypatch.setattr(action_agent, "INCIDENTS_FILE", alerts_tmp / "incidents.json")

    fc, bus, _, worker = _make_worker(tmp_path, port_pool=(0, 0, 0, 0), active_count=4, socket_timeout=1.5)
    assert worker.bind_host == "127.0.0.1"

    async def _exercise():
        listeners = await worker.rotate_once()
        assert len(listeners) == 4
        by_profile = {prof: port for port, prof in listeners}
        assert set(by_profile.keys()) == {"ssh", "http_admin", "redis", "mysql"}

        try:
            # 1) SSH decoy (banner first + credentials probe)
            r, w = await asyncio.open_connection("127.0.0.1", by_profile["ssh"])
            banner = await r.read(128)
            assert banner.startswith(b"SSH-2.0-OpenSSH")
            w.write(b"SSH-2.0-Hydra root\r\n")
            await w.drain()
            await asyncio.sleep(0.05)
            w.close()
            await w.wait_closed()

            # 2) HTTP admin decoy (sends exploit + >2KB truncation check)
            r2, w2 = await asyncio.open_connection("127.0.0.1", by_profile["http_admin"])
            oversized = b"POST /admin HTTP/1.1\r\nHost: x\r\n\r\n" + (b"A" * 2500)
            w2.write(oversized)
            await w2.drain()
            reply2 = await r2.read(512)
            assert b"401 Unauthorized" in reply2
            w2.close()
            await w2.wait_closed()

            # 3) Redis decoy
            r3, w3 = await asyncio.open_connection("127.0.0.1", by_profile["redis"])
            w3.write(b"AUTH secret123\r\n")
            await w3.drain()
            reply3 = await r3.read(128)
            assert b"-NOAUTH" in reply3
            w3.close()
            await w3.wait_closed()

            # 4) MySQL decoy
            r4, w4 = await asyncio.open_connection("127.0.0.1", by_profile["mysql"])
            mysql_greet = await r4.read(128)
            assert b"mysql_native_password" in mysql_greet
            w4.write(b"\x01\x00\x00\x01root")
            await w4.drain()
            await asyncio.sleep(0.05)
            w4.close()
            await w4.wait_closed()
        finally:
            await asyncio.sleep(0.05)
            await worker.close_all()

    asyncio.run(_exercise())

    assert fc.xlen(STREAM_ZEEK_HONEYPOT) == 4
    assert fc.xlen(STREAM_PENDING_VALIDATION) == 4
    alert_files = sorted(alerts_tmp.glob("ALERT_Honeypot_Tripwire_*.json"))
    assert len(alert_files) == 4

    for af in alert_files:
        data = json.loads(af.read_text(encoding="utf-8"))
        assert data["label"] == "Honeypot_Tripwire"
        assert data["protocol_evidence"]["log"] == "honeypot"
        assert data["protocol_evidence"]["bytes_received"] <= 2048
        val = validate_threat(context_from_alert(data))
        assert val["verdict"] == "Malicious"
        assert val["reason"] == "behavioral_fast_path"
        data["threat_validation"] = val
        act = run_action_agent(data)
        assert act["status"] == "completed"


def test_honeypot_port_rotation_and_rate_limit(tmp_path: Path):
    free_ports = _pick_free_ports(4)
    fc, _, _, worker = _make_worker(
        tmp_path,
        port_pool=free_ports,
        active_count=2,
        per_ip_rate_limit=2,
        socket_timeout=0.5,
    )

    async def _rotate_check():
        first = await worker.rotate_once()
        first_ports = {p for p, _ in first}
        assert len(first_ports) == 2

        second = await worker.rotate_once()
        second_ports = {p for p, _ in second}
        assert len(second_ports) == 2
        assert first_ports.isdisjoint(second_ports)

        # Old ports must refuse new connections after rotation
        old_p = next(iter(first_ports))
        with pytest.raises(OSError):
            await asyncio.open_connection("127.0.0.1", old_p)

        # Trigger per-IP rate limit (2 allowed, 3rd dropped immediately)
        target_port = next(iter(second_ports))
        for _ in range(3):
            r, w = await asyncio.open_connection("127.0.0.1", target_port)
            try:
                w.write(b"HELLO\r\n")
                await w.drain()
                await asyncio.sleep(0.03)
                w.close()
                await w.wait_closed()
            except (ConnectionResetError, BrokenPipeError):
                pass
        await asyncio.sleep(0.05)
        await worker.close_all()

    asyncio.run(_rotate_check())
    assert fc.xlen(STREAM_ZEEK_HONEYPOT) == 2
