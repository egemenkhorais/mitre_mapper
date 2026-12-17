from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import fakeredis
import pytest
from scapy.all import IP, UDP, Raw, wrpcap  # type: ignore

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.event_bus import STREAM_PENDING_VALIDATION, RedisStreamBus
from core.redis_correlator import RedisCorrelator
from workers.conn_ml_worker import ConnMlWorker
from workers.http_payload_worker import HttpPayloadWorker
from workers.zeek_shipper import LOCAL_SERVER_IP, normalize_zeek_record

ZEEK_BIN = shutil.which("zeek") or "/opt/homebrew/bin/zeek"


def test_normalize_zeek_record():
    base = {"id.orig_h": "127.0.0.1", "id.resp_h": "127.0.0.1", "id.resp_p": 8765}
    assert normalize_zeek_record({**base, "id.orig_p": 52000}) is None
    assert normalize_zeek_record({**base, "id.orig_p": 50000, "id.resp_p": 6379}) is None
    out = normalize_zeek_record({**base, "id.orig_p": 44100})
    assert out["id.orig_h"] == "185.220.101.46" and out["id.resp_h"] == LOCAL_SERVER_IP
    out = normalize_zeek_record({**base, "id.orig_p": 49550, "id.resp_p": 5354})
    assert out["id.orig_h"] == "185.234.217.91"
    ext = {"id.orig_h": "10.0.0.5", "id.resp_h": "8.8.8.8", "id.orig_p": 44100, "id.resp_p": 53}
    assert normalize_zeek_record(ext) == ext


def _worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import core.action_agent as aa

    d = tmp_path / "alerts"
    monkeypatch.setattr(aa, "ALERTS_DIR", d)
    monkeypatch.setattr(aa, "ACTIONS_LEDGER_FILE", d / "actions_ledger.json")
    client = fakeredis.FakeRedis(decode_responses=True)
    bus = RedisStreamBus(client=client)
    corr = RedisCorrelator(client, alerts_dir=d, dedup_ttl_seconds=30)
    return HttpPayloadWorker(bus, corr)


def _http(uid, uri, status=200, method="GET", body=""):
    return {
        "ts": 1_700_000_000.0 + int(uid[1:]),
        "uid": uid,
        "id.orig_h": "103.145.13.88",
        "id.resp_h": "10.0.0.2",
        "id.orig_p": 45300,
        "id.resp_p": 8765,
        "method": method,
        "uri": uri,
        "host": "10.0.0.2",
        "user_agent": "python-http.client",
        "status_code": status,
        "post_body": body,
    }


def test_http_brute_force_detected_and_dashboard_polling_ignored(tmp_path, monkeypatch):
    w = _worker(tmp_path, monkeypatch)
    assert w.process_one(_http("C1", "/api/alerts?limit=500")) is None
    ids = [
        w.process_one(_http(f"C{i}", "/api/login", 401, "POST", f"username=admin&password=p{i}"))
        for i in range(2, 7)
    ]
    ids = [i for i in ids if i]
    assert ids, "brute force should alert"
    data = json.loads((tmp_path / "alerts" / f"{ids[0]}.json").read_text())
    assert data["label"] == "Brute_Force"


def test_zeek_parses_dns_on_port_5354(tmp_path):
    if not Path(ZEEK_BIN).exists():
        pytest.skip("Zeek not installed")
    import struct

    qname = b"".join(bytes([len(p)]) + p.encode() for p in "x7q9m2k4v8p1w3z6r5.biz".split(".")) + b"\x00"
    dns = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack(">HH", 1, 1)
    pkt = IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=49600, dport=5354) / Raw(dns)
    pcap = tmp_path / "dns.pcap"
    wrpcap(str(pcap), [pkt])
    r = subprocess.run(
        [ZEEK_BIN, "-C", "-r", str(pcap), str(BASE_DIR / "zeek" / "local.zeek")],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stderr
    rows = [json.loads(l) for l in (tmp_path / "dns.log").read_text().splitlines() if l.strip()]
    assert any(row.get("query") == "x7q9m2k4v8p1w3z6r5.biz" for row in rows)


def _conn_worker(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[ConnMlWorker, HttpPayloadWorker]:
    import core.action_agent as aa

    d = tmp_path / "alerts"
    monkeypatch.setattr(aa, "ALERTS_DIR", d)
    monkeypatch.setattr(aa, "ACTIONS_LEDGER_FILE", d / "actions_ledger.json")
    client = fakeredis.FakeRedis(decode_responses=True)
    bus = RedisStreamBus(client=client)
    corr = RedisCorrelator(client, alerts_dir=d, dedup_ttl_seconds=30)
    return ConnMlWorker(bus, corr), HttpPayloadWorker(bus, corr)


def test_outbound_routine_tls_whatsapp_suppressed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cw, _ = _conn_worker(tmp_path, monkeypatch)
    tls_rec = {
        "ts": 1796633090.36,
        "uid": "CKSJeF0Gmvsj",
        "id.orig_h": "192.168.0.32",
        "id.resp_h": "17.248.209.54",
        "id.orig_p": 63346,
        "id.resp_p": 443,
        "proto": "tcp",
        "service": "ssl",
        "duration": 60.3481,
        "orig_bytes": 4544,
        "resp_bytes": 7890,
        "conn_state": "SF",
        "missed_bytes": 0,
        "history": "ShADaTdtfFR",
        "orig_pkts": 21,
        "orig_ip_bytes": 7084,
        "resp_pkts": 24,
        "resp_ip_bytes": 9182,
    }
    whatsapp_rec = {
        "ts": 1796633143.68,
        "uid": "C04oqC2XVfIq",
        "id.orig_h": "192.168.0.32",
        "id.resp_h": "57.144.249.33",
        "id.orig_p": 63356,
        "id.resp_p": 5222,
        "proto": "tcp",
        "service": "-",
        "duration": 0.8145,
        "orig_bytes": 2178,
        "resp_bytes": 1663,
        "conn_state": "SF",
        "missed_bytes": 0,
        "history": "ShADaTdtfF",
        "orig_pkts": 18,
        "orig_ip_bytes": 4506,
        "resp_pkts": 19,
        "resp_ip_bytes": 2671,
    }
    assert cw.process_one(tls_rec) is None
    assert cw.process_one(whatsapp_rec) is None

    # Public-to-private inbound attack flow must NOT be suppressed by the outbound guard
    inbound_attack = {
        "ts": 1796633090.36,
        "uid": "CInbound001",
        "id.orig_h": "185.220.101.46",
        "id.resp_h": "192.168.0.32",
        "id.orig_p": 63346,
        "id.resp_p": 443,
        "proto": "udp",
        "service": "-",
        "duration": 0.12,
        "orig_bytes": 19200,
        "resp_bytes": 0,
        "conn_state": "S0",
        "missed_bytes": 0,
        "history": "D",
        "orig_pkts": 300,
        "orig_ip_bytes": 27600,
        "resp_pkts": 0,
        "resp_ip_bytes": 0,
    }
    assert cw.process_one(inbound_attack) is not None


def test_port_scan_behavior_alert_has_reconnaissance_label(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cw, _ = _conn_worker(tmp_path, monkeypatch)
    emitted = []
    for idx, dport in enumerate([21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 5432, 6379, 8080, 9200]):
        res = cw.process_one(
            {
                "ts": 1_700_000_000.0 + idx * 0.02,
                "uid": f"Cps{idx:03d}",
                "id.orig_h": "162.142.125.10",
                "id.orig_p": 45800 + idx,
                "id.resp_h": "192.168.0.32",
                "id.resp_p": dport,
                "proto": "tcp",
                "service": "-",
                "duration": 0.0,
                "orig_bytes": 0,
                "resp_bytes": 0,
                "conn_state": "REJ",
                "missed_bytes": 0,
                "history": "Sr",
                "orig_pkts": 1,
                "orig_ip_bytes": 64,
                "resp_pkts": 1,
                "resp_ip_bytes": 40,
            }
        )
        if res:
            emitted.append(res)
    assert len(emitted) == 1
    data = json.loads((tmp_path / "alerts" / f"{emitted[0]}.json").read_text(encoding="utf-8"))
    assert data["decision"] == "BEHAVIOR_ALERT"
    assert data["label"] == "Reconnaissance"
    assert data["confidence"] >= 0.85


def test_http_alert_suppresses_duplicate_conn_alert_same_source(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cw, hw = _conn_worker(tmp_path, monkeypatch)
    for i in range(1, 5):
        hw.process_one(_http(f"C{i}", "/api/login", 401, "POST", f"username=admin&password=p{i}"))

    # Same attacker/target on HTTP port with a different uid must not produce a redundant conn alert
    conn_echo = {
        "ts": 1_700_000_010.0,
        "uid": "CconnEcho99",
        "id.orig_h": "103.145.13.88",
        "id.resp_h": "10.0.0.2",
        "id.orig_p": 45309,
        "id.resp_p": 8765,
        "proto": "tcp",
        "service": "http",
        "duration": 0.002,
        "orig_bytes": 180,
        "resp_bytes": 90,
        "conn_state": "SF",
        "missed_bytes": 0,
        "history": "ShADadFf",
        "orig_pkts": 4,
        "orig_ip_bytes": 388,
        "resp_pkts": 3,
        "resp_ip_bytes": 246,
    }
    assert cw.process_one(conn_echo) is None


def test_llm_queue_pending_count_tracks_enqueue_and_ack():
    bus = RedisStreamBus(client=fakeredis.FakeRedis(decode_responses=True))
    bus.ensure_group(STREAM_PENDING_VALIDATION, "cg:llm")
    assert bus.pending_count(STREAM_PENDING_VALIDATION, "cg:llm") == 0

    for i in range(3):
        bus.publish(STREAM_PENDING_VALIDATION, {"alert_id": f"A{i}"})
    assert bus.pending_count(STREAM_PENDING_VALIDATION, "cg:llm") == 3

    msgs = bus.read_group(STREAM_PENDING_VALIDATION, "cg:llm", "c1", count=1, block_ms=10)
    assert len(msgs) == 1
    assert bus.pending_count(STREAM_PENDING_VALIDATION, "cg:llm") == 3
    bus.ack(STREAM_PENDING_VALIDATION, "cg:llm", msgs[0][0])
    assert bus.pending_count(STREAM_PENDING_VALIDATION, "cg:llm") == 2

    rest = bus.read_group(STREAM_PENDING_VALIDATION, "cg:llm", "c1", count=5, block_ms=10)
    assert len(rest) == 2
    bus.ack(STREAM_PENDING_VALIDATION, "cg:llm", *(m[0] for m in rest))
    assert bus.pending_count(STREAM_PENDING_VALIDATION, "cg:llm") == 0
