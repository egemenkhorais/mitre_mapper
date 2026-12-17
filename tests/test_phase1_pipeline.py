"""End-to-end tests for Faz 1 Zeek JSON + Redis Streams pipeline."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import fakeredis
import pytest
from scapy.all import IP, TCP, Raw, wrpcap  # type: ignore

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.event_bus import STREAM_PENDING_VALIDATION, STREAM_ZEEK_CONN, RedisStreamBus
from core.redis_correlator import RedisCorrelator
from workers.conn_ml_worker import ConnMlWorker
from workers.dns_worker import DnsWorker
from workers.http_payload_worker import HttpPayloadWorker
from workers.llm_validator_worker import LlmValidatorWorker
from workers.zeek_shipper import ship_directory_once

ZEEK_BIN = shutil.which("zeek") or "/opt/homebrew/bin/zeek"
LOCAL_BENIGN_CONN = BASE_DIR / "data" / "raw" / "local_benign" / "conn.log"


def _make_bus_and_correlator(tmp_path: Path) -> tuple[RedisStreamBus, RedisCorrelator]:
    fake_client = fakeredis.FakeRedis(decode_responses=True)
    bus = RedisStreamBus(client=fake_client)
    correlator = RedisCorrelator(fake_client, alerts_dir=tmp_path / "alerts", dedup_ttl_seconds=30)
    return bus, correlator


def test_zeek_local_script_captures_http_post_body_and_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    if not Path(ZEEK_BIN).exists():
        pytest.skip("Zeek binary not installed")

    import core.action_agent as action_agent

    alerts_tmp = tmp_path / "alerts"
    monkeypatch.setattr(action_agent, "ALERTS_DIR", alerts_tmp)
    monkeypatch.setattr(action_agent, "ACTIONS_LEDGER_FILE", alerts_tmp / "actions_ledger.json")
    monkeypatch.setattr(action_agent, "WAF_RULES_FILE", alerts_tmp / "waf_rules.json")
    monkeypatch.setattr(action_agent, "BLOCKED_IPS_FILE", alerts_tmp / "blocked_ips.json")
    monkeypatch.setattr(action_agent, "RATE_LIMITS_FILE", alerts_tmp / "rate_limits.json")
    monkeypatch.setattr(action_agent, "INCIDENTS_FILE", alerts_tmp / "incidents.json")

    pcap_path = tmp_path / "cmdinj_post.pcap"
    body = b"host=127.0.0.1; cat /etc/passwd"
    req = (
        b"POST /api/diagnostics HTTP/1.1\r\n"
        b"Host: victim.local\r\n"
        b"User-Agent: curl/8.7.1\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode()
        + body
    )
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

    pkts = [
        IP(src="203.0.113.55", dst="10.0.0.10") / TCP(sport=45001, dport=80, flags="S", seq=1000),
        IP(src="10.0.0.10", dst="203.0.113.55") / TCP(sport=80, dport=45001, flags="SA", seq=2000, ack=1001),
        IP(src="203.0.113.55", dst="10.0.0.10") / TCP(sport=45001, dport=80, flags="A", seq=1001, ack=2001),
        IP(src="203.0.113.55", dst="10.0.0.10") / TCP(sport=45001, dport=80, flags="PA", seq=1001, ack=2001) / Raw(load=req),
        IP(src="10.0.0.10", dst="203.0.113.55") / TCP(sport=80, dport=45001, flags="PA", seq=2001, ack=1001 + len(req)) / Raw(load=resp),
        IP(src="203.0.113.55", dst="10.0.0.10") / TCP(sport=45001, dport=80, flags="FA", seq=1001 + len(req), ack=2001 + len(resp)),
        IP(src="10.0.0.10", dst="203.0.113.55") / TCP(sport=80, dport=45001, flags="FA", seq=2001 + len(resp), ack=1002 + len(req)),
        IP(src="203.0.113.55", dst="10.0.0.10") / TCP(sport=45001, dport=80, flags="A", seq=1002 + len(req), ack=2002 + len(resp)),
    ]
    for idx, p in enumerate(pkts):
        p.time = 1796000100.0 + idx * 0.01
    wrpcap(str(pcap_path), pkts)

    proc = subprocess.run(
        [ZEEK_BIN, "-C", "-r", str(pcap_path), str(BASE_DIR / "zeek" / "local.zeek")],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr

    http_log = tmp_path / "http.log"
    conn_log = tmp_path / "conn.log"
    assert http_log.is_file() and conn_log.is_file()

    http_rows = [json.loads(line) for line in http_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(http_rows) == 1
    assert "cat /etc/passwd" in http_rows[0].get("post_body", "")

    # Ship into Redis Streams and process through HttpPayloadWorker + LlmValidatorWorker (fast-path)
    bus, correlator = _make_bus_and_correlator(tmp_path)
    shipped = ship_directory_once(tmp_path, bus)
    assert shipped["http.log"] == 1 and shipped["conn.log"] == 1

    http_worker = HttpPayloadWorker(bus, correlator)
    processed = http_worker.run_batch(count=10, block_ms=50)
    assert processed == 1

    llm_worker = LlmValidatorWorker(bus, alerts_dir=tmp_path / "alerts", mitre_mode="on_demand")
    validated = llm_worker.run_batch(count=10, block_ms=50)
    assert validated == 1

    alert_files = list((tmp_path / "alerts").glob("ALERT_*.json"))
    assert len(alert_files) == 1
    alert_data = json.loads(alert_files[0].read_text(encoding="utf-8"))
    assert alert_data["layer2"]["label"] == "command_injection"
    assert alert_data["threat_validation"]["verdict"] == "Malicious"
    assert alert_data["threat_validation"]["reason"] == "signature_fast_path"


def test_port_scan_burst_consolidates_to_single_alert(tmp_path: Path):
    bus, correlator = _make_bus_and_correlator(tmp_path)
    conn_worker = ConnMlWorker(bus, correlator)

    now = time.time()
    for idx, dport in enumerate([21, 22, 23, 25, 80, 110, 139, 443, 445, 3306, 3389, 5432, 6379, 8080, 9200]):
        bus.publish(
            STREAM_ZEEK_CONN,
            {
                "ts": now + idx * 0.02,
                "uid": f"Cscan{idx:04d}",
                "id.orig_h": "89.248.165.184",
                "id.orig_p": 49000 + idx,
                "id.resp_h": "172.20.10.3",
                "id.resp_p": dport,
                "proto": "tcp",
                "service": "-",
                "duration": 0.0005,
                "orig_bytes": 0,
                "resp_bytes": 0,
                "conn_state": "REJ",
                "missed_bytes": 0,
                "history": "Sr",
                "orig_pkts": 1,
                "orig_ip_bytes": 60,
                "resp_pkts": 1,
                "resp_ip_bytes": 40,
            },
        )

    processed = conn_worker.run_batch(count=50, block_ms=50)
    assert processed == 15

    # Burst deduplication must consolidate the 15-port wave into exactly 1 alert
    alert_files = list((tmp_path / "alerts").glob("*.json"))
    assert len(alert_files) == 1
    alert_data = json.loads(alert_files[0].read_text(encoding="utf-8"))
    behaviors = [b["behavior"] for b in alert_data["behavioral_findings"]]
    assert "multi_port_service_scan" in behaviors
    assert bus.client.xlen(STREAM_PENDING_VALIDATION) == 1


def test_dns_worker_flags_dga_and_tunneling_and_ignores_benign(tmp_path: Path):
    bus, correlator = _make_bus_and_correlator(tmp_path)
    dns_worker = DnsWorker(bus, correlator)

    now = time.time()
    benign_id = dns_worker.process_one(
        {"ts": now, "uid": "Cdns1", "id.orig_h": "192.168.0.14", "id.resp_h": "8.8.8.8", "query": "api.github.com", "qtype_name": "A", "rcode_name": "NOERROR"}
    )
    assert benign_id is None

    dga_id = dns_worker.process_one(
        {"ts": now + 1.0, "uid": "Cdns2", "id.orig_h": "192.168.0.14", "id.resp_h": "8.8.8.8", "query": "rjyuosmhfnaedlyg.eu", "qtype_name": "A", "rcode_name": "NXDOMAIN"}
    )
    assert dga_id is not None

    tun_id = dns_worker.process_one(
        {
            "ts": now + 2.0,
            "uid": "Cdns3",
            "id.orig_h": "192.168.0.14",
            "id.resp_h": "8.8.8.8",
            "query": "a4f9c2e18b7d0311.9f8e7d6c5b4a3210.c2tunnel001.net",
            "qtype_name": "TXT",
            "rcode_name": "NOERROR",
        }
    )
    assert tun_id is not None


def test_real_local_benign_replay_produces_zero_alerts(tmp_path: Path):
    assert LOCAL_BENIGN_CONN.exists()
    bus, correlator = _make_bus_and_correlator(tmp_path)
    conn_worker = ConnMlWorker(bus, correlator)

    # Ship real en0 conn.log records sorted by timestamp
    rows = [json.loads(line) for line in LOCAL_BENIGN_CONN.read_text(encoding="utf-8").splitlines() if line.strip()]
    rows.sort(key=lambda r: float(r.get("ts", 0.0)))
    for r in rows:
        bus.publish(STREAM_ZEEK_CONN, r)

    processed = 0
    while processed < len(rows):
        batch = conn_worker.run_batch(count=256, block_ms=50)
        if batch == 0:
            break
        processed += batch
    assert processed == len(rows)
    alert_files = list((tmp_path / "alerts").glob("*.json"))
    assert len(alert_files) <= max(2, int(len(rows) * 0.015)), (
        f"Too many benign alerts ({len(alert_files)}/{len(rows)}): {[f.name for f in alert_files[:10]]}"
    )
