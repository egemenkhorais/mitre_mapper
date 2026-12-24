"""Tests for extended NDR coverage: TLS/SSL, internal protocols/ARP, L7 HTTP, DNS, and Stratum mining."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import fakeredis
import pytest
from scapy.layers.l2 import ARP, Ether  # type: ignore
from scapy.utils import wrpcap  # type: ignore

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.event_bus import RedisStreamBus
from core.redis_correlator import RedisCorrelator
from core.threat_validator import context_from_alert, validate_threat
from core.zeek_features import KNOWN_MALICIOUS_JA3
from workers.conn_ml_worker import ConnMlWorker
from workers.dns_worker import DnsWorker
from workers.http_payload_worker import HttpPayloadWorker
from workers.protocol_worker import ProtocolSecurityWorker
from workers.ssl_worker import SslTlsWorker

ZEEK_BIN = shutil.which("zeek") or "/opt/homebrew/bin/zeek"
LOCAL_BENIGN_SSL = BASE_DIR / "data" / "raw" / "local_benign" / "ssl.log"


def _make_bus_and_correlator(tmp_path: Path) -> tuple[RedisStreamBus, RedisCorrelator]:
    fake_client = fakeredis.FakeRedis(decode_responses=True)
    bus = RedisStreamBus(client=fake_client)
    correlator = RedisCorrelator(fake_client, alerts_dir=tmp_path / "alerts", dedup_ttl_seconds=30)
    return bus, correlator


def _load_alert(tmp_path: Path, alert_id: str) -> dict:
    return json.loads((tmp_path / "alerts" / f"{alert_id}.json").read_text(encoding="utf-8"))


def test_zeek_arp_script_captures_arp_log(tmp_path: Path):
    if not Path(ZEEK_BIN).exists():
        pytest.skip("Zeek binary not installed")

    pcap_path = tmp_path / "arp_spoof.pcap"
    pkt1 = Ether(src="aa:bb:cc:dd:ee:01", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2, hwsrc="aa:bb:cc:dd:ee:01", psrc="192.168.0.1", pdst="192.168.0.255"
    )
    pkt2 = Ether(src="de:ad:be:ef:00:99", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2, hwsrc="de:ad:be:ef:00:99", psrc="192.168.0.1", pdst="192.168.0.255"
    )
    pkt1.time = 1796000001.0
    pkt2.time = 1796000002.0
    wrpcap(str(pcap_path), [pkt1, pkt2])

    proc = subprocess.run(
        [ZEEK_BIN, "-C", "-r", str(pcap_path), str(BASE_DIR / "zeek" / "local.zeek")],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr

    arp_log = tmp_path / "arp.log"
    assert arp_log.is_file()
    rows = [json.loads(line) for line in arp_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(rows) >= 2
    assert any(row.get("spa") == "192.168.0.1" for row in rows)


def test_ssl_tls_worker_real_benign_and_attacks(tmp_path: Path):
    bus, correlator = _make_bus_and_correlator(tmp_path)
    worker = SslTlsWorker(bus, correlator)

    if LOCAL_BENIGN_SSL.is_file():
        benign_rows = [
            json.loads(line)
            for line in LOCAL_BENIGN_SSL.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        benign_alerts = [worker.process_one(row) for row in benign_rows]
        assert all(aid is None for aid in benign_alerts), f"Unexpected benign SSL alerts: {benign_alerts}"

    # Modern TLSv13 to benign IDE/CDN hosts without ALPN must NOT false-alarm as C2_Beaconing
    for sni_host in ("plugins.jetbrains.com", "frameworks.jetbrains.com"):
        assert worker.process_one({
            "ts": 1796000090.0,
            "uid": f"Cjb_{sni_host[:6]}",
            "id.orig_h": "192.168.0.18",
            "id.resp_h": "108.157.60.76",
            "id.resp_p": 443,
            "version": "TLSv13",
            "server_name": sni_host,
            "ja3": "a391c8ec005d3a6a8aafc394edf6c1c2",
            "validation_status": "ok",
        }) is None

    # Outbound CDN HTTPS burst (50 flows to :443) must NOT trigger http_request_flood,
    # nor leak flood findings onto unrelated destination IPs.
    for i in range(52):
        _, _, beh = correlator.update_conn_window({
            "ts": 1796000200.0 + i * 0.2,
            "uid": f"Ccdn{i}",
            "id.orig_h": "192.168.0.18",
            "id.resp_h": "108.157.60.76",
            "id.resp_p": 443,
            "proto": "tcp",
            "conn_state": "SF",
        })
        assert not any(b.get("behavior") == "http_request_flood" for b in beh)

    malicious_ja3 = next(iter(KNOWN_MALICIOUS_JA3))
    ja3_aid = worker.process_one({
        "ts": 1796000100.0,
        "uid": "CssljA3test001",
        "id.orig_h": "192.168.0.32",
        "id.resp_h": "185.220.101.99",
        "id.resp_p": 443,
        "version": "TLSv12",
        "cipher": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "server_name": "cdn-update.invalid",
        "ja3": malicious_ja3,
        "validation_status": "ok",
    })
    assert ja3_aid is not None
    ja3_alert = _load_alert(tmp_path, ja3_aid)
    assert ja3_alert["label"] == "C2_Beaconing"
    val = validate_threat(context_from_alert(ja3_alert))
    assert val["verdict"] == "Malicious"

    self_signed_aid = worker.process_one({
        "ts": 1796000105.0,
        "uid": "Csslsign002",
        "id.orig_h": "192.168.0.32",
        "id.resp_h": "45.95.147.11",
        "id.resp_p": 8443,
        "version": "TLSv12",
        "server_name": "",
        "validation_status": "self signed certificate",
    })
    assert self_signed_aid is not None

    mining_aid = worker.process_one({
        "ts": 1796000110.0,
        "uid": "Csslmine003",
        "id.orig_h": "192.168.0.32",
        "id.resp_h": "198.51.100.77",
        "id.resp_p": 14444,
        "version": "TLSv13",
        "server_name": "xmr-eu1.nanopool.org",
        "validation_status": "ok",
    })
    assert mining_aid is not None
    assert _load_alert(tmp_path, mining_aid)["label"] == "Cryptojacking"

    doh_alerts = []
    for i in range(5):
        doh_alerts.append(
            worker.process_one({
                "ts": 1796000120.0 + i,
                "uid": f"Cssldoh00{i}",
                "id.orig_h": "192.168.0.55",
                "id.resp_h": "8.8.8.8",
                "id.resp_p": 443,
                "version": "TLSv13",
                "server_name": "dns.google",
                "validation_status": "ok",
            })
        )
    assert all(a is None for a in doh_alerts[:4])
    assert doh_alerts[4] is not None


def test_protocol_security_worker_internal_and_arp(tmp_path: Path):
    bus, correlator = _make_bus_and_correlator(tmp_path)
    worker = ProtocolSecurityWorker(bus, correlator)

    ssh_aid = worker.process_one({
        "_proto_log": "ssh",
        "ts": 1796000200.0,
        "uid": "Csshtest01",
        "id.orig_h": "10.0.0.45",
        "id.resp_h": "10.0.0.10",
        "id.resp_p": 22,
        "auth_success": False,
        "auth_attempts": 8,
        "client": "SSH-2.0-libssh_0.9",
    })
    assert ssh_aid is not None
    ssh_alert = _load_alert(tmp_path, ssh_aid)
    assert ssh_alert["label"] == "Brute_Force"
    assert validate_threat(context_from_alert(ssh_alert))["verdict"] == "Malicious"

    smb_enum_aid = worker.process_one({
        "_proto_log": "smb_mapping",
        "ts": 1796000210.0,
        "uid": "Csmbenum01",
        "id.orig_h": "10.0.0.45",
        "id.resp_h": "10.0.0.20",
        "id.resp_p": 445,
        "path": "\\\\10.0.0.20\\ADMIN$",
        "share_type": "DISK",
    })
    assert smb_enum_aid is not None
    assert _load_alert(tmp_path, smb_enum_aid)["label"] == "Lateral_Movement"

    smb_ransom_aid = worker.process_one({
        "_proto_log": "smb_files",
        "ts": 1796000220.0,
        "uid": "Csmbransom01",
        "id.orig_h": "10.0.0.45",
        "id.resp_h": "10.0.0.20",
        "id.resp_p": 445,
        "action": "SMB::FILE_RENAME",
        "name": "README_DECRYPT.txt",
    })
    assert smb_ransom_aid is not None
    assert _load_alert(tmp_path, smb_ransom_aid)["label"] == "Impact_Ransomware"

    krb_roast_aid = worker.process_one({
        "_proto_log": "kerberos",
        "ts": 1796000230.0,
        "uid": "Ckrbroast01",
        "id.orig_h": "10.0.0.45",
        "id.resp_h": "10.0.0.5",
        "id.resp_p": 88,
        "request_type": "TGS",
        "service": "MSSQLSvc/db01.corp.local:1433",
        "cipher": "rc4-hmac",
    })
    assert krb_roast_aid is not None
    assert _load_alert(tmp_path, krb_roast_aid)["label"] == "Credential_Access"

    rdp_alerts = []
    for idx in range(4):
        rdp_alerts.append(
            worker.process_one({
                "_proto_log": "rdp",
                "ts": 1796000240.0 + idx,
                "uid": f"Crdp0{idx}",
                "id.orig_h": "10.0.0.99",
                "id.resp_h": "10.0.0.30",
                "id.resp_p": 3389,
                "cookie": f"admin{idx}",
            })
        )
    assert rdp_alerts[2] is not None
    assert _load_alert(tmp_path, rdp_alerts[2])["label"] == "Brute_Force"
    assert rdp_alerts[3] is None

    assert worker.process_one({
        "_proto_log": "arp",
        "ts": 1796000250.0,
        "event_type": "arp_reply",
        "spa": "192.168.0.1",
        "sha": "aa:bb:cc:dd:ee:01",
        "tpa": "192.168.0.32",
    }) is None
    arp_aid = worker.process_one({
        "_proto_log": "arp",
        "ts": 1796000251.0,
        "event_type": "arp_reply",
        "spa": "192.168.0.1",
        "sha": "de:ad:be:ef:00:99",
        "tpa": "192.168.0.32",
    })
    assert arp_aid is not None
    arp_alert = _load_alert(tmp_path, arp_aid)
    assert arp_alert["label"] == "ARP_Spoofing_MITM"
    assert validate_threat(context_from_alert(arp_alert))["verdict"] == "Malicious"


def test_http_worker_extended_l7_classes_and_benign(tmp_path: Path):
    bus, correlator = _make_bus_and_correlator(tmp_path)
    worker = HttpPayloadWorker(bus, correlator)

    attack_cases = [
        (
            "xxe",
            "203.0.113.101",
            {
                "method": "POST",
                "uri": "/api/xml/parse",
                "post_body": '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>',
            },
        ),
        (
            "deserialization",
            "203.0.113.102",
            {
                "method": "POST",
                "uri": "/api/session/restore",
                "post_body": "payload=rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcA==",
            },
        ),
        (
            "webshell_c2",
            "203.0.113.103",
            {
                "method": "GET",
                "uri": "/uploads/webshell.php?cmd=whoami",
                "post_body": "",
            },
        ),
        (
            "malicious_file_upload",
            "203.0.113.104",
            {
                "method": "POST",
                "uri": "/api/upload",
                "orig_mime_types": ["multipart/form-data; boundary=---abc"],
                "post_body": 'Content-Disposition: form-data; name="file"; filename="avatar.php.jpg"\r\nContent-Type: application/x-httpd-php\r\n\r\n<?php phpinfo(); ?>',
            },
        ),
        (
            "api_graphql_abuse",
            "203.0.113.105",
            {
                "method": "POST",
                "uri": "/graphql",
                "post_body": '{"query":"query { __schema { types { name fields { name } } } }"}',
            },
        ),
    ]

    for idx, (expected_cls, src_ip, rec) in enumerate(attack_cases):
        uid = f"Chttp_ext_{idx}"
        payload = {
            "ts": 1796000300.0 + idx,
            "uid": uid,
            "id.orig_h": src_ip,
            "id.resp_h": "192.168.0.32",
            "id.resp_p": 80,
            "host": "victim.local",
            "user_agent": "curl/8.7.1",
            **rec,
        }
        aid = worker.process_one(payload)
        assert aid is not None, f"Expected alert for {expected_cls}"
        l2_evidence = correlator.get_uid_bundle(uid)["layer2"]
        assert l2_evidence["label"] == expected_cls, f"Got {l2_evidence} instead of {expected_cls}"

    benign_cases = [
        {
            "uid": "Chttp_ben_xml",
            "id.orig_h": "192.168.0.50",
            "method": "POST",
            "uri": "/api/notes",
            "post_body": "<note><to>Alice</to><from>Bob</from><body>Hello team</body></note>",
        },
        {
            "uid": "Chttp_ben_gql",
            "id.orig_h": "192.168.0.51",
            "method": "POST",
            "uri": "/graphql",
            "post_body": '{"query":"query GetProfile { user(id: 42) { name email } }"}',
        },
        {
            "uid": "Chttp_ben_png",
            "id.orig_h": "192.168.0.52",
            "method": "POST",
            "uri": "/api/avatar",
            "orig_mime_types": ["multipart/form-data; boundary=---xyz"],
            "post_body": 'Content-Disposition: form-data; name="avatar"; filename="avatar.png"\r\nContent-Type: image/png',
        },
    ]
    for idx, rec in enumerate(benign_cases):
        aid = worker.process_one({
            "ts": 1796000350.0 + idx,
            "id.resp_h": "192.168.0.32",
            "id.resp_p": 443,
            "host": "app.local",
            "user_agent": "Mozilla/5.0",
            **rec,
        })
        assert aid is None, f"Unexpected benign HTTP alert for {rec['uid']}: {aid}"


def test_dns_and_conn_extended_detectors(tmp_path: Path):
    bus, correlator = _make_bus_and_correlator(tmp_path)
    dns_worker = DnsWorker(bus, correlator)
    conn_worker = ConnMlWorker(bus, correlator)

    amp_aid = dns_worker.process_one({
        "ts": 1796000400.0,
        "uid": "Cdnsamp01",
        "id.orig_h": "198.51.100.10",
        "id.resp_h": "192.168.0.32",
        "query": "isc.org",
        "qtype_name": "ANY",
        "rcode_name": "NOERROR",
        "answers": ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"],
    })
    assert amp_aid is not None
    assert _load_alert(tmp_path, amp_aid)["label"] == "DoS_DDoS"

    flux_aid = dns_worker.process_one({
        "ts": 1796000410.0,
        "uid": "Cdnsflux01",
        "id.orig_h": "192.168.0.32",
        "id.resp_h": "8.8.8.8",
        "query": "c2-rotator.evil-c2.biz",
        "qtype_name": "A",
        "rcode_name": "NOERROR",
        "TTLs": [30.0, 30.0, 30.0, 30.0, 30.0],
        "answers": ["45.10.1.1", "45.10.1.2", "45.10.1.3", "45.10.1.4", "45.10.1.5"],
    })
    assert flux_aid is not None
    assert _load_alert(tmp_path, flux_aid)["label"] == "C2_Beaconing"

    mining_dns_aid = dns_worker.process_one({
        "ts": 1796000420.0,
        "uid": "Cdnsmine01",
        "id.orig_h": "192.168.0.32",
        "id.resp_h": "8.8.8.8",
        "query": "xmr-eu1.nanopool.org",
        "qtype_name": "A",
        "rcode_name": "NOERROR",
    })
    assert mining_dns_aid is not None
    assert _load_alert(tmp_path, mining_dns_aid)["label"] == "Cryptojacking"

    dga_domains = [
        "x7q9m2k4v8p1w3z6r5.biz",
        "k9v2n8q4m7x1z5p3w6.ru",
        "m4p9x2k7q1v8n6z3t5.info",
        "qz8w3x7v1k5m9p2n4r.top",
        "v3k8q1z7x5m2p9w4n6.xyz",
    ]
    dga_alerts = [
        dns_worker.process_one({
            "ts": 1796000430.0 + i * 0.2,
            "uid": f"Cdnsdga0{i}",
            "id.orig_h": "185.234.217.91",
            "id.resp_h": "8.8.8.8",
            "query": dom,
            "qtype_name": "A",
            "rcode_name": "NXDOMAIN",
        })
        for i, dom in enumerate(dga_domains)
    ]
    non_null_dga = [a for a in dga_alerts if a is not None]
    assert len(non_null_dga) == 1

    stratum_aid = conn_worker.process_one({
        "ts": 1796000440.0,
        "uid": "Cstratum01",
        "id.orig_h": "192.168.0.32",
        "id.resp_h": "45.95.147.200",
        "id.resp_p": 3333,
        "proto": "tcp",
        "conn_state": "SF",
        "duration": 120.0,
        "orig_pkts": 40,
        "resp_pkts": 35,
        "orig_bytes": 4200,
        "resp_bytes": 3600,
        "orig_ip_bytes": 4400,
        "resp_ip_bytes": 3800,
    })
    assert stratum_aid is not None
    stratum_alert = _load_alert(tmp_path, stratum_aid)
    assert stratum_alert["label"] == "Cryptojacking"
