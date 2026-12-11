"""Tests for Phase 2 KafkaEventBus, OpenSearchSinkWorker, Vectorized Batch ML, LLM Cache/Azure, and API Hardening."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import fakeredis
import joblib
import numpy as np
import pytest
from fastapi.testclient import TestClient

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

import app.main as app_main
import core.threat_validator as tv
from core.event_bus import (
    CHANNEL_ALERTS_PUBSUB,
    STREAM_ALERTS_ENRICHED,
    STREAM_ZEEK_CONN,
    KafkaEventBus,
    RedisStreamBus,
    create_event_bus,
    extract_partition_key,
)
from core.layer2_runtime import Layer2PayloadClassifier
from core.redis_correlator import RedisCorrelator
from core.zeek_features import extract_conn_vector, extract_dns_vector, extract_ssl_vector, fast_predict_proba
from workers.conn_ml_worker import ConnMlWorker
from workers.dns_worker import DnsWorker
from workers.http_payload_worker import HttpPayloadWorker
from workers.opensearch_sink import OpenSearchSinkWorker
from workers.ssl_worker import SslTlsWorker


class _FakeFuture:
    def __init__(self, part: int, off: int) -> None:
        self._meta = SimpleNamespace(partition=part, offset=off)

    def get(self, timeout: float = 10.0):
        del timeout
        return self._meta


class _FakeKafkaProducer:
    def __init__(self) -> None:
        self.sent: list[tuple[str, bytes | None, dict]] = []
        self.flushed = 0

    def send(self, topic: str, key: bytes | None = None, value: dict | None = None):
        off = len(self.sent)
        self.sent.append((topic, key, dict(value or {})))
        return _FakeFuture(part=0, off=off)

    def flush(self, timeout: float = 10.0) -> None:
        del timeout
        self.flushed += 1


class _FakeKafkaConsumer:
    def __init__(self, topic: str, group_id: str, queue: list[tuple[str, dict]]) -> None:
        self.topic = topic
        self.group_id = group_id
        self._queue = queue
        self.committed = 0

    def poll(self, timeout_ms: int = 500, max_records: int = 32):
        del timeout_ms
        picked = self._queue[:max_records]
        del self._queue[:max_records]
        if not picked:
            return {}
        recs = [
            SimpleNamespace(partition=0, offset=idx, value=json.dumps(val).encode("utf-8"))
            for idx, (_, val) in enumerate(picked)
        ]
        return {self.topic: recs}

    def commit(self) -> None:
        self.committed += 1


def test_kafka_event_bus_and_factory(monkeypatch: pytest.MonkeyPatch):
    prod = _FakeKafkaProducer()
    fake_redis = fakeredis.FakeRedis(decode_responses=True)
    pubsub = fake_redis.pubsub(ignore_subscribe_messages=True)
    pubsub.subscribe(CHANNEL_ALERTS_PUBSUB)
    pubsub.get_message(timeout=0.05)

    topic_queues: dict[str, list[tuple[str, dict]]] = {"zeek.conn": []}
    consumers: dict[tuple[str, str], _FakeKafkaConsumer] = {}

    def _c_factory(topic: str, group: str):
        c = _FakeKafkaConsumer(topic, group, topic_queues.setdefault(topic, []))
        consumers[(topic, group)] = c
        return c

    kbus = create_event_bus(
        backend="kafka",
        producer=prod,
        consumer_factory=_c_factory,
        redis_client=fake_redis,
    )
    assert isinstance(kbus, KafkaEventBus)
    assert extract_partition_key({"id.orig_h": "203.0.113.5"}) == b"203.0.113.5"

    ids = kbus.publish_batch(
        STREAM_ZEEK_CONN,
        [
            {"uid": "C1", "id.orig_h": "10.0.0.5", "id.resp_p": 80},
            {"uid": "C2", "id.orig_h": "10.0.0.6", "id.resp_p": 443},
        ],
    )
    assert len(ids) == 2
    assert prod.flushed == 1
    assert prod.sent[0][0] == "zeek.conn"
    assert prod.sent[0][1] == b"10.0.0.5"
    assert prod.sent[1][1] == b"10.0.0.6"

    topic_queues["zeek.conn"].extend([("0:0", {"uid": "C1"}), ("0:1", {"uid": "C2"})])
    polled = kbus.read_group(STREAM_ZEEK_CONN, "cg:conn", "c1", count=10, block_ms=50)
    assert len(polled) == 2
    assert polled[0][1]["uid"] == "C1"
    kbus.ack(STREAM_ZEEK_CONN, "cg:conn", *[m for m, _ in polled])
    assert consumers[("zeek.conn", "cg:conn")].committed == 1

    kbus.notify_alert({"alert_id": "A_1", "label": "C2_Beaconing"})
    assert prod.sent[-1][0] == "alerts.enriched"
    sse_msg = pubsub.get_message(timeout=0.5)
    assert sse_msg is not None
    assert json.loads(sse_msg["data"])["alert_id"] == "A_1"

    monkeypatch.setenv("EVENT_BUS_BACKEND", "invalid_backend")
    with pytest.raises(ValueError):
        create_event_bus()


def test_opensearch_sink_bulk_retry_and_dlq(tmp_path: Path):
    fc = fakeredis.FakeRedis(decode_responses=True)
    bus = RedisStreamBus(client=fc)
    alerts_dir = tmp_path / "alerts"
    alerts_dir.mkdir(parents=True)
    full_alert = {
        "alert_id": "ALERT_Test_1",
        "label": "Web_Exploitation",
        "timestamp": 1796000000.0,
        "src_ip": "185.220.101.46",
    }
    (alerts_dir / "ALERT_Test_1.json").write_text(json.dumps(full_alert), encoding="utf-8")

    attempts = {"count": 0}
    captured_requests: list[tuple[str, dict[str, str], str]] = []

    def _flaky_post(url: str, headers: dict[str, str], body: bytes) -> tuple[int, str]:
        attempts["count"] += 1
        captured_requests.append((url, headers, body.decode("utf-8")))
        if attempts["count"] == 1:
            return 503, '{"error":"temporary"}'
        return 200, '{"errors":false,"items":[]}'

    dlq_path = tmp_path / "dlq.jsonl"
    sink = OpenSearchSinkWorker(
        bus,
        opensearch_url="https://search.example.local:9200",
        alerts_dir=alerts_dir,
        dlq_path=dlq_path,
        api_key="test_api_key",
        max_retries=2,
        post_fn=_flaky_post,
    )
    bus.publish(STREAM_ALERTS_ENRICHED, {"alert_id": "ALERT_Test_1", "label": "Web_Exploitation"})
    processed = sink.run_batch(count=10, block_ms=50)
    assert processed == 1
    assert attempts["count"] == 2
    assert not dlq_path.exists()
    url, hdrs, ndjson_body = captured_requests[-1]
    assert url == "https://search.example.local:9200/_bulk"
    assert hdrs["Authorization"] == "ApiKey test_api_key"
    assert '"_id": "ALERT_Test_1"' in ndjson_body
    assert "185.220.101.46" in ndjson_body

    # Persistent error must persist docs to DLQ
    sink_fail = OpenSearchSinkWorker(
        bus,
        opensearch_url="https://search.example.local:9200",
        alerts_dir=alerts_dir,
        dlq_path=dlq_path,
        username="admin",
        password="pw",
        max_retries=1,
        post_fn=lambda _u, _h, _b: (500, '{"errors":true}'),
    )
    bus.publish(STREAM_ALERTS_ENRICHED, {"alert_id": "ALERT_Test_1"})
    sink_fail.run_batch(count=10, block_ms=50)
    assert dlq_path.is_file()
    dlq_lines = [json.loads(l) for l in dlq_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    assert len(dlq_lines) == 1
    assert dlq_lines[0]["document"]["alert_id"] == "ALERT_Test_1"


def test_fast_predict_proba_equivalence_and_batch_workers(tmp_path: Path):
    conn_art = joblib.load(BASE_DIR / "artifacts" / "xgb_zeek_v2.joblib")
    dns_art = joblib.load(BASE_DIR / "models" / "dns_zeek_detector_v2.joblib")
    ssl_art = joblib.load(BASE_DIR / "models" / "ssl_zeek_detector_v2.joblib")

    X_c = np.asarray([extract_conn_vector({"proto": "tcp", "id.resp_p": 80, "orig_pkts": 5, "resp_pkts": 4})], dtype=np.float32)
    X_d = np.asarray([extract_dns_vector("x7q9m2k4v8p1w3z6r5.biz", "A", "NXDOMAIN", 1.0)], dtype=np.float32)
    X_s = np.asarray([extract_ssl_vector({"server_name": "google.com", "version": "TLSv13", "id.resp_p": 443})], dtype=np.float32)

    assert np.allclose(fast_predict_proba(conn_art["model"], X_c), conn_art["model"].predict_proba(X_c), atol=1e-4)
    assert np.allclose(fast_predict_proba(dns_art["model"], X_d), dns_art["model"].predict_proba(X_d), atol=1e-4)
    assert np.allclose(fast_predict_proba(ssl_art["model"], X_s), ssl_art["model"].predict_proba(X_s), atol=1e-4)

    fc = fakeredis.FakeRedis(decode_responses=True)
    bus = RedisStreamBus(client=fc)
    corr = RedisCorrelator(fc, alerts_dir=tmp_path / "alerts", dedup_ttl_seconds=30)

    # RedisStreamBus.publish_batch pipeline check
    mids = bus.publish_batch(STREAM_ZEEK_CONN, [{"uid": "Cb1", "id.orig_h": "10.0.0.1"}, {"uid": "Cb2", "id.orig_h": "10.0.0.2"}])
    assert len(mids) == 2

    # Batch workers parity
    conn_w = ConnMlWorker(bus, corr)
    dns_w = DnsWorker(bus, corr)
    ssl_w = SslTlsWorker(bus, corr)
    http_w = HttpPayloadWorker(bus, corr)

    assert conn_w.process_batch([
        {"uid": "Cst_b1", "id.orig_h": "192.168.0.32", "id.resp_h": "45.95.147.200", "id.resp_p": 3333, "proto": "tcp", "conn_state": "SF", "duration": 120.0, "orig_pkts": 40, "resp_pkts": 35, "orig_bytes": 4200, "resp_bytes": 3600}
    ])[0] is not None
    assert dns_w.process_batch([
        {"uid": "Cdns_b1", "id.orig_h": "192.168.0.32", "id.resp_h": "8.8.8.8", "query": "xmr-eu1.nanopool.org", "qtype_name": "A", "rcode_name": "NOERROR"}
    ])[0] is not None
    assert ssl_w.process_batch([
        {"uid": "Cssl_b1", "id.orig_h": "192.168.0.32", "id.resp_h": "45.95.147.11", "id.resp_p": 8443, "version": "TLSv12", "validation_status": "self signed certificate"}
    ])[0] is not None
    assert http_w.process_batch([
        {"uid": "Chttp_b1", "id.orig_h": "203.0.113.101", "id.resp_h": "192.168.0.32", "id.resp_p": 80, "method": "POST", "uri": "/graphql", "post_body": '{"query":"{ __schema { types { name } } }"}'},
        {"uid": "Chttp_b2", "id.orig_h": "192.168.0.51", "id.resp_h": "192.168.0.32", "id.resp_p": 443, "method": "POST", "uri": "/graphql", "post_body": '{"query":"query GetProfile { user(id: 42) { name email } }"}'},
    ])[0] is not None

    l2 = Layer2PayloadClassifier(BASE_DIR / "models" / "http_zeek_tfidf_v2.joblib", 0.75)
    batch_res = l2.classify_http_batch([
        {"method": "GET", "path": "/search", "query": "q=' OR 1=1--"},
        {"method": "GET", "path": "/api/v1/products", "query": "page=1&limit=20"},
    ])
    assert batch_res[0].label == "sql_injection"
    assert batch_res[1].label == "benign"


def test_azure_llm_headers_and_verdict_cache(monkeypatch: pytest.MonkeyPatch):
    tv.clear_verdict_cache()
    captured_headers: list[dict[str, str]] = []
    calls = {"n": 0}

    class _FakeResp:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self) -> bytes:
            return json.dumps({
                "choices": [{"message": {"content": '{"v":"Likely Benign","c":82,"ind":[],"r":"Normal CDN TLS flow."}'}}],
                "model": "azure-qwen",
            }).encode("utf-8")

    def _fake_urlopen(req, timeout=30):
        del timeout
        calls["n"] += 1
        captured_headers.append({k.lower(): v for k, v in req.header_items()})
        return _FakeResp()

    monkeypatch.setattr(tv, "OLLAMA_URL", "https://my-resource.services.ai.azure.com/models/chat/completions?api-version=2024-05-01-preview")
    monkeypatch.setattr(tv, "LLM_API_KEY", "az_test_key_123")
    monkeypatch.setattr(tv, "LLM_PROVIDER", "azure")
    monkeypatch.setenv("VALIDATOR_CACHE_TTL", "60")
    monkeypatch.setattr(tv.urllib.request, "urlopen", _fake_urlopen)

    ctx = {
        "network": {"src_ip": "192.168.0.32", "dst_ip": "140.82.121.5", "dst_port": 443, "protocol": 6},
        "flow": {"packet_count": 6},
        "behavioral_findings": [],
        "source_activity": {},
    }
    res1 = tv.validate_threat(ctx)
    res2 = tv.validate_threat(ctx)
    assert res1["verdict"] == "Likely Benign"
    assert calls["n"] == 1
    assert captured_headers[0]["api-key"] == "az_test_key_123"
    assert "authorization" not in captured_headers[0]
    assert res2.get("cache_hit") is True
    tv.clear_verdict_cache()


def test_fastapi_security_headers_and_batch_ingest(monkeypatch: pytest.MonkeyPatch):
    fc = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(app_main, "create_event_bus", lambda **kwargs: RedisStreamBus(client=fc))
    monkeypatch.setenv("SOC_API_TOKEN", "")

    with TestClient(app_main.app) as client:
        resp = client.get("/api/v1/health", headers={"Origin": "http://localhost:8765"})
        assert resp.status_code == 200
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
        assert resp.headers.get("referrer-policy") == "no-referrer"
        assert resp.headers.get("cache-control") == "no-store"
        assert resp.headers.get("access-control-allow-origin") == "http://localhost:8765"

        evil_cors = client.get("/api/v1/health", headers={"Origin": "https://evil.attacker.com"})
        assert evil_cors.headers.get("access-control-allow-origin") is None

        ing = client.post(
            "/api/v1/zeek/ingest",
            json={"log_type": "honeypot", "records": [{"uid": "Ch1", "id.orig_h": "203.0.113.99", "id.resp_p": 2222}]},
        )
        assert ing.status_code == 200
        assert ing.json()["published"] == 1
