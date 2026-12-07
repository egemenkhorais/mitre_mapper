"""Tests for Faz 0 Zeek-native feature extraction and trained models."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.layer2_runtime import Layer2PayloadClassifier
from core.zeek_features import (
    DNS_12_FEATURES,
    ZEEK_24_FEATURES,
    ZEEK_8_CLASSES,
    SlidingWindowTracker,
    extract_conn_features,
    extract_conn_vector,
    extract_dns_features,
)

LOCAL_CONN_LOG = BASE_DIR / "data" / "raw" / "local_benign" / "conn.log"
ZEEK_XGB_PATH = BASE_DIR / "artifacts" / "xgb_zeek_v2.joblib"
HTTP_TFIDF_PATH = BASE_DIR / "models" / "http_zeek_tfidf_v2.joblib"
DNS_DETECTOR_PATH = BASE_DIR / "models" / "dns_zeek_detector_v2.joblib"


def test_zeek_feature_extractor_on_real_local_conn_log():
    assert LOCAL_CONN_LOG.exists()
    records = [json.loads(line) for line in LOCAL_CONN_LOG.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(records) >= 10

    tracker = SlidingWindowTracker(window_seconds=60.0)
    records.sort(key=lambda r: float(r.get("ts", 0.0)))
    for rec in records:
        win = tracker.update(rec)
        feats = extract_conn_features(rec, window_stats=win)
        assert list(feats.keys()) == ZEEK_24_FEATURES
        assert all(isinstance(v, float) and not np.isnan(v) and not np.isinf(v) for v in feats.values())
        assert "id.orig_h" not in feats and "id.resp_h" not in feats and "uid" not in feats


def test_zeek_conn_xgboost_model_gates():
    art = joblib.load(ZEEK_XGB_PATH)
    model = art["model"]
    le = art["label_encoder"]
    assert list(art["features"]) == ZEEK_24_FEATURES
    assert list(le.classes_) == sorted(ZEEK_8_CLASSES)

    # Real local benign flows: latency < 5ms and FPR < 5%
    records = [json.loads(line) for line in LOCAL_CONN_LOG.read_text(encoding="utf-8").splitlines() if line.strip()]
    records.sort(key=lambda r: float(r.get("ts", 0.0)))
    tracker = SlidingWindowTracker(window_seconds=60.0)
    vectors = [extract_conn_vector(r, tracker.update(r)) for r in records]
    X_benign = np.asarray(vectors, dtype=np.float32)

    t0 = time.perf_counter()
    preds = le.inverse_transform(model.predict(X_benign))
    per_row_ms = ((time.perf_counter() - t0) / len(X_benign)) * 1000.0
    assert per_row_ms < 5.0
    fp_count = sum(1 for p in preds if p != "Benign")
    assert fp_count / len(preds) < 0.05

    # High-rate UDP flood should not be classified as Benign
    flood_vec = extract_conn_features(
        {
            "proto": "udp",
            "service": "-",
            "duration": 0.12,
            "orig_bytes": 19200,
            "resp_bytes": 0,
            "conn_state": "S0",
            "missed_bytes": 0,
            "orig_pkts": 300,
            "orig_ip_bytes": 27600,
            "resp_pkts": 0,
            "resp_ip_bytes": 0,
            "id.resp_p": 9999,
            "history": "D",
        },
        window_stats={
            "src_unique_dst_ports_60s": 1.0,
            "src_flows_to_same_target_60s": 25.0,
            "src_rej_s0_ratio_60s": 1.0,
        },
    )
    flood_pred = le.inverse_transform(
        model.predict(np.asarray([[flood_vec[c] for c in ZEEK_24_FEATURES]], dtype=np.float32))
    )[0]
    assert flood_pred != "Benign"


def test_http_zeek_tfidf_runtime_compatibility():
    clf = Layer2PayloadClassifier(model_path=HTTP_TFIDF_PATH, confidence_threshold=0.70)

    benign_res = clf.classify_http_request(
        method="GET",
        path="/api/v1/products",
        query="page=2&limit=20&sort=asc",
        headers={"User-Agent": "Mozilla/5.0"},
    )
    assert benign_res.label == "benign"

    sqli_res = clf.classify_http_request(
        method="GET",
        path="/login",
        query="user=admin' UNION SELECT password FROM users--",
    )
    assert sqli_res.label == "sql_injection"

    xss_res = clf.classify_http_request(
        method="GET",
        path="/search",
        query="q=<script>alert(document.cookie)</script>",
    )
    assert xss_res.label == "xss"

    cmd_res = clf.classify_http_request(
        method="POST",
        path="/api/diagnostics",
        body="host=127.0.0.1; cat /etc/passwd",
    )
    assert cmd_res.label == "command_injection"

    trav_res = clf.classify_http_request(
        method="GET",
        path="/download",
        query="file=../../../../etc/passwd",
    )
    assert trav_res.label == "path_traversal"


def test_dns_zeek_detector_distinguishes_benign_dga_and_tunnel():
    art = joblib.load(DNS_DETECTOR_PATH)
    model = art["model"]
    le = art["label_encoder"]
    assert list(art["features"]) == DNS_12_FEATURES

    samples = [
        ("api.github.com", "A", "NOERROR", 0.0, "Benign"),
        ("www.google.com", "HTTPS", "NOERROR", 0.0, "Benign"),
        ("rjyuosmhfnaedlyg.eu", "A", "NXDOMAIN", 0.85, "DGA_Botnet"),
        ("a4f9c2e18b7d0311.9f8e7d6c5b4a3210.c2tunnel001.net", "TXT", "NOERROR", 0.05, "DNS_Tunneling_Exfil"),
    ]
    X = np.asarray(
        [[extract_dns_features(q, qt, rc, nxd)[c] for c in DNS_12_FEATURES] for q, qt, rc, nxd, _ in samples],
        dtype=np.float32,
    )
    preds = list(le.inverse_transform(model.predict(X)))
    expected = [s[4] for s in samples]
    assert preds == expected
