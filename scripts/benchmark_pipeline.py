#!/usr/bin/env python3
"""
scripts/benchmark_pipeline.py
=============================
Benchmarks single-item vs vectorized-batch throughput (events/sec) and latency
for all Zeek ML/heuristics workers, Redis Stream publishing, and dynamic honeypot
alerting. Saves JSON results to `artifacts/benchmark_results.json`.
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import fakeredis
import numpy as np

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.event_bus import RedisStreamBus
from core.layer2_runtime import Layer2PayloadClassifier
from core.redis_correlator import RedisCorrelator
from core.zeek_features import (
    extract_conn_vector,
    extract_dns_vector,
    extract_ssl_vector,
    fast_predict_proba,
)
from workers.conn_ml_worker import ConnMlWorker
from workers.dns_worker import DnsWorker
from workers.honeypot_worker import DynamicHoneypotWorker
from workers.http_payload_worker import HttpPayloadWorker
from workers.protocol_worker import ProtocolSecurityWorker
from workers.ssl_worker import SslTlsWorker

ARTIFACTS_PATH = BASE_DIR / "artifacts" / "benchmark_results.json"


def _make_worker_env(tmp_root: Path):
    client = fakeredis.FakeRedis(decode_responses=True)
    bus = RedisStreamBus(client=client)
    correlator = RedisCorrelator(client, alerts_dir=tmp_root / "alerts", dedup_ttl_seconds=30)
    return bus, correlator


def _time_fn(fn, n: int) -> dict[str, float]:
    t0 = time.perf_counter()
    fn()
    dt = max(time.perf_counter() - t0, 1e-6)
    return {
        "events": n,
        "elapsed_s": round(dt, 4),
        "events_per_sec": round(n / dt, 1),
        "ms_per_event": round((dt * 1000.0) / n, 4),
    }


def run_benchmark(n_items: int = 1000, batch_size: int = 128) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="mitre_bench_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        bus1, corr1 = _make_worker_env(tmp_path / "single")
        bus2, corr2 = _make_worker_env(tmp_path / "batch")

        conn_w1 = ConnMlWorker(bus1, corr1)
        conn_w2 = ConnMlWorker(bus2, corr2)
        dns_w1 = DnsWorker(bus1, corr1)
        dns_w2 = DnsWorker(bus2, corr2)
        ssl_w1 = SslTlsWorker(bus1, corr1)
        ssl_w2 = SslTlsWorker(bus2, corr2)
        http_w1 = HttpPayloadWorker(bus1, corr1)
        http_w2 = HttpPayloadWorker(bus2, corr2)
        proto_w = ProtocolSecurityWorker(bus1, corr1)

        conn_recs = [
            {
                "ts": 1796000000.0 + i * 0.01,
                "uid": f"Cbench_conn_{i}",
                "id.orig_h": f"192.168.1.{(i % 20) + 10}",
                "id.resp_h": "140.82.121.5",
                "id.resp_p": 443,
                "proto": "tcp",
                "service": "ssl",
                "conn_state": "SF",
                "duration": 0.45,
                "orig_pkts": 8,
                "resp_pkts": 9,
                "orig_bytes": 620,
                "resp_bytes": 3200,
                "orig_ip_bytes": 960,
                "resp_ip_bytes": 3600,
            }
            for i in range(n_items)
        ]
        dns_recs = [
            {
                "ts": 1796000000.0 + i * 0.01,
                "uid": f"Cbench_dns_{i}",
                "id.orig_h": f"192.168.1.{(i % 20) + 10}",
                "id.resp_h": "8.8.8.8",
                "query": f"api-v{(i % 7) + 1}.github.com",
                "qtype_name": "A",
                "rcode_name": "NOERROR",
            }
            for i in range(n_items)
        ]
        ssl_recs = [
            {
                "ts": 1796000000.0 + i * 0.01,
                "uid": f"Cbench_ssl_{i}",
                "id.orig_h": f"192.168.1.{(i % 20) + 10}",
                "id.resp_h": "140.82.121.5",
                "id.resp_p": 443,
                "version": "TLSv13",
                "server_name": "api.github.com",
                "ja3": "cd08e31494f9531f560d64c695473da9",
                "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
                "validation_status": "ok",
            }
            for i in range(n_items)
        ]
        http_recs = [
            {
                "ts": 1796000000.0 + i * 0.01,
                "uid": f"Cbench_http_{i}",
                "id.orig_h": f"192.168.1.{(i % 20) + 10}",
                "id.resp_h": "192.168.0.32",
                "id.resp_p": 80,
                "method": "GET",
                "uri": f"/api/v1/products?page={(i % 10) + 1}&limit=20",
                "host": "shop.local",
                "user_agent": "Mozilla/5.0",
            }
            for i in range(n_items)
        ]
        proto_recs = [
            {
                "_proto_log": "ssh",
                "ts": 1796000000.0 + i * 0.01,
                "uid": f"Cbench_proto_{i}",
                "id.orig_h": f"10.0.0.{(i % 20) + 10}",
                "id.resp_h": "10.0.0.5",
                "id.resp_p": 22,
                "auth_success": True,
                "auth_attempts": 1,
            }
            for i in range(n_items)
        ]

        # Pure ML model kernel comparison
        X_conn = np.asarray([extract_conn_vector(r) for r in conn_recs], dtype=np.float32)
        X_dns = np.asarray([extract_dns_vector(r["query"], r["qtype_name"], r["rcode_name"], 0.0) for r in dns_recs], dtype=np.float32)
        X_ssl = np.asarray([extract_ssl_vector(r) for r in ssl_recs], dtype=np.float32)
        l2 = Layer2PayloadClassifier(BASE_DIR / "models" / "http_zeek_tfidf_v2.joblib", 0.75)
        l2_items = [{"method": "GET", "path": "/api/v1/products", "query": f"page={(i % 10) + 1}&limit=20"} for i in range(n_items)]

        # Warmup JIT / caches
        conn_w1.process_one(conn_recs[0])
        conn_w2.process_batch(conn_recs[:batch_size])
        dns_w1.process_one(dns_recs[0])
        dns_w2.process_batch(dns_recs[:batch_size])
        ssl_w1.process_one(ssl_recs[0])
        ssl_w2.process_batch(ssl_recs[:batch_size])
        http_w1.process_one(http_recs[0])
        http_w2.process_batch(http_recs[:batch_size])

        conn_single = _time_fn(lambda: [conn_w1.process_one(r) for r in conn_recs], n_items)
        conn_batch = _time_fn(
            lambda: [conn_w2.process_batch(conn_recs[i : i + batch_size]) for i in range(0, n_items, batch_size)],
            n_items,
        )
        dns_single = _time_fn(lambda: [dns_w1.process_one(r) for r in dns_recs], n_items)
        dns_batch = _time_fn(
            lambda: [dns_w2.process_batch(dns_recs[i : i + batch_size]) for i in range(0, n_items, batch_size)],
            n_items,
        )
        ssl_single = _time_fn(lambda: [ssl_w1.process_one(r) for r in ssl_recs], n_items)
        ssl_batch = _time_fn(
            lambda: [ssl_w2.process_batch(ssl_recs[i : i + batch_size]) for i in range(0, n_items, batch_size)],
            n_items,
        )
        http_single = _time_fn(lambda: [http_w1.process_one(r) for r in http_recs], n_items)
        http_batch = _time_fn(
            lambda: [http_w2.process_batch(http_recs[i : i + batch_size]) for i in range(0, n_items, batch_size)],
            n_items,
        )
        proto_single = _time_fn(lambda: [proto_w.process_one(r) for r in proto_recs], n_items)

        xgb_row_ml = _time_fn(lambda: [conn_w1.model.predict_proba(X_conn[i : i + 1]) for i in range(n_items)], n_items)
        xgb_fast_ml = _time_fn(
            lambda: [fast_predict_proba(conn_w2.model, X_conn[i : i + batch_size]) for i in range(0, n_items, batch_size)],
            n_items,
        )
        dns_fast_ml = _time_fn(
            lambda: [fast_predict_proba(dns_w2.model, X_dns[i : i + batch_size]) for i in range(0, n_items, batch_size)],
            n_items,
        )
        ssl_fast_ml = _time_fn(
            lambda: [fast_predict_proba(ssl_w2.model, X_ssl[i : i + batch_size]) for i in range(0, n_items, batch_size)],
            n_items,
        )
        http_fast_ml = _time_fn(
            lambda: [l2.classify_http_batch(l2_items[i : i + batch_size]) for i in range(0, n_items, batch_size)],
            n_items,
        )

        bus_single = _time_fn(lambda: [bus1.publish("bench:stream1", r) for r in conn_recs], n_items)
        bus_batch = _time_fn(
            lambda: [bus2.publish_batch("bench:stream2", conn_recs[i : i + batch_size]) for i in range(0, n_items, batch_size)],
            n_items,
        )

        # Loopback honeypot probe latency
        async def _bench_honeypot() -> dict[str, float]:
            hp = DynamicHoneypotWorker(bus1, corr1, bind_host="127.0.0.1", port_pool=(0,), active_count=1)
            listeners = await hp.rotate_once()
            port = listeners[0][0]
            latencies: list[float] = []
            try:
                for _ in range(5):
                    t0 = time.perf_counter()
                    reader, writer = await asyncio.open_connection("127.0.0.1", port)
                    await reader.read(256)
                    writer.write(b"SSH-2.0-TestProbe\r\n")
                    await writer.drain()
                    writer.close()
                    await writer.wait_closed()
                    latencies.append((time.perf_counter() - t0) * 1000.0)
            finally:
                await hp.close_all()
            return {"probes": len(latencies), "avg_ms": round(sum(latencies) / max(len(latencies), 1), 3)}

        hp_metrics = asyncio.run(_bench_honeypot())

    results = {
        "n_items": n_items,
        "batch_size": batch_size,
        "workers": {
            "conn_ml": {"single": conn_single, "batch": conn_batch},
            "dns": {"single": dns_single, "batch": dns_batch},
            "ssl_tls": {"single": ssl_single, "batch": ssl_batch},
            "http_l7": {"single": http_single, "batch": http_batch},
            "protocol": {"single": proto_single},
        },
        "ml_kernels": {
            "conn_xgb_predict_proba_1x": xgb_row_ml,
            "conn_xgb_inplace_batch": xgb_fast_ml,
            "dns_xgb_inplace_batch": dns_fast_ml,
            "ssl_xgb_inplace_batch": ssl_fast_ml,
            "http_tfidf_batch": http_fast_ml,
        },
        "event_bus": {
            "publish_single": bus_single,
            "publish_batch_pipeline": bus_batch,
        },
        "honeypot_loopback": hp_metrics,
    }
    ARTIFACTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    ARTIFACTS_PATH.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


def main() -> None:
    res = run_benchmark()
    print("\n=== MITRE SOC Pipeline Performance Benchmark (N=1,000, Batch=128) ===")
    for name, data in res["workers"].items():
        s = data["single"]
        if "batch" in data:
            b = data["batch"]
            speedup = round(b["events_per_sec"] / max(s["events_per_sec"], 0.1), 2)
            print(
                f"Worker {name:<10} | Single: {s['events_per_sec']:>8.1f} eps ({s['ms_per_event']:.3f} ms) "
                f"| Batch: {b['events_per_sec']:>8.1f} eps ({b['ms_per_event']:.3f} ms) | Speedup: {speedup}x"
            )
        else:
            print(f"Worker {name:<10} | Single: {s['events_per_sec']:>8.1f} eps ({s['ms_per_event']:.3f} ms)")

    k = res["ml_kernels"]
    print(
        f"ML Kernel Conn    | predict_proba(1x): {k['conn_xgb_predict_proba_1x']['events_per_sec']:>8.1f} eps "
        f"| inplace_predict(128x): {k['conn_xgb_inplace_batch']['events_per_sec']:>8.1f} eps"
    )
    print(
        f"ML Kernels Batch  | DNS: {k['dns_xgb_inplace_batch']['events_per_sec']:>8.1f} eps "
        f"| SSL: {k['ssl_xgb_inplace_batch']['events_per_sec']:>8.1f} eps "
        f"| HTTP TF-IDF: {k['http_tfidf_batch']['events_per_sec']:>8.1f} eps"
    )
    eb = res["event_bus"]
    print(
        f"Redis Publish     | Single: {eb['publish_single']['events_per_sec']:>8.1f} eps "
        f"| Pipeline Batch: {eb['publish_batch_pipeline']['events_per_sec']:>8.1f} eps"
    )
    print(f"Honeypot Loopback | avg latency: {res['honeypot_loopback']['avg_ms']:.3f} ms")


if __name__ == "__main__":
    main()
