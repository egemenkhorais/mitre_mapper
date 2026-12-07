"""
workers/dns_worker.py
=====================
Consumes `zeek:dns` Redis Stream, updates Redis 60s NXDOMAIN telemetry, scores
queries with `models/dns_zeek_detector_v2.joblib` (`Benign`, `DGA_Botnet`,
`DNS_Tunneling_Exfil`), stores correlated evidence in `zeek:uid:{uid}`, and
raises alerts for DNS tunneling / DGA botnets.
"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path
from typing import Any, Mapping

import joblib
import numpy as np

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.correlation_engine import correlate
from core.event_bus import (
    STREAM_PENDING_VALIDATION,
    STREAM_ZEEK_DNS,
    RedisStreamBus,
)
from core.redis_correlator import RedisCorrelator
from core.zeek_features import DNS_12_FEATURES, extract_dns_vector, safe_float

DEFAULT_DNS_MODEL = BASE_DIR / "models" / "dns_zeek_detector_v2.joblib"
CONSUMER_GROUP = "cg:dns"
ALERT_CONFIDENCE_THRESHOLD = 0.78


def _registrable_domain(fqdn: str) -> str:
    parts = [p for p in str(fqdn).strip().strip(".").lower().split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else (parts[0] if parts else "unknown")


def _is_local_discovery_query(query: str) -> bool:
    q = query.strip().strip(".").lower()
    if not q or "." not in q:
        return True
    return q.endswith((".local", ".arpa", ".lan", ".home", ".internal"))


class DnsWorker:
    """Stream worker for Zeek dns.log DGA & DNS Tunneling detection."""

    def __init__(
        self,
        bus: RedisStreamBus,
        correlator: RedisCorrelator,
        model_path: Path | str = DEFAULT_DNS_MODEL,
        confidence_threshold: float = ALERT_CONFIDENCE_THRESHOLD,
        consumer_name: str = "dns-worker-1",
    ) -> None:
        self.bus = bus
        self.correlator = correlator
        self.confidence_threshold = float(confidence_threshold)
        self.consumer_name = consumer_name

        artifact = joblib.load(model_path)
        self.model = artifact["model"]
        self.label_encoder = artifact["label_encoder"]
        self.features = list(artifact.get("features") or DNS_12_FEATURES)
        self.bus.ensure_group(STREAM_ZEEK_DNS, CONSUMER_GROUP)

    def process_one(self, dns_rec: Mapping[str, Any]) -> str | None:
        query = str(dns_rec.get("query") or "").strip().lower()
        if _is_local_discovery_query(query):
            return None

        uid = str(dns_rec.get("uid") or "")
        orig_h = str(dns_rec.get("id.orig_h") or dns_rec.get("src_ip") or "0.0.0.0")
        resp_h = str(dns_rec.get("id.resp_h") or dns_rec.get("dst_ip") or "0.0.0.0")
        qtype_name = str(dns_rec.get("qtype_name") or "A")
        rcode_name = str(dns_rec.get("rcode_name") or "NOERROR")
        ts = safe_float(dns_rec.get("ts"), time.time(), non_negative=False)

        nxd_ratio = self.correlator.update_dns_window(orig_h, ts, rcode_name, uid=uid)
        vec = extract_dns_vector(
            query=query,
            qtype_name=qtype_name,
            rcode_name=rcode_name,
            nxdomain_ratio_60s=nxd_ratio,
        )
        probs = np.asarray(self.model.predict_proba(np.asarray([vec], dtype=np.float32))[0], dtype=float)
        best_idx = int(np.argmax(probs))
        pred_label = str(self.label_encoder.inverse_transform([best_idx])[0])
        pred_conf = float(probs[best_idx])

        dns_evidence = {
            "query": query[:255],
            "qtype_name": qtype_name,
            "rcode_name": rcode_name,
            "nxdomain_ratio_60s": nxd_ratio,
            "dns_label": pred_label,
            "dns_confidence": round(pred_conf, 4),
        }
        pred_dict = {"label": pred_label, "confidence": round(pred_conf, 4)}
        self.correlator.store_dns_evidence(uid, dns_evidence, pred_dict)

        if pred_label not in ("DGA_Botnet", "DNS_Tunneling_Exfil") or pred_conf < self.confidence_threshold:
            return None

        if self.correlator.is_uid_alerted(uid):
            return None

        base_dom = _registrable_domain(query)
        if self.correlator.should_suppress_burst(orig_h, base_dom, f"dns:{pred_label}"):
            return None

        if pred_label == "DGA_Botnet":
            soc_label = "C2_Beaconing"
            behavior_name = "dga_domain_generation"
            mitre_id = "T1568.002"
        else:
            soc_label = "Exfiltration"
            behavior_name = "dns_tunneling_exfiltration"
            mitre_id = "T1048.003"

        behavioral_findings = [
            {
                "behavior": behavior_name,
                "score": 38,
                "confidence": round(pred_conf, 3),
                "mitre": mitre_id,
                "evidence": dns_evidence,
            }
        ]
        corr_summary = correlate(
            {"label": soc_label, "confidence": pred_conf},
            payload_result={"status": "analyzed", "score": int(round(pred_conf * 35)), "findings": [pred_label]},
            behavioral_findings=behavioral_findings,
        )

        bundle = self.correlator.get_uid_bundle(uid)
        merged_rec: dict[str, Any] = {"proto": "udp", "id.resp_p": 53}
        if isinstance(bundle.get("conn"), dict):
            merged_rec.update(bundle["conn"])
        merged_rec.update(dns_rec)
        merged_rec.setdefault("orig_pkts", 1)
        merged_rec.setdefault("resp_pkts", 1)
        merged_rec.setdefault("orig_ip_bytes", len(query) + 40)

        alert_id, _, _ = self.correlator.build_and_persist_alert(
            decision="ALERT",
            label=soc_label,
            confidence=pred_conf,
            conn_or_record=merged_rec,
            correlation_summary=corr_summary,
            behavioral_findings=behavioral_findings,
            source_activity={"nxdomain_ratio_60s": nxd_ratio},
            dns_evidence=dns_evidence,
            retained_reason=f"zeek_dns_{pred_label}",
        )
        self.correlator.mark_uid_alerted(uid, alert_id)
        self.bus.publish(STREAM_PENDING_VALIDATION, {"alert_id": alert_id})
        q_len = self.bus.pending_count(STREAM_PENDING_VALIDATION, "cg:llm")
        print(
            f"[DNS ALERT]  {orig_h} -> {query[:48]} ({qtype_name}/{rcode_name}) | {pred_label} ({pred_conf:.2f}) | {alert_id} | llm_queue={q_len}",
            flush=True,
        )
        self.bus.notify_alert(
            {
                "alert_id": alert_id,
                "decision": "ALERT",
                "label": soc_label,
                "dns_class": pred_label,
                "src_ip": orig_h,
                "dst_ip": resp_h,
                "status": "queued",
                "llm_queue": q_len,
            }
        )
        return alert_id

    def run_batch(self, count: int = 32, block_ms: int = 500) -> int:
        messages = self.bus.read_group(
            STREAM_ZEEK_DNS, CONSUMER_GROUP, self.consumer_name, count=count, block_ms=block_ms
        )
        if not messages:
            return 0
        ack_ids: list[str] = []
        for msg_id, payload in messages:
            try:
                self.process_one(payload)
            finally:
                ack_ids.append(msg_id)
        self.bus.ack(STREAM_ZEEK_DNS, CONSUMER_GROUP, *ack_ids)
        return len(messages)

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        stop = stop_event or threading.Event()
        while not stop.is_set():
            try:
                self.run_batch(count=32, block_ms=500)
            except Exception as exc:
                print(f"[dns_worker error] {exc!r}")
                stop.wait(1.0)
