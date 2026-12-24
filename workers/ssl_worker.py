"""
workers/ssl_worker.py
=====================
Consumes `zeek:ssl` Redis Stream, scores TLS/JA3/JA4/cert records with
`models/ssl_zeek_detector_v2.joblib`, evaluates deterministic C2/Cert/DoH/Mining
rules, stores correlated evidence in `zeek:uid:{uid}`, and queues alerts for LLM/SOAR.
"""

from __future__ import annotations

import ipaddress
import sys
import threading
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

import joblib
import numpy as np

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.correlation_engine import correlate
from core.event_bus import (
    STREAM_PENDING_VALIDATION,
    STREAM_ZEEK_SSL,
    EventBus,
)
from core.redis_correlator import RedisCorrelator
from core.zeek_features import (
    KNOWN_MALICIOUS_JA3,
    SSL_12_FEATURES,
    extract_ssl_features,
    fast_predict_proba,
    is_doh_domain,
    is_mining_domain,
    safe_float,
    safe_int,
)

DEFAULT_SSL_MODEL = BASE_DIR / "models" / "ssl_zeek_detector_v2.joblib"
CONSUMER_GROUP = "cg:ssl"
ALERT_CONFIDENCE_THRESHOLD = 0.85


def _is_external_unicast(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not ip_obj.is_private and not ip_obj.is_loopback and not ip_obj.is_link_local and not ip_obj.is_multicast
    except ValueError:
        return False


class SslTlsWorker:
    """Stream worker for Zeek ssl.log encrypted TLS/JA3/JA4/SNI/cert inspection."""

    def __init__(
        self,
        bus: EventBus,
        correlator: RedisCorrelator,
        model_path: Path | str = DEFAULT_SSL_MODEL,
        confidence_threshold: float = ALERT_CONFIDENCE_THRESHOLD,
        consumer_name: str = "ssl-worker-1",
    ) -> None:
        self.bus = bus
        self.correlator = correlator
        self.confidence_threshold = float(confidence_threshold)
        self.consumer_name = consumer_name

        artifact = joblib.load(model_path)
        self.model = artifact["model"]
        self.label_encoder = artifact["label_encoder"]
        self._class_labels = [str(v) for v in self.label_encoder.classes_]
        self.features = list(artifact.get("features") or SSL_12_FEATURES)
        self.bus.ensure_group(STREAM_ZEEK_SSL, CONSUMER_GROUP)

    def _track_doh_window(self, orig_h: str, ts: float, uid: str) -> int:
        key = f"zeek:win:doh:{orig_h}"
        cutoff = ts - self.correlator.window_seconds
        pipe = self.correlator.redis.pipeline()
        pipe.zadd(key, {uid or f"{ts}": ts})
        pipe.zremrangebyscore(key, "-inf", f"({cutoff}")
        pipe.zcard(key)
        pipe.expire(key, max(120, self.correlator.window_seconds * 2))
        _, _, count, _ = pipe.execute()
        return int(count or 1)

    def _finalize_ssl(
        self,
        ssl_rec: Mapping[str, Any],
        feats: dict[str, float],
        probs: np.ndarray,
    ) -> str | None:
        uid = str(ssl_rec.get("uid") or "")
        orig_h = str(ssl_rec.get("id.orig_h") or ssl_rec.get("src_ip") or "0.0.0.0")
        resp_h = str(ssl_rec.get("id.resp_h") or ssl_rec.get("dst_ip") or "0.0.0.0")
        resp_p = safe_int(ssl_rec.get("id.resp_p") or ssl_rec.get("dst_port"), 443)
        ts = safe_float(ssl_rec.get("ts"), time.time(), non_negative=False)

        sni = str(ssl_rec.get("server_name") or "").strip().lower()
        ja3 = str(ssl_rec.get("ja3") or "").strip().lower()
        ja4 = str(ssl_rec.get("ja4") or "").strip().lower()
        val_status = str(ssl_rec.get("validation_status") or "").strip()
        version = str(ssl_rec.get("version") or "").strip()

        best_idx = int(np.argmax(probs))
        pred_label = self._class_labels[best_idx]
        pred_conf = float(probs[best_idx])

        ssl_evidence = {
            "server_name": sni[:255],
            "ja3": ja3,
            "ja4": ja4,
            "version": version,
            "validation_status": val_status[:160],
            "ssl_label": pred_label,
            "ssl_confidence": round(pred_conf, 4),
        }
        self.correlator.store_ssl_evidence(
            uid,
            ssl_evidence,
            {"label": pred_label, "confidence": round(pred_conf, 4)},
        )

        behavioral_findings: list[dict[str, Any]] = []
        soc_label = "C2_Beaconing"
        reason_tag = pred_label

        # 1) Known C2 JA3 fingerprint
        if ja3 in KNOWN_MALICIOUS_JA3:
            family = KNOWN_MALICIOUS_JA3[ja3]
            soc_label = "C2_Beaconing"
            pred_conf = max(pred_conf, 0.96)
            reason_tag = f"ja3_{family}"
            behavioral_findings.append({
                "behavior": "known_malicious_ja3",
                "score": 45,
                "confidence": round(pred_conf, 3),
                "mitre": "T1573.002",
                "evidence": {"ja3": ja3, "ja4": ja4, "family": family, "server_name": sni},
            })

        # 2) Cryptojacking mining pool over TLS
        elif is_mining_domain(sni):
            soc_label = "Cryptojacking"
            pred_conf = max(pred_conf, 0.95)
            reason_tag = "cryptojacking_mining_tls"
            behavioral_findings.append({
                "behavior": "cryptojacking_mining_tls",
                "score": 42,
                "confidence": round(pred_conf, 3),
                "mitre": "T1496",
                "evidence": {"server_name": sni, "dst_port": resp_p},
            })

        # 3) DoH bypass detection (requires burst >= 5 unless paired with bad ML/self-signed)
        elif is_doh_domain(sni):
            doh_hits = self._track_doh_window(orig_h, ts, uid)
            if doh_hits < 5 and feats["is_self_signed"] == 0.0 and ja3 not in KNOWN_MALICIOUS_JA3:
                return None
            soc_label = "C2_Beaconing"
            pred_conf = max(pred_conf, 0.89)
            reason_tag = "doh_bypass"
            behavioral_findings.append({
                "behavior": "suspicious_sni_or_doh_bypass",
                "score": 32,
                "confidence": round(pred_conf, 3),
                "mitre": "T1071.004",
                "evidence": {"server_name": sni, "doh_queries_60s": doh_hits},
            })

        # 4) Self-signed / cert error on external host or nonstandard TLS port
        elif feats["is_self_signed"] == 1.0 or (feats["is_cert_error"] == 1.0 and pred_label == "SelfSigned_Cert_Anomaly"):
            is_local_device = not _is_external_unicast(resp_h) or sni.endswith((".local", ".lan", ".home"))
            if is_local_device and resp_p in (443, 631, 8006, 8443):
                return None
            soc_label = "C2_Beaconing"
            pred_conf = max(pred_conf, 0.88)
            reason_tag = "self_signed_cert"
            behavioral_findings.append({
                "behavior": "tls_self_signed_anomaly",
                "score": 35,
                "confidence": round(pred_conf, 3),
                "mitre": "T1587.003",
                "evidence": {"server_name": sni, "validation_status": val_status, "dst_port": resp_p},
            })

        # 5) High-confidence ML C2 / Suspicious SNI (require concrete anomaly on standard 443 TLS)
        elif pred_label != "Benign" and pred_conf >= self.confidence_threshold:
            if (
                pred_label in ("Malicious_TLS_C2", "Suspicious_SNI_DoH")
                and resp_p == 443
                and sni
                and feats["is_old_tls"] == 0.0
                and feats["is_self_signed"] == 0.0
                and feats["is_cert_error"] == 0.0
                and feats["is_doh_resolver"] == 0.0
                and feats["is_mining_sni"] == 0.0
                and feats["sni_is_ip_or_empty"] == 0.0
                and feats["sni_entropy"] < 4.1
                and feats["sni_digit_ratio"] < 0.25
            ):
                # Normal human-readable domain on modern TLS:443 (e.g., JVM/IDE clients without ALPN)
                return None
            soc_label = "C2_Beaconing"
            mitre_id = "T1573.002" if pred_label == "Malicious_TLS_C2" else "T1071.001"
            behavioral_findings.append({
                "behavior": "suspicious_tls_session",
                "score": 34,
                "confidence": round(pred_conf, 3),
                "mitre": mitre_id,
                "evidence": {"server_name": sni, "ja3": ja3, "version": version, "dst_port": resp_p},
            })
        else:
            return None

        if self.correlator.is_uid_alerted(uid):
            return None

        dedup_target = resp_h if not sni else sni[:64]
        if self.correlator.should_suppress_burst(orig_h, dedup_target, f"ssl:{reason_tag}"):
            return None

        corr_summary = correlate(
            {"label": soc_label, "confidence": pred_conf},
            payload_result={"status": "analyzed", "score": int(round(pred_conf * 35)), "findings": [reason_tag]},
            behavioral_findings=behavioral_findings,
        )

        bundle = self.correlator.get_uid_bundle(uid)
        merged_rec: dict[str, Any] = {"proto": "tcp", "id.resp_p": resp_p, "service": "ssl"}
        if isinstance(bundle.get("conn"), dict):
            merged_rec.update(bundle["conn"])
        merged_rec.update(ssl_rec)
        merged_rec.setdefault("orig_pkts", 4)
        merged_rec.setdefault("resp_pkts", 4)
        merged_rec.setdefault("duration", 1.0)

        alert_id, _, _ = self.correlator.build_and_persist_alert(
            decision="ALERT",
            label=soc_label,
            confidence=pred_conf,
            conn_or_record=merged_rec,
            correlation_summary=corr_summary,
            behavioral_findings=behavioral_findings,
            source_activity={},
            ssl_evidence=ssl_evidence,
            retained_reason=f"zeek_ssl_{reason_tag}",
        )
        if uid:
            self.correlator.mark_uid_alerted(uid, alert_id)
        self.bus.publish(STREAM_PENDING_VALIDATION, {"alert_id": alert_id})
        q_len = self.bus.pending_count(STREAM_PENDING_VALIDATION, "cg:llm")
        print(
            f"[SSL ALERT]  {orig_h} -> {resp_h}:{resp_p} ({sni or '-'}) | {soc_label} ({reason_tag}) "
            f"({pred_conf:.2f}) | {alert_id} | llm_queue={q_len}",
            flush=True,
        )
        self.bus.notify_alert({
            "alert_id": alert_id,
            "decision": "ALERT",
            "label": soc_label,
            "ssl_class": reason_tag,
            "src_ip": orig_h,
            "dst_ip": resp_h,
            "status": "queued",
            "llm_queue": q_len,
        })
        return alert_id

    def process_batch(self, records: Sequence[Mapping[str, Any]]) -> list[str | None]:
        """Vectorized batch SSL/TLS scoring using inplace_predict."""
        if not records:
            return []
        feat_dicts = [extract_ssl_features(rec) for rec in records]
        X_batch = np.asarray([[fd[c] for c in self.features] for fd in feat_dicts], dtype=np.float32)
        prob_matrix = fast_predict_proba(self.model, X_batch)
        return [
            self._finalize_ssl(rec, feat_dicts[idx], prob_matrix[idx])
            for idx, rec in enumerate(records)
        ]

    def process_one(self, ssl_rec: Mapping[str, Any]) -> str | None:
        return self.process_batch([ssl_rec])[0]

    def run_batch(self, count: int = 128, block_ms: int = 200) -> int:
        messages = self.bus.read_group(
            STREAM_ZEEK_SSL, CONSUMER_GROUP, self.consumer_name, count=count, block_ms=block_ms
        )
        if not messages:
            return 0
        ack_ids = [msg_id for msg_id, _ in messages]
        payloads = [payload for _, payload in messages]
        try:
            self.process_batch(payloads)
        finally:
            self.bus.ack(STREAM_ZEEK_SSL, CONSUMER_GROUP, *ack_ids)
        return len(messages)

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        stop = stop_event or threading.Event()
        while not stop.is_set():
            try:
                self.run_batch(count=128, block_ms=200)
            except Exception as exc:
                print(f"[ssl_worker error] {exc!r}")
                stop.wait(1.0)
