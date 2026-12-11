"""
workers/conn_ml_worker.py
=========================
Consumes `zeek:conn` Redis Stream, updates Redis 60s sliding-window context,
extracts `ZEEK_24_FEATURES`, runs `artifacts/xgb_zeek_v2.joblib`, joins any
`zeek:uid:{uid}` HTTP/DNS evidence, deduplicates bursts, and queues anomalies
to `alerts:pending_validation`.
"""

from __future__ import annotations

import ipaddress
import sys
import threading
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
    STREAM_ZEEK_CONN,
    EventBus,
)
from core.redis_correlator import _HTTP_PORTS, RedisCorrelator
from core.zeek_features import (
    ZEEK_24_FEATURES,
    extract_conn_vector,
    fast_predict_proba,
    safe_float,
    safe_int,
)

DEFAULT_CONN_MODEL = BASE_DIR / "artifacts" / "xgb_zeek_v2.joblib"
CONSUMER_GROUP = "cg:conn"

_MULTICAST_NOISE_IPS = frozenset({"224.0.0.251", "239.255.255.250", "255.255.255.255"})
_ROUTINE_OUTBOUND_PORTS = frozenset({53, 80, 123, 443, 465, 587, 853, 993, 995, 5222, 5223, 5228})
_ROUTINE_OUTBOUND_SERVICES = frozenset({"ssl", "quic", "dns", "ntp"})
_OUTBOUND_FP_LABELS = frozenset({"Reconnaissance", "Lateral_Movement", "Brute_Force", "Web_Exploitation"})
_MINING_PORTS = frozenset({3333, 4444, 5555, 7777, 14433, 14444, 45700})


def _is_private_to_public(orig_h: str, resp_h: str) -> bool:
    """Return True when orig_h is RFC1918/private (non-loopback) and resp_h is public unicast."""
    try:
        orig = ipaddress.ip_address(orig_h)
        resp = ipaddress.ip_address(resp_h)
    except ValueError:
        return False
    return (
        orig.is_private
        and not orig.is_loopback
        and not resp.is_private
        and not resp.is_loopback
        and not resp.is_link_local
        and not resp.is_multicast
    )


def _behavior_soc_label(behavioral_findings: list[dict[str, Any]]) -> tuple[str, float]:
    """Map behavioral finding to a semantic SOC label and confidence."""
    first = behavioral_findings[0] if behavioral_findings and isinstance(behavioral_findings[0], dict) else {}
    behavior = str(first.get("behavior") or "")
    mitre_id = str(first.get("mitre") or "")
    if behavior == "multi_port_service_scan":
        soc_label = "Reconnaissance"
    elif behavior == "http_request_flood":
        soc_label = "DoS_DDoS"
    elif behavior == "asymmetric_data_exfiltration":
        soc_label = "Exfiltration"
    elif behavior == "cryptojacking_stratum":
        soc_label = "Cryptojacking"
    elif behavior == "non_http_connection_burst":
        soc_label = "DoS_DDoS" if mitre_id == "T1499" else "C2_Beaconing"
    else:
        soc_label = str(first.get("soc_label") or "Suspicious_Behavior")
    conf = max(float(first.get("confidence") or 0.85), 0.80)
    return soc_label, conf


class ConnMlWorker:
    """Stream worker for Zeek conn.log L3/L4 classification + Redis windowing."""

    def __init__(
        self,
        bus: EventBus,
        correlator: RedisCorrelator,
        model_path: Path | str = DEFAULT_CONN_MODEL,
        consumer_name: str = "conn-worker-1",
    ) -> None:
        self.bus = bus
        self.correlator = correlator
        self.consumer_name = consumer_name

        artifact = joblib.load(model_path)
        self.model = artifact["model"]
        self.label_encoder = artifact["label_encoder"]
        self._class_labels = [str(v) for v in self.label_encoder.classes_]
        self.features = list(artifact.get("features") or ZEEK_24_FEATURES)
        self.bus.ensure_group(STREAM_ZEEK_CONN, CONSUMER_GROUP)

    def _finalize_record(
        self,
        conn_rec: Mapping[str, Any],
        uid: str,
        orig_h: str,
        resp_h: str,
        resp_p: int,
        orig_bytes: float,
        window_stats: dict[str, Any],
        source_activity: dict[str, Any],
        behavioral_findings: list[dict[str, Any]],
        probs: np.ndarray,
    ) -> str | None:
        del window_stats
        top_indices = np.argsort(probs)[::-1][:3]
        top_3 = [
            {
                "label": self._class_labels[int(i)],
                "probability": round(float(probs[int(i)]), 4),
            }
            for i in top_indices
        ]
        xgb_label = top_3[0]["label"]
        confidence = float(probs[int(top_indices[0])])

        bundle = self.correlator.get_uid_bundle(uid)
        if bundle.get("alerted"):
            return None

        http_evidence = bundle.get("http")
        l2_dict = bundle.get("layer2")
        dns_evidence = bundle.get("dns")
        dns_pred = bundle.get("dns_pred")

        payload_score = 0
        payload_findings: list[str] = []
        if isinstance(l2_dict, dict) and l2_dict.get("status") == "classified" and int(l2_dict.get("score") or 0) > 0:
            payload_score = max(payload_score, int(l2_dict["score"]))
            if l2_dict.get("label"):
                payload_findings.append(str(l2_dict["label"]))
        if isinstance(dns_pred, dict) and dns_pred.get("label") in ("DGA_Botnet", "DNS_Tunneling_Exfil"):
            payload_score = max(payload_score, int(round(float(dns_pred.get("confidence") or 0.85) * 35)))
            payload_findings.append(str(dns_pred["label"]))

        # Noise guard against isolated single-flow browser resets or early failed probes
        conn_state_upper = str(conn_rec.get("conn_state") or "").strip().upper()
        resp_bytes = safe_float(conn_rec.get("resp_bytes"), 0.0)
        service_lower = str(conn_rec.get("service") or "").strip().lower()
        dur = safe_float(conn_rec.get("duration"), 0.0)
        orig_pkts_cnt = safe_int(conn_rec.get("orig_pkts"), 0)
        total_pkts = orig_pkts_cnt + safe_int(conn_rec.get("resp_pkts"), 0)
        pps = total_pkts / max(dur, 0.001)

        # Stratum cryptojacking flow heuristic (long-lived bidirectional mining pool channel)
        if (
            resp_p in _MINING_PORTS
            and str(conn_rec.get("proto") or "tcp").lower() == "tcp"
            and dur >= 10.0
            and orig_bytes >= 100.0
            and resp_bytes >= 100.0
            and orig_pkts_cnt >= 6
        ):
            behavioral_findings.append(
                {
                    "behavior": "cryptojacking_stratum",
                    "score": 40,
                    "confidence": 0.91,
                    "mitre": "T1496",
                    "evidence": {
                        "dst_ip": resp_h,
                        "dst_port": resp_p,
                        "duration": dur,
                        "orig_bytes": orig_bytes,
                        "resp_bytes": resp_bytes,
                    },
                }
            )
        xgb_label_eff = xgb_label
        if xgb_label_eff != "Benign":
            if confidence < 0.65 and not behavioral_findings and payload_score == 0:
                xgb_label_eff = "Benign"
            elif (
                orig_bytes == 0.0
                and resp_bytes == 0.0
                and conn_state_upper in ("REJ", "S0", "RSTO", "RSTOS0", "SH")
                and int(source_activity.get("flow_count") or 0) < 5
                and not behavioral_findings
                and payload_score == 0
            ):
                # Do not fire isolated 0-byte failed connection probes prematurely;
                # let them accumulate into multi_port_service_scan or connection burst.
                xgb_label_eff = "Benign"
            elif (
                not behavioral_findings
                and payload_score == 0
                and xgb_label_eff in _OUTBOUND_FP_LABELS
                and _is_private_to_public(orig_h, resp_h)
                and (
                    xgb_label_eff == "Lateral_Movement"
                    or (
                        (resp_p in _ROUTINE_OUTBOUND_PORTS or service_lower in _ROUTINE_OUTBOUND_SERVICES)
                        and conn_state_upper in ("SF", "S1", "S2", "S3", "ESTAB", "OTH", "S0")
                        and orig_bytes < 250_000
                        and total_pkts < 500
                        and pps < 500.0
                    )
                )
            ):
                xgb_label_eff = "Benign"
            elif (
                xgb_label_eff in ("Reconnaissance", "Brute_Force", "Lateral_Movement")
                and int(source_activity.get("flow_count") or 0) <= 2
                and not behavioral_findings
                and payload_score == 0
                and confidence < 0.88
            ):
                xgb_label_eff = "Benign"

        payload_result = {
            "status": "analyzed" if payload_findings else "not_analyzed",
            "score": payload_score,
            "findings": payload_findings,
        }
        corr_summary = correlate(
            {"label": xgb_label_eff, "confidence": confidence},
            payload_result=payload_result,
            behavioral_findings=behavioral_findings,
        )

        if (xgb_label_eff != "Benign" and confidence >= 0.80) or payload_score > 0:
            decision = "ALERT"
            final_label = xgb_label_eff if xgb_label_eff != "Benign" else (
                "Web_Exploitation" if l2_dict else "Benign"
            )
            alert_confidence = confidence
            retained_reason = None
        elif xgb_label_eff != "Benign" and confidence >= 0.60:
            decision = "REVIEW"
            final_label = xgb_label_eff
            alert_confidence = confidence
            retained_reason = "medium_confidence_zeek_flow"
        elif behavioral_findings:
            decision = "BEHAVIOR_ALERT"
            final_label, beh_conf = _behavior_soc_label(behavioral_findings)
            alert_confidence = max(confidence, beh_conf)
            retained_reason = f"behavior_{behavioral_findings[0].get('behavior', 'anomaly')}"
            corr_summary = correlate(
                {"label": final_label, "confidence": alert_confidence},
                payload_result=payload_result,
                behavioral_findings=behavioral_findings,
            )
        else:
            return None

        # Suppress redundant conn alert when HTTP worker already alerted on this source/target pair
        behavior_names = [str(b.get("behavior")) for b in behavioral_findings if isinstance(b, dict)]
        if (
            not behavior_names
            and (resp_p in _HTTP_PORTS or service_lower == "http")
            and self.correlator.has_recent_http_alert(orig_h, resp_h)
        ):
            return None
        if (
            not behavior_names
            and (resp_p in (53, 5354) or service_lower == "dns")
            and self.correlator.has_recent_dns_alert(orig_h, resp_h)
        ):
            return None

        # Burst deduplication so port scans / floods emit 1 consolidated alert per wave
        if behavior_names:
            dedup_target = str(source_activity.get("top_port_scan_target") or resp_h)
            dedup_cat = f"behavior:{behavior_names[0]}"
        else:
            dedup_target = resp_h
            dedup_cat = f"flow:{final_label}"

        if self.correlator.should_suppress_burst(orig_h, dedup_target, dedup_cat):
            return None

        alert_id, _, _ = self.correlator.build_and_persist_alert(
            decision=decision,
            label=final_label,
            confidence=alert_confidence,
            conn_or_record=conn_rec,
            correlation_summary=corr_summary,
            behavioral_findings=behavioral_findings,
            source_activity=source_activity,
            layer2=l2_dict,
            http_evidence=http_evidence,
            dns_evidence=dns_evidence,
            top_predictions=top_3,
            retained_reason=retained_reason,
        )
        if uid:
            self.correlator.mark_uid_alerted(uid, alert_id)

        self.bus.publish(STREAM_PENDING_VALIDATION, {"alert_id": alert_id})
        q_len = self.bus.pending_count(STREAM_PENDING_VALIDATION, "cg:llm")
        print(
            f"[CONN ALERT] {orig_h} -> {resp_h}:{resp_p} | {decision} {final_label} ({alert_confidence:.2f}) | "
            f"beh={','.join(behavior_names) or '-'} | {alert_id} | llm_queue={q_len}",
            flush=True,
        )
        self.bus.notify_alert(
            {
                "alert_id": alert_id,
                "decision": decision,
                "label": final_label,
                "confidence": round(alert_confidence, 4),
                "src_ip": orig_h,
                "dst_ip": resp_h,
                "status": "queued",
                "llm_queue": q_len,
            }
        )
        return alert_id

    def process_batch(self, records: Sequence[Mapping[str, Any]]) -> list[str | None]:
        """Score a batch of conn records with a single vectorized inplace_predict call."""
        results: list[str | None] = [None] * len(records)
        prepared: list[tuple[int, Mapping[str, Any], str, str, str, int, float, dict[str, Any], dict[str, Any], list[dict[str, Any]]]] = []
        vecs: list[list[float]] = []

        for idx, conn_rec in enumerate(records):
            uid = str(conn_rec.get("uid") or "")
            orig_h = str(conn_rec.get("id.orig_h") or conn_rec.get("src_ip") or "0.0.0.0")
            resp_h = str(conn_rec.get("id.resp_h") or conn_rec.get("dst_ip") or "0.0.0.0")
            resp_p = safe_int(conn_rec.get("id.resp_p") or conn_rec.get("dst_port"), 0)
            orig_bytes = safe_float(conn_rec.get("orig_bytes"), 0.0)

            if uid:
                self.correlator.store_conn_record(uid, conn_rec)

            if (
                resp_h in _MULTICAST_NOISE_IPS
                or resp_h.startswith("ff02:")
                or resp_p == 5353
            ) and orig_bytes < 2000:
                continue

            window_stats, source_activity, behavioral_findings = self.correlator.update_conn_window(conn_rec)
            vecs.append(extract_conn_vector(conn_rec, window_stats=window_stats))
            prepared.append(
                (idx, conn_rec, uid, orig_h, resp_h, resp_p, orig_bytes, window_stats, source_activity, behavioral_findings)
            )

        if not vecs:
            return results

        prob_matrix = fast_predict_proba(self.model, np.asarray(vecs, dtype=np.float32))
        for row_i, (orig_idx, conn_rec, uid, orig_h, resp_h, resp_p, orig_bytes, window_stats, source_activity, behavioral_findings) in enumerate(prepared):
            results[orig_idx] = self._finalize_record(
                conn_rec, uid, orig_h, resp_h, resp_p, orig_bytes, window_stats, source_activity, behavioral_findings, prob_matrix[row_i]
            )
        return results

    def process_one(self, conn_rec: Mapping[str, Any]) -> str | None:
        return self.process_batch([conn_rec])[0]

    def run_batch(self, count: int = 128, block_ms: int = 200) -> int:
        messages = self.bus.read_group(
            STREAM_ZEEK_CONN, CONSUMER_GROUP, self.consumer_name, count=count, block_ms=block_ms
        )
        if not messages:
            return 0
        ack_ids = [msg_id for msg_id, _ in messages]
        payloads = [payload for _, payload in messages]
        try:
            self.process_batch(payloads)
        finally:
            self.bus.ack(STREAM_ZEEK_CONN, CONSUMER_GROUP, *ack_ids)
        return len(messages)

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        stop = stop_event or threading.Event()
        while not stop.is_set():
            try:
                self.run_batch(count=128, block_ms=200)
            except Exception as exc:
                print(f"[conn_worker error] {exc!r}")
                stop.wait(1.0)
