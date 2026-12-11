"""
workers/dns_worker.py
=====================
Consumes `zeek:dns` Redis Stream, updates Redis 60s NXDOMAIN telemetry, scores
queries with `models/dns_zeek_detector_v2.joblib` (`Benign`, `DGA_Botnet`,
`DNS_Tunneling_Exfil`), stores correlated evidence in `zeek:uid:{uid}`, and
raises alerts for DNS tunneling / DGA botnets.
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
    STREAM_ZEEK_DNS,
    EventBus,
)
from core.redis_correlator import RedisCorrelator
from core.zeek_features import (
    DNS_12_FEATURES,
    extract_dns_vector,
    fast_predict_proba,
    is_mining_domain,
    safe_float,
)

DEFAULT_DNS_MODEL = BASE_DIR / "models" / "dns_zeek_detector_v2.joblib"
CONSUMER_GROUP = "cg:dns"
ALERT_CONFIDENCE_THRESHOLD = 0.78

_AMP_QTYPES = frozenset({"ANY", "DNSKEY", "RRSIG"})
_CDN_FLUX_ALLOWLIST = (
    ".cloudfront.net", ".akamaiedge.net", ".akadns.net", ".googleapis.com",
    ".fastly.net", ".edgekey.net", ".azureedge.net", ".amazonaws.com", ".cloudflare.net",
)


def _registrable_domain(fqdn: str) -> str:
    parts = [p for p in str(fqdn).strip().strip(".").lower().split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else (parts[0] if parts else "unknown")


def _is_local_discovery_query(query: str) -> bool:
    q = query.strip().strip(".").lower()
    if not q or "." not in q:
        return True
    return q.endswith((".local", ".arpa", ".lan", ".home", ".internal"))


def _extract_ip_answers(raw_answers: Any) -> list[str]:
    if not isinstance(raw_answers, list):
        return []
    ips: list[str] = []
    for item in raw_answers:
        s = str(item).strip()
        try:
            ipaddress.ip_address(s)
            ips.append(s)
        except ValueError:
            continue
    return ips


class DnsWorker:
    """Stream worker for Zeek dns.log DGA, Tunneling, Amplification, Fast-Flux & Mining detection."""

    def __init__(
        self,
        bus: EventBus,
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
        self._class_labels = [str(v) for v in self.label_encoder.classes_]
        self.features = list(artifact.get("features") or DNS_12_FEATURES)
        self.bus.ensure_group(STREAM_ZEEK_DNS, CONSUMER_GROUP)

    def _window_add(self, key: str, member: str, ts: float, window_sec: int = 60) -> list[str]:
        cutoff = ts - window_sec
        pipe = self.correlator.redis.pipeline()
        pipe.zadd(key, {member: ts})
        pipe.zremrangebyscore(key, "-inf", f"({cutoff}")
        pipe.zrange(key, 0, -1)
        pipe.expire(key, max(120, window_sec * 2))
        _, _, members, _ = pipe.execute()
        return [str(m) for m in (members or [])]

    def _finalize_dns(
        self,
        dns_rec: Mapping[str, Any],
        query: str,
        uid: str,
        orig_h: str,
        resp_h: str,
        qtype_name: str,
        rcode_name: str,
        ts: float,
        nxd_ratio: float,
        probs: np.ndarray,
    ) -> str | None:
        best_idx = int(np.argmax(probs))
        pred_label = self._class_labels[best_idx]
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

        soc_label: str | None = None
        behavior_name: str | None = None
        mitre_id: str | None = None
        dedup_target: str | None = None
        dedup_cat: str | None = None
        extra_evidence: dict[str, Any] = {}

        # Rule A: Cryptojacking Mining Pool DNS
        if is_mining_domain(query):
            soc_label = "Cryptojacking"
            behavior_name = "cryptojacking_mining"
            mitre_id = "T1496"
            pred_label = "Cryptojacking_Mining"
            pred_conf = max(pred_conf, 0.96)
            dedup_target = _registrable_domain(query)
            dedup_cat = "dns:mining"

        # Rule B: DNS Amplification / Reflection (ANY/DNSKEY/RRSIG bursts)
        elif qtype_name.upper() in _AMP_QTYPES:
            amp_hits = self._window_add(f"zeek:win:dns_amp:{orig_h}", f"{uid or ts}|{query[:40]}", ts, 60)
            ans_list = dns_rec.get("answers") if isinstance(dns_rec.get("answers"), list) else []
            if len(amp_hits) >= 4 or len(ans_list) >= 5:
                soc_label = "DoS_DDoS"
                behavior_name = "dns_amplification_dos"
                mitre_id = "T1498.002"
                pred_label = "DNS_Amplification"
                pred_conf = max(pred_conf, 0.92)
                dedup_target = resp_h
                dedup_cat = "dns:amp"
                extra_evidence = {"amp_queries_60s": len(amp_hits), "answer_count": len(ans_list)}

        # Rule C: Fast-Flux C2 (low TTL + >= 5 distinct IPs for non-CDN domain)
        if soc_label is None and not query.endswith(_CDN_FLUX_ALLOWLIST):
            ans_ips = _extract_ip_answers(dns_rec.get("answers"))
            raw_ttls = dns_rec.get("TTLs") if isinstance(dns_rec.get("TTLs"), list) else []
            ttls = [safe_float(t, 9999.0) for t in raw_ttls if t is not None]
            min_ttl = min(ttls) if ttls else 9999.0
            if ans_ips and min_ttl <= 120.0:
                flux_members = []
                for ip in ans_ips:
                    flux_members = self._window_add(f"zeek:win:dns_flux:{query}", ip, ts, 120)
                if len(set(flux_members)) >= 5:
                    soc_label = "C2_Beaconing"
                    behavior_name = "dns_fast_flux_c2"
                    mitre_id = "T1568.001"
                    pred_label = "DNS_FastFlux_C2"
                    pred_conf = max(pred_conf, 0.91)
                    dedup_target = query[:64]
                    dedup_cat = "dns:fast_flux"
                    extra_evidence = {"min_ttl": min_ttl, "distinct_ips_120s": len(set(flux_members))}

        # Rule D: Existing ML DGA_Botnet / DNS_Tunneling_Exfil
        if soc_label is None:
            if pred_label not in ("DGA_Botnet", "DNS_Tunneling_Exfil") or pred_conf < self.confidence_threshold:
                return None
            if pred_label == "DGA_Botnet":
                soc_label = "C2_Beaconing"
                behavior_name = "dga_domain_generation"
                mitre_id = "T1568.002"
                dedup_target = "dga_burst"
            else:
                soc_label = "Exfiltration"
                behavior_name = "dns_tunneling_exfiltration"
                mitre_id = "T1048.003"
                dedup_target = _registrable_domain(query)
            dedup_cat = f"dns:{pred_label}"

        if self.correlator.is_uid_alerted(uid):
            return None

        if self.correlator.should_suppress_burst(orig_h, dedup_target or _registrable_domain(query), dedup_cat or f"dns:{pred_label}"):
            return None

        ev_payload = {**dns_evidence, **extra_evidence}
        behavioral_findings = [
            {
                "behavior": behavior_name,
                "score": 38,
                "confidence": round(pred_conf, 3),
                "mitre": mitre_id,
                "evidence": ev_payload,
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
            source_activity={"nxdomain_ratio_60s": nxd_ratio, **extra_evidence},
            dns_evidence=ev_payload,
            retained_reason=f"zeek_dns_{pred_label}",
        )
        self.correlator.mark_uid_alerted(uid, alert_id)
        self.correlator.mark_dns_source_alerted(orig_h, resp_h)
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

    def process_batch(self, records: Sequence[Mapping[str, Any]]) -> list[str | None]:
        """Vectorized batch DNS classification using inplace_predict."""
        results: list[str | None] = [None] * len(records)
        prepared: list[tuple[int, Mapping[str, Any], str, str, str, str, str, str, float, float]] = []
        vecs: list[list[float]] = []

        for idx, dns_rec in enumerate(records):
            query = str(dns_rec.get("query") or "").strip().lower()
            if _is_local_discovery_query(query):
                continue
            uid = str(dns_rec.get("uid") or "")
            orig_h = str(dns_rec.get("id.orig_h") or dns_rec.get("src_ip") or "0.0.0.0")
            resp_h = str(dns_rec.get("id.resp_h") or dns_rec.get("dst_ip") or "0.0.0.0")
            qtype_name = str(dns_rec.get("qtype_name") or "A")
            rcode_name = str(dns_rec.get("rcode_name") or "NOERROR")
            ts = safe_float(dns_rec.get("ts"), time.time(), non_negative=False)

            nxd_ratio = self.correlator.update_dns_window(orig_h, ts, rcode_name, uid=uid)
            vecs.append(
                extract_dns_vector(
                    query=query,
                    qtype_name=qtype_name,
                    rcode_name=rcode_name,
                    nxdomain_ratio_60s=nxd_ratio,
                )
            )
            prepared.append((idx, dns_rec, query, uid, orig_h, resp_h, qtype_name, rcode_name, ts, nxd_ratio))

        if not vecs:
            return results

        prob_matrix = fast_predict_proba(self.model, np.asarray(vecs, dtype=np.float32))
        for row_i, (orig_idx, dns_rec, query, uid, orig_h, resp_h, qtype_name, rcode_name, ts, nxd_ratio) in enumerate(prepared):
            results[orig_idx] = self._finalize_dns(
                dns_rec, query, uid, orig_h, resp_h, qtype_name, rcode_name, ts, nxd_ratio, prob_matrix[row_i]
            )
        return results

    def process_one(self, dns_rec: Mapping[str, Any]) -> str | None:
        return self.process_batch([dns_rec])[0]

    def run_batch(self, count: int = 128, block_ms: int = 200) -> int:
        messages = self.bus.read_group(
            STREAM_ZEEK_DNS, CONSUMER_GROUP, self.consumer_name, count=count, block_ms=block_ms
        )
        if not messages:
            return 0
        ack_ids = [msg_id for msg_id, _ in messages]
        payloads = [payload for _, payload in messages]
        try:
            self.process_batch(payloads)
        finally:
            self.bus.ack(STREAM_ZEEK_DNS, CONSUMER_GROUP, *ack_ids)
        return len(messages)

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        stop = stop_event or threading.Event()
        while not stop.is_set():
            try:
                self.run_batch(count=128, block_ms=200)
            except Exception as exc:
                print(f"[dns_worker error] {exc!r}")
                stop.wait(1.0)
