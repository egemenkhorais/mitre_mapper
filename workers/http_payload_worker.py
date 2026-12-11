"""
workers/http_payload_worker.py
==============================
Consumes `zeek:http` Redis Stream, formats URI + headers + captured 2KB POST
body (`zeek/http_post_body.zeek`), runs `Layer2PayloadClassifier`, stores
correlated evidence under `zeek:uid:{uid}`, and raises immediate alerts for
confirmed HTTP/Web exploits.
"""

from __future__ import annotations

import re
import sys
import time
import threading
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import unquote_plus

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.correlation_engine import correlate
from core.event_bus import (
    STREAM_PENDING_VALIDATION,
    STREAM_ZEEK_HTTP,
    EventBus,
)
from core.layer2_runtime import Layer2PayloadClassifier, Layer2Result
from core.redis_correlator import RedisCorrelator
from core.zeek_features import safe_float, safe_int

DEFAULT_HTTP_MODEL = BASE_DIR / "models" / "http_zeek_tfidf_v2.joblib"
CONSUMER_GROUP = "cg:http"


_DASH_PATHS = {
    "/", "/index.html", "/dashboard.html", "/favicon.ico", "/api/health",
    "/api/alerts", "/api/stats", "/api/matrix", "/api/mappings",
    "/api/navigator", "/api/stream",
}
_DASH_QUERY_RE = re.compile(r"(limit=\d+|force=[01]|[\s&])*")


def _is_benign_dashboard_request(path: str, query: str, post_body: str) -> bool:
    if post_body:
        return False
    p = path or "/"
    if not (p in _DASH_PATHS or p.startswith("/api/alerts/") or p.startswith("/api/technique/")):
        return False
    return bool(_DASH_QUERY_RE.fullmatch(query or ""))


def _split_uri(uri: str) -> tuple[str, str]:
    raw = str(uri or "/")
    if "?" in raw:
        p, q = raw.split("?", 1)
        return p or "/", q
    return raw or "/", ""


class HttpPayloadWorker:
    """Stream worker for Zeek http.log deep inspection."""

    def __init__(
        self,
        bus: EventBus,
        correlator: RedisCorrelator,
        model_path: Path | str = DEFAULT_HTTP_MODEL,
        confidence_threshold: float = 0.75,
        consumer_name: str = "http-worker-1",
    ) -> None:
        self.bus = bus
        self.correlator = correlator
        self.consumer_name = consumer_name
        resolved = Path(model_path)
        if not resolved.exists():
            resolved = BASE_DIR / "models" / "payload_attack_classifier_v2.joblib"
        self.classifier = Layer2PayloadClassifier(
            model_path=resolved,
            confidence_threshold=confidence_threshold,
        )
        self.bus.ensure_group(STREAM_ZEEK_HTTP, CONSUMER_GROUP)

    def _build_http_evidence(self, http_rec: Mapping[str, Any]) -> tuple[dict[str, Any], str, str, str, dict[str, str]]:
        method = str(http_rec.get("method") or "GET").upper()
        uri = str(http_rec.get("uri") or "/")
        path, query = _split_uri(uri)
        host = str(http_rec.get("host") or "")
        ua = str(http_rec.get("user_agent") or "")
        referer = str(http_rec.get("referrer") or "")
        post_body = str(http_rec.get("post_body") or "")
        status_code = http_rec.get("status_code")
        status_msg = str(http_rec.get("status_msg") or "").strip()

        headers: dict[str, str] = {}
        if ua:
            headers["user-agent"] = ua
        if referer:
            headers["referer"] = referer
        mime = http_rec.get("orig_mime_types")
        if isinstance(mime, list) and mime:
            headers["content-type"] = str(mime[0])

        req_lines = [f"{method} {uri} HTTP/1.1"]
        if host:
            req_lines.append(f"Host: {host}")
        if ua:
            req_lines.append(f"User-Agent: {ua}")
        if referer:
            req_lines.append(f"Referer: {referer}")
        raw_req = "\r\n".join(req_lines) + "\r\n\r\n" + post_body
        decoded_raw = unquote_plus(raw_req)

        resp_summary = ""
        if status_code is not None:
            resp_summary = f"{status_code} {status_msg}".strip()

        evidence = {
            "method": method,
            "path": path,
            "query": query,
            "host": host,
            "user_agent": ua,
            "post_body": post_body[:2048] if post_body else "",
            "body_preview": post_body[:512] if post_body else "",
            "response_summary": resp_summary,
            "status_codes": [int(status_code)] if isinstance(status_code, (int, float)) else [],
            "raw_request": raw_req[:3500],
            "decoded_raw_request": decoded_raw[:3500],
        }
        return evidence, method, path, query, headers

    def _finalize_http(
        self,
        http_rec: Mapping[str, Any],
        uid: str,
        orig_h: str,
        resp_h: str,
        evidence: dict[str, Any],
        ts_val: float,
        l2_res: Layer2Result,
    ) -> str | None:
        l2_dict = l2_res.to_dict()
        self.correlator.store_http_evidence(uid, evidence, l2_dict)
        http_activity, http_behaviors = self.correlator.update_http_window(orig_h, ts_val, uid, evidence)

        is_attack = (
            l2_res.status == "classified"
            and l2_res.label not in (None, "benign", "normal", "unknown_web_attack")
            and l2_res.score > 0
        )
        if not is_attack and not http_behaviors:
            return None

        if self.correlator.is_uid_alerted(uid):
            return None

        path = str(evidence.get("path") or "/")
        if is_attack:
            soc_label = "Web_Exploitation"
            dedup_cat = f"http:{l2_res.label}:{path}"
            reason_tag = str(l2_res.label)
        else:
            soc_label = str(http_behaviors[0].get("soc_label") or "Web_Exploitation")
            dedup_cat = f"http_beh:{http_behaviors[0]['behavior']}"
            reason_tag = str(http_behaviors[0]["behavior"])
        if self.correlator.should_suppress_burst(orig_h, resp_h, dedup_cat):
            return None

        conf = float(l2_res.confidence or 0.90) if is_attack else float(http_behaviors[0].get("confidence") or 0.90)
        bundle = self.correlator.get_uid_bundle(uid)
        merged_rec: dict[str, Any] = {"proto": "tcp"}
        if isinstance(bundle.get("conn"), dict):
            merged_rec.update(bundle["conn"])
        merged_rec.update(http_rec)
        merged_rec.setdefault("orig_ip_bytes", safe_int(http_rec.get("request_body_len"), 0) + len(evidence["raw_request"]))
        merged_rec.setdefault("resp_ip_bytes", safe_int(http_rec.get("response_body_len"), 0))
        merged_rec.setdefault("orig_pkts", 1)
        merged_rec.setdefault("resp_pkts", 1 if evidence["response_summary"] else 0)
        merged_rec.setdefault("ts", safe_float(http_rec.get("ts"), 0.0, non_negative=False))

        corr_summary = correlate(
            {"label": soc_label, "confidence": conf},
            payload_result={
                "status": "analyzed",
                "score": l2_res.score if is_attack else 0,
                "findings": [l2_res.label] if is_attack else [],
            },
            behavioral_findings=http_behaviors,
        )

        alert_id, _, _ = self.correlator.build_and_persist_alert(
            decision="ALERT",
            label=soc_label,
            confidence=conf,
            conn_or_record=merged_rec,
            correlation_summary=corr_summary,
            behavioral_findings=http_behaviors,
            source_activity=http_activity,
            layer2=l2_dict,
            http_evidence=evidence,
            retained_reason=f"zeek_http_{reason_tag}",
        )
        self.correlator.mark_uid_alerted(uid, alert_id)
        self.correlator.mark_http_source_alerted(orig_h, resp_h)
        self.bus.publish(STREAM_PENDING_VALIDATION, {"alert_id": alert_id})
        q_len = self.bus.pending_count(STREAM_PENDING_VALIDATION, "cg:llm")
        print(
            f"[HTTP ALERT] {orig_h} -> {resp_h} | {soc_label} ({reason_tag}) | conf={conf:.2f} | {alert_id} | llm_queue={q_len}",
            flush=True,
        )
        self.bus.notify_alert(
            {
                "alert_id": alert_id,
                "decision": "ALERT",
                "label": soc_label,
                "layer2_label": l2_res.label,
                "src_ip": orig_h,
                "dst_ip": resp_h,
                "status": "queued",
                "llm_queue": q_len,
            }
        )
        return alert_id

    def process_batch(self, records: Sequence[Mapping[str, Any]]) -> list[str | None]:
        """Vectorized batch HTTP payload classification + correlation."""
        results: list[str | None] = [None] * len(records)
        prepared: list[tuple[int, Mapping[str, Any], str, str, str, dict[str, Any], float]] = []
        clf_items: list[dict[str, Any]] = []

        for idx, http_rec in enumerate(records):
            uid = str(http_rec.get("uid") or "")
            orig_h = str(http_rec.get("id.orig_h") or http_rec.get("src_ip") or "0.0.0.0")
            resp_h = str(http_rec.get("id.resp_h") or http_rec.get("dst_ip") or "0.0.0.0")
            evidence, method, path, query, headers = self._build_http_evidence(http_rec)
            if _is_benign_dashboard_request(path, query, evidence.get("post_body") or ""):
                continue
            ts_val = safe_float(http_rec.get("ts"), 0.0, non_negative=False) or time.time()
            clf_items.append({
                "method": method,
                "path": path,
                "query": query or None,
                "body": evidence.get("post_body") or None,
                "headers": headers or None,
            })
            prepared.append((idx, http_rec, uid, orig_h, resp_h, evidence, ts_val))

        if not clf_items:
            return results

        l2_results = self.classifier.classify_http_batch(clf_items)
        for row_i, (orig_idx, http_rec, uid, orig_h, resp_h, evidence, ts_val) in enumerate(prepared):
            results[orig_idx] = self._finalize_http(
                http_rec, uid, orig_h, resp_h, evidence, ts_val, l2_results[row_i]
            )
        return results

    def process_one(self, http_rec: Mapping[str, Any]) -> str | None:
        return self.process_batch([http_rec])[0]

    def run_batch(self, count: int = 128, block_ms: int = 200) -> int:
        messages = self.bus.read_group(
            STREAM_ZEEK_HTTP, CONSUMER_GROUP, self.consumer_name, count=count, block_ms=block_ms
        )
        if not messages:
            return 0
        ack_ids = [msg_id for msg_id, _ in messages]
        payloads = [payload for _, payload in messages]
        try:
            self.process_batch(payloads)
        finally:
            self.bus.ack(STREAM_ZEEK_HTTP, CONSUMER_GROUP, *ack_ids)
        return len(messages)

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        stop = stop_event or threading.Event()
        while not stop.is_set():
            try:
                self.run_batch(count=128, block_ms=200)
            except Exception as exc:
                print(f"[http_worker error] {exc!r}")
                stop.wait(1.0)
