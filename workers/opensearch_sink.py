"""
workers/opensearch_sink.py
==========================
Phase 2 Threat-Hunting Sink Worker: consumes `alerts:enriched` and indexes full
SOC alert documents into OpenSearch / Elasticsearch via idempotent `_bulk` NDJSON
requests with daily index rollover and DLQ persistence on persistent failures.
"""

from __future__ import annotations

import base64
import json
import os
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.event_bus import STREAM_ALERTS_ENRICHED, EventBus

DEFAULT_ALERTS_DIR = BASE_DIR / "alerts"
DEFAULT_DLQ_PATH = BASE_DIR / "logs" / "opensearch_dlq.jsonl"
CONSUMER_GROUP = "cg:opensearch"


class OpenSearchSinkWorker:
    """Indexes enriched SOC alerts into OpenSearch/Elasticsearch via `_bulk`."""

    def __init__(
        self,
        bus: EventBus,
        opensearch_url: str | None = None,
        index_prefix: str | None = None,
        alerts_dir: Path | str = DEFAULT_ALERTS_DIR,
        dlq_path: Path | str = DEFAULT_DLQ_PATH,
        username: str | None = None,
        password: str | None = None,
        api_key: str | None = None,
        verify_certs: bool | None = None,
        batch_size: int = 50,
        max_retries: int = 2,
        post_fn: Callable[[str, dict[str, str], bytes], tuple[int, str]] | None = None,
        consumer_name: str = "opensearch-sink-1",
    ) -> None:
        self.bus = bus
        self.opensearch_url = (
            opensearch_url or os.getenv("OPENSEARCH_URL", "https://127.0.0.1:9200")
        ).strip().rstrip("/")
        self.index_prefix = (
            index_prefix or os.getenv("OPENSEARCH_INDEX_PREFIX", "mitre-soc-alerts")
        ).strip()
        self.alerts_dir = Path(alerts_dir)
        self.dlq_path = Path(dlq_path)
        self.username = username if username is not None else os.getenv("OPENSEARCH_USER", "")
        self.password = password if password is not None else os.getenv("OPENSEARCH_PASSWORD", "")
        self.api_key = api_key if api_key is not None else os.getenv("OPENSEARCH_API_KEY", "")
        if verify_certs is None:
            verify_certs = os.getenv("OPENSEARCH_VERIFY_CERTS", "1").strip().lower() not in ("0", "false", "no")
        self.verify_certs = bool(verify_certs)
        self.batch_size = max(1, int(batch_size))
        self.max_retries = max(0, int(max_retries))
        self._post_fn = post_fn
        self.consumer_name = consumer_name
        self._dlq_lock = threading.Lock()
        self.bus.ensure_group(STREAM_ALERTS_ENRICHED, CONSUMER_GROUP)

    def _build_headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/x-ndjson"}
        if self.api_key:
            headers["Authorization"] = f"ApiKey {self.api_key}"
        elif self.username and self.password:
            creds = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {creds}"
        return headers

    def _default_post(self, url: str, headers: dict[str, str], body: bytes) -> tuple[int, str]:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"Unsupported OpenSearch URL scheme: {url!r}")
        ctx = None
        if parsed.scheme == "https":
            ctx = ssl.create_default_context()
            if not self.verify_certs:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10, context=ctx) as resp:
                return int(getattr(resp, "status", 200)), resp.read().decode("utf-8", errors="ignore")
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="ignore") if hasattr(exc, "read") else str(exc)
            return int(exc.code), err_body

    def _enrich_doc(self, summary: Mapping[str, Any]) -> dict[str, Any]:
        doc = dict(summary)
        alert_id = str(doc.get("alert_id") or "").strip()
        if alert_id:
            safe_name = Path(alert_id).name
            if not safe_name.endswith(".json"):
                safe_name = f"{safe_name}.json"
            alerts_root = self.alerts_dir.resolve()
            alert_path = (alerts_root / safe_name).resolve()
            if alert_path.parent == alerts_root and alert_path.is_file():
                try:
                    full_data = json.loads(alert_path.read_text(encoding="utf-8"))
                    if isinstance(full_data, dict):
                        full_data.setdefault("alert_id", alert_id)
                        return full_data
                except (OSError, json.JSONDecodeError):
                    pass
        return doc

    def _daily_index(self, doc: Mapping[str, Any]) -> str:
        raw_ts = doc.get("timestamp") or doc.get("notified_at")
        try:
            ts_val = float(raw_ts) if raw_ts is not None else time.time()
        except (TypeError, ValueError):
            ts_val = time.time()
        date_str = datetime.fromtimestamp(ts_val, tz=timezone.utc).strftime("%Y.%m.%d")
        return f"{self.index_prefix}-{date_str}"

    def build_bulk_payload(self, docs: Sequence[Mapping[str, Any]]) -> bytes:
        lines: list[str] = []
        for doc in docs:
            index_name = self._daily_index(doc)
            meta: dict[str, Any] = {"_index": index_name}
            doc_id = str(doc.get("alert_id") or "").strip()
            if doc_id:
                meta["_id"] = doc_id
            lines.append(json.dumps({"index": meta}, ensure_ascii=False))
            lines.append(json.dumps(dict(doc), ensure_ascii=False, default=str))
        return ("\n".join(lines) + "\n").encode("utf-8")

    def _write_dlq(self, docs: Sequence[Mapping[str, Any]], reason: str) -> None:
        if not docs:
            return
        with self._dlq_lock:
            self.dlq_path.parent.mkdir(parents=True, exist_ok=True)
            with self.dlq_path.open("a", encoding="utf-8") as fp:
                for doc in docs:
                    fp.write(
                        json.dumps(
                            {"dlq_reason": reason, "failed_at": time.time(), "document": dict(doc)},
                            ensure_ascii=False,
                            default=str,
                        )
                        + "\n"
                    )

    @staticmethod
    def _bulk_failed_indices(status: int, resp_text: str, count: int) -> list[int]:
        if status >= 300:
            return list(range(count))
        try:
            body = json.loads(resp_text) if resp_text else {}
        except json.JSONDecodeError:
            return []
        if not isinstance(body, dict) or not body.get("errors"):
            return []
        failed: list[int] = []
        for idx, item in enumerate(body.get("items") or []):
            if isinstance(item, dict):
                action_res = next(iter(item.values()), {})
                if isinstance(action_res, dict) and action_res.get("error"):
                    failed.append(idx)
        return failed

    def flush_docs(self, summaries: Sequence[Mapping[str, Any]]) -> int:
        if not summaries:
            return 0
        docs = [self._enrich_doc(s) for s in summaries]
        indexed_total = 0
        post = self._post_fn or self._default_post
        bulk_url = f"{self.opensearch_url}/_bulk"
        headers = self._build_headers()

        for start in range(0, len(docs), self.batch_size):
            chunk = docs[start : start + self.batch_size]
            body = self.build_bulk_payload(chunk)
            last_err = ""
            succeeded = False
            for attempt in range(self.max_retries + 1):
                try:
                    status, resp_text = post(bulk_url, headers, body)
                    failed_idx = self._bulk_failed_indices(status, resp_text, len(chunk))
                    if not failed_idx:
                        indexed_total += len(chunk)
                        succeeded = True
                        break
                    last_err = f"status={status} failed_items={len(failed_idx)}"
                except Exception as exc:
                    last_err = repr(exc)
                if attempt < self.max_retries:
                    time.sleep(0.1 * (attempt + 1))
            if not succeeded:
                self._write_dlq(chunk, last_err or "bulk_index_failed")
        return indexed_total

    def run_batch(self, count: int = 64, block_ms: int = 500) -> int:
        messages = self.bus.read_group(
            STREAM_ALERTS_ENRICHED, CONSUMER_GROUP, self.consumer_name, count=count, block_ms=block_ms
        )
        if not messages:
            return 0
        summaries = [payload for _, payload in messages]
        ack_ids = [msg_id for msg_id, _ in messages]
        self.flush_docs(summaries)
        self.bus.ack(STREAM_ALERTS_ENRICHED, CONSUMER_GROUP, *ack_ids)
        return len(messages)

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        stop = stop_event or threading.Event()
        while not stop.is_set():
            try:
                self.run_batch(count=64, block_ms=500)
            except Exception as exc:
                print(f"[opensearch_sink error] {exc!r}")
                stop.wait(1.0)
