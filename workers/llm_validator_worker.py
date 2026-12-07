"""
workers/llm_validator_worker.py
===============================
Consumes `alerts:pending_validation` Redis Stream, runs blind validation via
`qwen35-uncensored:latest` (or 0ms signature fast-path), enriches MITRE ATT&CK
(auto or on-demand) + hybrid SOAR action plan, updates `alerts/<alert_id>.json`
atomically, and notifies SSE subscribers.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Mapping

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.action_agent import run_action_agent, skipped_action
from core.event_bus import STREAM_PENDING_VALIDATION, RedisStreamBus
from core.mitre_runner import run_mitre_from_alert, safe_json_value, skipped_mitre
from core.threat_validator import context_from_alert, is_attack_verdict, validate_threat

DEFAULT_ALERTS_DIR = BASE_DIR / "alerts"
CONSUMER_GROUP = "cg:llm"
ATTACK_MIN_CONFIDENCE = 0.80


class LlmValidatorWorker:
    """Async background Threat Validator + MITRE/SOAR enrichment worker."""

    def __init__(
        self,
        bus: RedisStreamBus,
        alerts_dir: Path | str = DEFAULT_ALERTS_DIR,
        mitre_mode: str | None = None,
        consumer_name: str = "llm-worker-1",
    ) -> None:
        self.bus = bus
        self.alerts_dir = Path(alerts_dir)
        self.mitre_mode = str(mitre_mode or os.getenv("MITRE_MODE", "on_demand")).strip().lower()
        self.consumer_name = consumer_name
        self.bus.ensure_group(STREAM_PENDING_VALIDATION, CONSUMER_GROUP)

    def process_one(
        self,
        task_msg: Mapping[str, Any],
        ack_msg_id: str | None = None,
    ) -> dict[str, Any] | None:
        alert_id = str(task_msg.get("alert_id") or "").strip()
        if not alert_id:
            return None

        safe_name = Path(alert_id).name
        if not safe_name.endswith(".json"):
            safe_name = f"{safe_name}.json"
        alerts_root = self.alerts_dir.resolve()
        alert_path = (alerts_root / safe_name).resolve()
        if alert_path.parent != alerts_root or not alert_path.is_file():
            return None

        try:
            alert_data = json.loads(alert_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

        ctx = context_from_alert(alert_data)
        validation = validate_threat(ctx)
        alert_data["threat_validation"] = validation
        alert_data["final_verdict"] = validation.get("verdict") or "Unvalidated"

        if is_attack_verdict(validation, ATTACK_MIN_CONFIDENCE):
            if self.mitre_mode == "auto":
                alert_data["mitre_analysis"] = run_mitre_from_alert(alert_data, validation=validation)
            else:
                alert_data["mitre_analysis"] = skipped_mitre(
                    "deferred",
                    "awaiting_user_request",
                    "Attack confirmed. Use 'MITRE Eşle' on the dashboard.",
                )
            alert_data["action_response"] = run_action_agent(alert_data)
        else:
            verdict = validation.get("verdict") or "Unvalidated"
            alert_data["mitre_analysis"] = skipped_mitre(
                "skipped",
                f"validator_{verdict.lower().replace(' ', '_')}",
                f"Validator verdict ({verdict}) did not pass MITRE attack threshold.",
            )
            alert_data["action_response"] = skipped_action(
                "skipped",
                f"validator_{verdict.lower().replace(' ', '_')}",
                f"SOAR action skipped for {verdict} verdict.",
            )

        tmp_path = alert_path.with_suffix(".json.tmp")
        tmp_path.write_text(
            json.dumps(safe_json_value(alert_data), indent=2, ensure_ascii=False, default=str),
            encoding="utf-8",
        )
        tmp_path.replace(alert_path)
        if ack_msg_id:
            self.bus.ack(STREAM_PENDING_VALIDATION, CONSUMER_GROUP, ack_msg_id)
        q_len = self.bus.pending_count(STREAM_PENDING_VALIDATION, CONSUMER_GROUP)
        print(
            f"[VALIDATOR]  {Path(alert_id).stem} | verdict={alert_data.get('final_verdict')} "
            f"({float(validation.get('confidence') or 0) * 100:.0f}%) | "
            f"{float((validation.get('timing') or {}).get('seconds', 0.0)):.2f}s | "
            f"soar={(alert_data.get('action_response') or {}).get('status')} | llm_queue={q_len}",
            flush=True,
        )

        self.bus.notify_alert(
            {
                "alert_id": Path(alert_id).stem,
                "status": "validated",
                "verdict": alert_data.get("final_verdict"),
                "validation_confidence": validation.get("confidence"),
                "model": validation.get("model"),
                "llm_queue": q_len,
            }
        )
        return alert_data

    def run_batch(self, count: int = 1, block_ms: int = 500) -> int:
        messages = self.bus.read_group(
            STREAM_PENDING_VALIDATION, CONSUMER_GROUP, self.consumer_name, count=count, block_ms=block_ms
        )
        if not messages:
            return 0
        for msg_id, payload in messages:
            try:
                self.process_one(payload, ack_msg_id=msg_id)
            finally:
                self.bus.ack(STREAM_PENDING_VALIDATION, CONSUMER_GROUP, msg_id)
        return len(messages)

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        stop = stop_event or threading.Event()
        while not stop.is_set():
            try:
                self.run_batch(count=1, block_ms=500)
            except Exception as exc:
                print(f"[llm_worker error] {exc!r}")
                stop.wait(1.0)
