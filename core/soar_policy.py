"""
core/soar_policy.py
===================
3-Tier Blast-Radius Policy Engine, Human-in-the-Loop (HITL) Approval Queue,
and TTL Rollback Ledger for the Autonomous SOAR / MCP Action Agent.

Tiers:
  - Tier 0 (`auto_readonly`)   : Enrichment, rule generation, incident ticket creation
  - Tier 1 (`auto_reversible`) : Bounded TTL rate-limit / WAF / short public-IP block
                                 (only when high confidence, non-benign ASN, no prompt injection)
  - Tier 2 (`hitl_required`)   : Queued in `alerts/pending_actions.json` until an analyst
                                 explicitly approves via Dashboard or MCP (`approve` / `reject` / `rollback`)
"""

from __future__ import annotations

import ipaddress
import json
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Mapping

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_ALERTS_DIR = BASE_DIR / "alerts"

_queue_lock = threading.RLock()

TIER0_TOOLS = frozenset({"lookup_ip_intel", "inspect_local_context", "generate_detection_rules", "create_incident_case"})
TIER1_TOOLS = frozenset({"add_waf_rule", "rate_limit_source", "block_ip"})
TIER2_ONLY_TOOLS = frozenset({"isolate_endpoint", "deploy_canary_decoy"})


def _atomic_write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    tmp.replace(path)


def _read_list(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _is_global_public_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(str(ip_str or "").strip())
        return bool(ip_obj.is_global and not ip_obj.is_multicast)
    except ValueError:
        return False


class PolicyDecision(dict):
    """Structured outcome returned by PolicyEngine.evaluate()."""


class PolicyEngine:
    """Deterministic blast-radius guard enforcing Tier 0 / Tier 1 / Tier 2 HITL rules."""

    @staticmethod
    def evaluate(
        tool_name: str,
        params: Mapping[str, Any],
        *,
        confidence: float = 0.0,
        enrichment: Mapping[str, Any] | None = None,
        prompt_injection_detected: bool = False,
        force_auto: bool = False,
    ) -> dict[str, Any]:
        tool = str(tool_name or "").strip()
        enr = enrichment or {}
        src_intel = enr.get("src_intel") if isinstance(enr.get("src_intel"), Mapping) else {}
        dst_intel = enr.get("dst_intel") if isinstance(enr.get("dst_intel"), Mapping) else {}

        # Tier 0: Read-only & ticket/rule tools always allowed automatically
        if tool in TIER0_TOOLS:
            return {
                "tool": tool,
                "tier": 0,
                "decision": "auto_execute",
                "reason": "tier0_readonly_or_logging",
            }

        # Security guardrail: NEVER auto-execute containment when prompt injection is present
        if prompt_injection_detected:
            return {
                "tool": tool,
                "tier": 2,
                "decision": "require_hitl",
                "reason": "prompt_injection_detected_hitl_lock",
            }

        # Tier 2 only tools always require human approval
        if tool in TIER2_ONLY_TOOLS and not force_auto:
            return {
                "tool": tool,
                "tier": 2,
                "decision": "require_hitl",
                "reason": "high_impact_containment_requires_approval",
            }

        if tool == "block_ip":
            target_ip = str(params.get("ip") or "").strip()
            if not _is_global_public_ip(target_ip):
                return {
                    "tool": tool,
                    "tier": 2,
                    "decision": "deny",
                    "reason": "non_public_or_invalid_ip_blocked_by_policy",
                }
            if src_intel.get("benign_infra") or dst_intel.get("benign_infra") and src_intel.get("scope") != "public":
                return {
                    "tool": tool,
                    "tier": 2,
                    "decision": "require_hitl",
                    "reason": "known_benign_cdn_or_cloud_infra",
                }
            try:
                dur = int(params.get("duration_minutes") or 60)
            except (TypeError, ValueError):
                dur = 60
            if dur > 60 and not force_auto:
                return {
                    "tool": tool,
                    "tier": 2,
                    "decision": "require_hitl",
                    "reason": "block_duration_exceeds_tier1_60m_cap",
                }
            if confidence < 0.85 and not force_auto:
                return {
                    "tool": tool,
                    "tier": 2,
                    "decision": "require_hitl",
                    "reason": "confidence_below_tier1_auto_threshold",
                }
            return {
                "tool": tool,
                "tier": 1,
                "decision": "auto_execute",
                "reason": "tier1_reversible_public_ip_block",
                "ttl_minutes": max(5, min(60, dur)),
            }

        if tool in ("add_waf_rule", "rate_limit_source"):
            if tool == "rate_limit_source":
                target_ip = str(params.get("ip") or "").strip()
                if not _is_global_public_ip(target_ip):
                    return {
                        "tool": tool,
                        "tier": 2,
                        "decision": "require_hitl",
                        "reason": "internal_ip_rate_limit_requires_approval",
                    }
            if confidence < 0.75 and not force_auto:
                return {
                    "tool": tool,
                    "tier": 2,
                    "decision": "require_hitl",
                    "reason": "low_confidence_requires_approval",
                }
            return {
                "tool": tool,
                "tier": 1,
                "decision": "auto_execute",
                "reason": "tier1_reversible_mitigation",
                "ttl_minutes": 30,
            }

        return {
            "tool": tool,
            "tier": 2,
            "decision": "require_hitl",
            "reason": "unknown_tool_requires_approval",
        }


class ActionQueueStore:
    """Thread-safe persistent HITL approval & rollback ledger under `alerts/pending_actions.json`."""

    def __init__(self, alerts_dir: Path | str = DEFAULT_ALERTS_DIR) -> None:
        self.alerts_dir = Path(alerts_dir)
        self.queue_file = self.alerts_dir / "pending_actions.json"

    def record_action(
        self,
        *,
        alert_id: str,
        tool: str,
        params: Mapping[str, Any],
        policy: Mapping[str, Any],
        status: str,
        rationale: str = "",
        execution_result: Mapping[str, Any] | None = None,
        ttl_minutes: int | None = None,
    ) -> dict[str, Any]:
        now = time.time()
        ttl = ttl_minutes if ttl_minutes is not None else int(policy.get("ttl_minutes") or 60)
        entry = {
            "action_id": f"ACT-{int(now * 1000)}-{uuid.uuid4().hex[:6]}",
            "alert_id": str(alert_id),
            "tool": str(tool),
            "params": dict(params),
            "tier": int(policy.get("tier", 2)),
            "policy_reason": str(policy.get("reason") or ""),
            "status": status,  # pending_approval | executed | rejected | rolled_back | denied
            "rationale": str(rationale)[:300],
            "created_at": now,
            "updated_at": now,
            "expires_at": (now + ttl * 60) if status == "executed" and ttl > 0 else None,
            "execution_result": dict(execution_result) if execution_result else None,
            "history": [{"ts": now, "event": status, "actor": "soar_policy"}],
        }
        with _queue_lock:
            items = _read_list(self.queue_file)
            items.append(entry)
            _atomic_write_json(self.queue_file, items[-500:])
        return entry

    def list_actions(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with _queue_lock:
            items = _read_list(self.queue_file)
        if status:
            items = [it for it in items if it.get("status") == status]
        items.sort(key=lambda x: float(x.get("updated_at") or x.get("created_at") or 0.0), reverse=True)
        return items[: max(1, min(limit, 500))]

    def get_action(self, action_id: str) -> dict[str, Any] | None:
        with _queue_lock:
            for it in _read_list(self.queue_file):
                if it.get("action_id") == action_id:
                    return dict(it)
        return None

    def approve_action(
        self,
        action_id: str,
        executor: Callable[[str, dict[str, Any]], dict[str, Any]],
        *,
        actor: str = "analyst",
        note: str = "",
    ) -> dict[str, Any]:
        with _queue_lock:
            items = _read_list(self.queue_file)
            target = next((it for it in items if it.get("action_id") == action_id), None)
            if target is None:
                raise KeyError(f"Action not found: {action_id}")
            if target.get("status") != "pending_approval":
                raise ValueError(f"Action {action_id} cannot be approved from status={target.get('status')}")

            exec_res = executor(str(target["tool"]), dict(target.get("params") or {}))
            now = time.time()
            ttl = int((target.get("params") or {}).get("duration_minutes") or 60)
            target["status"] = "executed"
            target["updated_at"] = now
            target["approved_by"] = actor
            target["expires_at"] = now + max(5, min(10080, ttl)) * 60
            target["execution_result"] = exec_res
            target.setdefault("history", []).append({"ts": now, "event": "approved_and_executed", "actor": actor, "note": note[:200]})
            _atomic_write_json(self.queue_file, items)
            return dict(target)

    def reject_action(self, action_id: str, *, actor: str = "analyst", note: str = "") -> dict[str, Any]:
        with _queue_lock:
            items = _read_list(self.queue_file)
            target = next((it for it in items if it.get("action_id") == action_id), None)
            if target is None:
                raise KeyError(f"Action not found: {action_id}")
            if target.get("status") != "pending_approval":
                raise ValueError(f"Action {action_id} is not pending approval")
            now = time.time()
            target["status"] = "rejected"
            target["updated_at"] = now
            target["rejected_by"] = actor
            target.setdefault("history", []).append({"ts": now, "event": "rejected", "actor": actor, "note": note[:200]})
            _atomic_write_json(self.queue_file, items)
            return dict(target)

    def rollback_action(
        self,
        action_id: str,
        reverter: Callable[[dict[str, Any]], dict[str, Any]],
        *,
        actor: str = "analyst",
        note: str = "",
    ) -> dict[str, Any]:
        with _queue_lock:
            items = _read_list(self.queue_file)
            target = next((it for it in items if it.get("action_id") == action_id), None)
            if target is None:
                raise KeyError(f"Action not found: {action_id}")
            if target.get("status") != "executed":
                raise ValueError(f"Only executed actions can be rolled back (status={target.get('status')})")
            revert_res = reverter(dict(target))
            now = time.time()
            target["status"] = "rolled_back"
            target["updated_at"] = now
            target["rolled_back_by"] = actor
            target["rollback_result"] = revert_res
            target.setdefault("history", []).append({"ts": now, "event": "rolled_back", "actor": actor, "note": note[:200]})
            _atomic_write_json(self.queue_file, items)
            return dict(target)
