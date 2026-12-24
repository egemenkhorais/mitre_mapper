#!/usr/bin/env python3
"""
mcp_server/soc_mcp.py
=====================
Zero-dependency, spec-compliant Model Context Protocol (MCP) JSON-RPC 2.0
server over `stdio` exposing MITRE Mapper's SOC, Threat Intel, Rule Generation,
and Policy-Gated SOAR HITL/Rollback tools.

Run directly:
    .venv/bin/python3 -m mcp_server.soc_mcp
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any, Mapping

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.action_agent import execute_soar_tool, rollback_soar_action
from core.prompt_safety import detect_prompt_injection
from core.soar_enrichment import enrich_alert_context, lookup_ip_intel
from core.soar_policy import ActionQueueStore, PolicyEngine
from core.soar_rules import generate_rule_bundle

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "mitre-mapper-soc", "version": "1.0.0"}

_NON_ALERT_JSONS = frozenset({
    "actions_ledger.json",
    "waf_rules.json",
    "blocked_ips.json",
    "rate_limits.json",
    "incidents.json",
    "pending_actions.json",
})
_ALERT_FILE_RE = re.compile(r"^[A-Za-z0-9_.-]+\.json$")


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "list_recent_alerts",
        "description": "List recent SOC alerts from the alerts directory with verdict, label, IP, and MITRE summary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
                "verdict": {"type": "string", "description": "Optional filter (Malicious, Suspicious, Benign)."},
            },
        },
    },
    {
        "name": "inspect_alert",
        "description": "Inspect full details, evidence, and Tier-0 Threat Intel enrichment for a single alert ID.",
        "inputSchema": {
            "type": "object",
            "properties": {"alert_id": {"type": "string"}},
            "required": ["alert_id"],
        },
    },
    {
        "name": "lookup_ip_intel",
        "description": "Query Tier-0 Threat Intelligence and infrastructure classification for an IP address.",
        "inputSchema": {
            "type": "object",
            "properties": {"ip": {"type": "string"}},
            "required": ["ip"],
        },
    },
    {
        "name": "generate_detection_rules",
        "description": "Deterministically generate Suricata, Sigma YAML, ModSecurity WAF, and firewall preview rules for an alert.",
        "inputSchema": {
            "type": "object",
            "properties": {"alert_id": {"type": "string"}},
            "required": ["alert_id"],
        },
    },
    {
        "name": "propose_containment_action",
        "description": "Propose a defensive SOAR action evaluated by the 3-tier PolicyEngine (Tier-1 auto-reversible; Tier-2 queued for HITL approval).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "alert_id": {"type": "string"},
                "tool": {
                    "type": "string",
                    "enum": ["block_ip", "add_waf_rule", "rate_limit_source", "isolate_endpoint", "create_incident_case"],
                },
                "params": {"type": "object"},
                "rationale": {"type": "string"},
            },
            "required": ["alert_id", "tool", "params"],
        },
    },
    {
        "name": "list_soar_actions",
        "description": "List SOAR actions in the HITL approval and rollback ledger (filterable by status).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "enum": ["pending_approval", "executed", "rejected", "rolled_back", "denied"],
                },
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
            },
        },
    },
    {
        "name": "review_pending_action",
        "description": "Approve or reject a pending Tier-2 HITL containment action by action_id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_id": {"type": "string"},
                "decision": {"type": "string", "enum": ["approve", "reject"]},
                "actor": {"type": "string", "default": "mcp_analyst"},
                "note": {"type": "string", "default": ""},
            },
            "required": ["action_id", "decision"],
        },
    },
    {
        "name": "rollback_action",
        "description": "Safely roll back a previously executed SOAR containment action by action_id.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action_id": {"type": "string"},
                "actor": {"type": "string", "default": "mcp_analyst"},
                "note": {"type": "string", "default": ""},
            },
            "required": ["action_id"],
        },
    },
]


class SocMcpServer:
    """In-process and stdio JSON-RPC 2.0 handler for MITRE Mapper SOC MCP tools."""

    def __init__(self, alerts_dir: Path | str | None = None) -> None:
        self.alerts_dir = Path(alerts_dir) if alerts_dir is not None else (BASE_DIR / "alerts")
        self.queue = ActionQueueStore(alerts_dir=self.alerts_dir)

    def _safe_alert_path(self, alert_id: str) -> Path:
        name = Path(str(alert_id or "").strip()).name
        if not name.endswith(".json"):
            name = f"{name}.json"
        if not _ALERT_FILE_RE.fullmatch(name) or name in _NON_ALERT_JSONS:
            raise ValueError(f"Invalid alert_id: {alert_id!r}")
        root = self.alerts_dir.resolve()
        target = (root / name).resolve()
        if target.parent != root or not target.is_file():
            raise FileNotFoundError(f"Alert not found: {alert_id}")
        return target

    def _load_alert(self, alert_id: str) -> dict[str, Any]:
        return json.loads(self._safe_alert_path(alert_id).read_text(encoding="utf-8"))

    def call_tool(self, name: str, arguments: Mapping[str, Any] | None = None) -> dict[str, Any]:
        args = dict(arguments or {})

        if name == "list_recent_alerts":
            limit = max(1, min(100, int(args.get("limit") or 20)))
            verdict_filter = str(args.get("verdict") or "").strip().lower()
            rows = []
            if self.alerts_dir.is_dir():
                files = sorted(
                    (p for p in self.alerts_dir.glob("*.json") if p.name not in _NON_ALERT_JSONS),
                    key=lambda p: p.stat().st_mtime,
                    reverse=True,
                )
                for p in files:
                    try:
                        d = json.loads(p.read_text(encoding="utf-8"))
                    except Exception:
                        continue
                    v = str(d.get("final_verdict") or (d.get("threat_validation") or {}).get("verdict") or "")
                    if verdict_filter and v.lower() != verdict_filter:
                        continue
                    rows.append({
                        "alert_id": p.stem,
                        "decision": d.get("decision"),
                        "label": d.get("label"),
                        "confidence": d.get("confidence"),
                        "verdict": v,
                        "src_ip": d.get("src_ip"),
                        "dst_ip": d.get("dst_ip"),
                        "dst_port": d.get("dst_port"),
                        "timestamp": d.get("timestamp"),
                    })
                    if len(rows) >= limit:
                        break
            return {"count": len(rows), "alerts": rows}

        if name == "inspect_alert":
            alert = self._load_alert(str(args.get("alert_id") or ""))
            enrichment = enrich_alert_context(alert, alerts_dir=self.alerts_dir)
            trimmed = dict(alert)
            trimmed.pop("validation_context", None)
            return {"alert": trimmed, "enrichment": enrichment}

        if name == "lookup_ip_intel":
            return lookup_ip_intel(str(args.get("ip") or ""))

        if name == "generate_detection_rules":
            alert = self._load_alert(str(args.get("alert_id") or ""))
            return generate_rule_bundle(alert, persist=True, rules_dir=self.alerts_dir / "generated_rules")

        if name == "propose_containment_action":
            alert_id = str(args.get("alert_id") or "")
            tool = str(args.get("tool") or "")
            params = dict(args.get("params") or {})
            rationale = str(args.get("rationale") or "")

            alert = self._load_alert(alert_id)
            enrichment = enrich_alert_context(alert, alerts_dir=self.alerts_dir)
            val = alert.get("threat_validation") or {}
            conf = max(float(val.get("confidence") or 0.0), float(alert.get("confidence") or 0.0))
            pi_detected = bool(detect_prompt_injection({
                "http_evidence": alert.get("http_evidence"),
                "dns_evidence": alert.get("dns_evidence"),
                "params": params,
            }))
            policy = PolicyEngine.evaluate(
                tool,
                params,
                confidence=conf,
                enrichment=enrichment,
                prompt_injection_detected=pi_detected,
            )

            if policy["decision"] == "auto_execute":
                exec_res = execute_soar_tool(tool, params)
                entry = self.queue.record_action(
                    alert_id=alert_id,
                    tool=tool,
                    params=params,
                    policy=policy,
                    status="executed",
                    rationale=rationale,
                    execution_result=exec_res,
                )
                return {"policy": policy, "action": entry}

            status = "pending_approval" if policy["decision"] == "require_hitl" else "denied"
            entry = self.queue.record_action(
                alert_id=alert_id,
                tool=tool,
                params=params,
                policy=policy,
                status=status,
                rationale=rationale or policy["reason"],
            )
            return {"policy": policy, "action": entry}

        if name == "list_soar_actions":
            status = args.get("status")
            limit = int(args.get("limit") or 50)
            items = self.queue.list_actions(status=str(status) if status else None, limit=limit)
            return {"count": len(items), "actions": items}

        if name == "review_pending_action":
            action_id = str(args.get("action_id") or "")
            decision = str(args.get("decision") or "").lower()
            actor = str(args.get("actor") or "mcp_analyst")
            note = str(args.get("note") or "")
            if decision == "approve":
                return self.queue.approve_action(action_id, execute_soar_tool, actor=actor, note=note)
            if decision == "reject":
                return self.queue.reject_action(action_id, actor=actor, note=note)
            raise ValueError(f"Invalid decision: {decision!r} (expected approve or reject)")

        if name == "rollback_action":
            action_id = str(args.get("action_id") or "")
            actor = str(args.get("actor") or "mcp_analyst")
            note = str(args.get("note") or "")
            return self.queue.rollback_action(action_id, rollback_soar_action, actor=actor, note=note)

        raise ValueError(f"Unknown MCP tool: {name}")

    def handle_jsonrpc(self, message: Mapping[str, Any]) -> dict[str, Any] | None:
        req_id = message.get("id")
        method = str(message.get("method") or "")
        params = message.get("params") or {}

        if method == "notifications/initialized":
            return None

        try:
            if method == "initialize":
                result: Any = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}, "resources": {}},
                    "serverInfo": SERVER_INFO,
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOL_DEFINITIONS}
            elif method == "tools/call":
                tool_name = str(params.get("name") or "")
                tool_args = params.get("arguments") or {}
                try:
                    out = self.call_tool(tool_name, tool_args)
                    result = {
                        "content": [{"type": "text", "text": json.dumps(out, ensure_ascii=False, default=str)}],
                        "isError": False,
                    }
                except Exception as exc:
                    result = {
                        "content": [{"type": "text", "text": json.dumps({"error": str(exc)}, ensure_ascii=False)}],
                        "isError": True,
                    }
            elif method == "resources/list":
                result = {
                    "resources": [
                        {"uri": "soc://alerts/recent", "name": "Recent SOC Alerts", "mimeType": "application/json"},
                        {"uri": "soc://actions/pending", "name": "Pending HITL Actions", "mimeType": "application/json"},
                    ]
                }
            elif method == "resources/read":
                uri = str(params.get("uri") or "")
                if uri == "soc://alerts/recent":
                    payload = self.call_tool("list_recent_alerts", {"limit": 25})
                elif uri == "soc://actions/pending":
                    payload = self.call_tool("list_soar_actions", {"status": "pending_approval", "limit": 50})
                else:
                    raise ValueError(f"Unknown resource URI: {uri}")
                result = {
                    "contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps(payload, ensure_ascii=False, default=str)}]
                }
            else:
                return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}

            return {"jsonrpc": "2.0", "id": req_id, "result": result}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32000, "message": str(exc)}}


def serve_stdio(alerts_dir: Path | str | None = None) -> None:
    """Line-delimited JSON-RPC 2.0 loop over stdin/stdout (standard MCP stdio transport)."""
    server = SocMcpServer(alerts_dir=alerts_dir)
    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        else:
            resp = server.handle_jsonrpc(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp, ensure_ascii=False, default=str) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()
