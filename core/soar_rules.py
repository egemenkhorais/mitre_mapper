"""
core/soar_rules.py
==================
Deterministic Detection & Containment Rule Generator (zero LLM hallucination,
zero command/rule injection). Produces validated:
  - Suricata IDS/IPS `.rules`
  - Sigma YAML detection rules
  - ModSecurity / Nginx WAF rule snippets (for HTTP L7 attacks)
  - Firewall CLI previews (`pfctl` / `nftables`, strictly global public IPs)
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
import uuid
from pathlib import Path
from typing import Any, Mapping

BASE_DIR = Path(__file__).resolve().parent.parent
GENERATED_RULES_DIR = BASE_DIR / "alerts" / "generated_rules"


def _escape_suricata_content(value: str, max_len: int = 96) -> str:
    """Safely escape string for Suricata `content:"..."` (no quotes, semicolons, control bytes)."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()[:max_len]
    cleaned = cleaned.replace("\\", "|5c|").replace('"', "|22|").replace(";", "|3b|")
    return cleaned


def _yaml_quote(value: str, max_len: int = 160) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()[:max_len]
    return json.dumps(cleaned, ensure_ascii=False)


def _stable_sid(alert_id: str, label: str) -> int:
    digest = hashlib.sha256(f"{alert_id}:{label}".encode("utf-8")).hexdigest()
    return 9_000_000 + (int(digest[:6], 16) % 900_000)


def _valid_public_ip(ip_str: str) -> str | None:
    try:
        ip_obj = ipaddress.ip_address(str(ip_str or "").strip())
    except ValueError:
        return None
    if ip_obj.is_global and not ip_obj.is_multicast:
        return str(ip_obj)
    return None


def _extract_primary_mitre(metadata: Mapping[str, Any]) -> tuple[str, str]:
    ma = metadata.get("mitre_analysis") or {}
    res_block = ma.get("result") if isinstance(ma.get("result"), Mapping) else {}
    techs = (res_block.get("techniques") if isinstance(res_block, Mapping) else None) or ma.get("techniques") or []
    if techs and isinstance(techs[0], Mapping) and techs[0].get("id"):
        return str(techs[0]["id"]), str(techs[0].get("tactic") or "Initial Access")
    fm = metadata.get("fast_mitre") or {}
    if isinstance(fm, Mapping) and fm.get("technique_id") and fm["technique_id"] != "NONE":
        return str(fm["technique_id"]), str(fm.get("tactic") or "Discovery")
    for b in metadata.get("behavioral_findings") or []:
        if isinstance(b, Mapping) and b.get("mitre"):
            return str(b["mitre"]), "Defense"
    return "T1071", "Command and Control"


def build_suricata_rule(metadata: Mapping[str, Any]) -> str:
    alert_id = str(metadata.get("alert_id") or metadata.get("id") or "unknown")
    label = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(metadata.get("label") or "Anomaly"))[:48]
    mitre_id, tactic = _extract_primary_mitre(metadata)
    sid = _stable_sid(alert_id, label)

    src_pub = _valid_public_ip(str(metadata.get("src_ip") or ""))
    src_expr = src_pub or "any"
    try:
        dst_port = int(metadata.get("dst_port") or 0)
    except (TypeError, ValueError):
        dst_port = 0
    port_expr = str(dst_port) if 1 <= dst_port <= 65535 else "any"

    http_ev = metadata.get("http_evidence") if isinstance(metadata.get("http_evidence"), Mapping) else None
    dns_ev = metadata.get("dns_evidence") if isinstance(metadata.get("dns_evidence"), Mapping) else None
    ssl_ev = metadata.get("ssl_evidence") if isinstance(metadata.get("ssl_evidence"), Mapping) else None

    msg = _escape_suricata_content(f"MITRE_MAPPER {label} ({mitre_id})", max_len=80)
    meta_tactic = re.sub(r"[^A-Za-z0-9_-]+", "_", tactic)

    if http_ev:
        pattern = str(http_ev.get("query") or http_ev.get("uri") or http_ev.get("path") or "/")
        esc_pat = _escape_suricata_content(pattern, max_len=80)
        return (
            f'alert http {src_expr} any -> $HOME_NET {port_expr} '
            f'(msg:"{msg}"; flow:to_server,established; http.uri; content:"{esc_pat}"; nocase; '
            f'metadata:mitre_tactic {meta_tactic}, mitre_technique_id {mitre_id}; '
            f'classtype:web-application-attack; sid:{sid}; rev:1;)'
        )

    if dns_ev and dns_ev.get("query"):
        esc_q = _escape_suricata_content(str(dns_ev["query"]), max_len=80)
        return (
            f'alert dns {src_expr} any -> any 53 '
            f'(msg:"{msg}"; dns.query; content:"{esc_q}"; nocase; '
            f'metadata:mitre_tactic {meta_tactic}, mitre_technique_id {mitre_id}; '
            f'classtype:trojan-activity; sid:{sid}; rev:1;)'
        )

    if ssl_ev and ssl_ev.get("ja3"):
        ja3 = re.sub(r"[^a-f0-9]", "", str(ssl_ev["ja3"]).lower())[:32]
        if len(ja3) == 32:
            return (
                f'alert tls {src_expr} any -> any {port_expr} '
                f'(msg:"{msg}"; ja3.hash; content:"{ja3}"; '
                f'metadata:mitre_tactic {meta_tactic}, mitre_technique_id {mitre_id}; '
                f'classtype:trojan-activity; sid:{sid}; rev:1;)'
            )

    proto_raw = str(metadata.get("protocol") or "tcp").lower()
    proto = "udp" if proto_raw in ("17", "udp") else ("icmp" if proto_raw in ("1", "icmp") else "tcp")
    return (
        f'alert {proto} {src_expr} any -> $HOME_NET {port_expr} '
        f'(msg:"{msg}"; threshold:type limit, track by_src, count 1, seconds 60; '
        f'metadata:mitre_tactic {meta_tactic}, mitre_technique_id {mitre_id}; '
        f'classtype:attempted-recon; sid:{sid}; rev:1;)'
    )


def build_sigma_rule(metadata: Mapping[str, Any]) -> str:
    alert_id = str(metadata.get("alert_id") or metadata.get("id") or "unknown")
    label = str(metadata.get("label") or "Network Anomaly")
    mitre_id, _ = _extract_primary_mitre(metadata)
    rule_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"mitre-mapper:{alert_id}"))
    mitre_tag = f"attack.{mitre_id.lower()}"

    src_ip = str(metadata.get("src_ip") or "0.0.0.0")
    dst_port = metadata.get("dst_port") or 0
    http_ev = metadata.get("http_evidence") if isinstance(metadata.get("http_evidence"), Mapping) else None
    dns_ev = metadata.get("dns_evidence") if isinstance(metadata.get("dns_evidence"), Mapping) else None

    if http_ev:
        category = "webserver"
        uri_snip = _yaml_quote(str(http_ev.get("uri") or http_ev.get("path") or "/"), 100)
        selection = f"    cs-uri-query|contains: {uri_snip}\n    c-ip: {_yaml_quote(src_ip, 45)}"
    elif dns_ev and dns_ev.get("query"):
        category = "dns"
        selection = f"    query|contains: {_yaml_quote(str(dns_ev['query']), 100)}"
    else:
        category = "network_connection"
        selection = f"    SourceIp: {_yaml_quote(src_ip, 45)}\n    DestinationPort: {int(dst_port) if str(dst_port).isdigit() else 0}"

    return (
        f"title: {_yaml_quote(f'MITRE Mapper - {label} ({mitre_id})', 120)}\n"
        f"id: {rule_uuid}\n"
        f"status: experimental\n"
        f"description: {_yaml_quote(f'Auto-generated deterministic Sigma rule for alert {alert_id}', 160)}\n"
        f"logsource:\n"
        f"    category: {category}\n"
        f"detection:\n"
        f"    selection:\n"
        f"{selection}\n"
        f"    condition: selection\n"
        f"level: high\n"
        f"tags:\n"
        f"    - {mitre_tag}\n"
    )


def build_waf_rule_snippet(metadata: Mapping[str, Any]) -> str | None:
    http_ev = metadata.get("http_evidence") if isinstance(metadata.get("http_evidence"), Mapping) else None
    if not http_ev:
        return None
    mitre_id, _ = _extract_primary_mitre(metadata)
    alert_id = str(metadata.get("alert_id") or metadata.get("id") or "unknown")
    rule_id = _stable_sid(alert_id, "waf")
    raw_pat = str(http_ev.get("query") or http_ev.get("uri") or http_ev.get("path") or "/")[:80]
    safe_pat = re.sub(r"[\x00-\x1f\x7f\"`$;|]+", "", raw_pat)
    return (
        f'SecRule REQUEST_URI|ARGS "@contains {safe_pat}" '
        f'"id:{rule_id},phase:2,deny,status:403,log,msg:\'MITRE_MAPPER {mitre_id} WAF Block\'"'
    )


def generate_rule_bundle(
    metadata: Mapping[str, Any],
    *,
    persist: bool = True,
    rules_dir: Path | str = GENERATED_RULES_DIR,
) -> dict[str, Any]:
    """Generate and optionally persist Suricata, Sigma, WAF, and firewall preview rules."""
    alert_id = str(metadata.get("alert_id") or metadata.get("id") or f"alert_{uuid.uuid4().hex[:8]}")
    safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", alert_id)[:96]
    mitre_id, tactic = _extract_primary_mitre(metadata)
    pub_ip = _valid_public_ip(str(metadata.get("src_ip") or ""))

    bundle: dict[str, Any] = {
        "alert_id": alert_id,
        "generated_at": time.time(),
        "mitre_id": mitre_id,
        "tactic": tactic,
        "suricata_rule": build_suricata_rule(metadata),
        "sigma_yaml": build_sigma_rule(metadata),
        "modsecurity_rule": build_waf_rule_snippet(metadata),
        "firewall_preview": {
            "pfctl": f"sudo pfctl -t mitre_soc_blocklist -T add {pub_ip}" if pub_ip else None,
            "nftables": f"sudo nft add element inet filter soc_blocklist {{ {pub_ip} timeout 60m }}" if pub_ip else None,
        },
    }

    if persist:
        out_dir = Path(rules_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"{safe_id}.json"
        tmp = out_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(out_path)
        bundle["saved_path"] = str(out_path)

    return bundle
