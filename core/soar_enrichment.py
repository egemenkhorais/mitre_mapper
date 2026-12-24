"""
core/soar_enrichment.py
=======================
Tier-0 deterministic (read-only) Threat Intelligence & Local Forensics
enrichment used by both the SOAR Action Agent and the MCP Server.

Zero LLM calls, strict timeouts, optional Redis caching, secret-safe errors.
"""

from __future__ import annotations

import ipaddress
import json
import os
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Mapping

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_ALERTS_DIR = BASE_DIR / "alerts"

_NON_ALERT_JSONS = frozenset({
    "actions_ledger.json",
    "waf_rules.json",
    "blocked_ips.json",
    "rate_limits.json",
    "incidents.json",
    "pending_actions.json",
})

# Known major benign CDN/infrastructure prefixes & org hints (prevents accidental self-DoS)
_BENIGN_ORG_KEYWORDS = (
    "amazon",
    "cloudfront",
    "jetbrains",
    "github",
    "google",
    "apple",
    "cloudflare",
    "akamai",
    "fastly",
    "microsoft",
    "azure",
)

# Curated high-risk / known Tor exit / simulator attacker test prefixes for offline enrichment
_KNOWN_HIGH_RISK_IPS: dict[str, dict[str, Any]] = {
    "185.220.101.46": {"org": "Tor Exit Node (Known)", "is_tor": True, "abuse_score": 98, "reputation": "malicious"},
    "45.142.212.100": {"org": "Known Exploit Scanner", "is_tor": False, "abuse_score": 94, "reputation": "malicious"},
    "162.142.125.10": {"org": "Internet-Wide Scanner", "is_tor": False, "abuse_score": 82, "reputation": "suspicious"},
    "185.234.217.91": {"org": "Suspected C2 / Botnet Host", "is_tor": False, "abuse_score": 92, "reputation": "malicious"},
}

_LOCAL_INTEL_CACHE: dict[str, dict[str, Any]] = {}


def _is_valid_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(str(ip_str or "").strip())
    except ValueError:
        return None


def _is_benign_org(org_name: str) -> bool:
    low = str(org_name or "").lower()
    return any(tok in low for tok in _BENIGN_ORG_KEYWORDS)


def _fetch_rdap_org(ip_str: str, timeout: float = 2.0) -> str:
    """Optional free RDAP lookup (zero API key); enabled only when SOAR_ENABLE_LIVE_RDAP=1."""
    if os.getenv("SOAR_ENABLE_LIVE_RDAP", "0").strip().lower() not in ("1", "true", "yes"):
        return ""
    url = f"https://rdap.arin.net/registry/ip/{urllib.parse.quote(ip_str, safe='')}"
    req = urllib.request.Request(url, headers={"Accept": "application/rdap+json", "User-Agent": "mitre-mapper-soar/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        name = str(data.get("name") or "").strip()
        if name:
            return name[:120]
        for ent in data.get("entities") or []:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
                for item in vcard[1]:
                    if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                        return str(item[3])[:120]
    except Exception:
        return ""
    return ""


def _fetch_abuseipdb(ip_str: str, timeout: float = 2.5) -> dict[str, Any] | None:
    """Optional AbuseIPDB lookup when ABUSEIPDB_API_KEY is configured."""
    api_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if not api_key:
        return None
    qs = urllib.parse.urlencode({"ipAddress": ip_str, "maxAgeInDays": "90"})
    url = f"https://api.abuseipdb.com/api/v2/check?{qs}"
    req = urllib.request.Request(
        url,
        headers={"Key": api_key, "Accept": "application/json", "User-Agent": "mitre-mapper-soar/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="ignore"))
        d = payload.get("data") if isinstance(payload, dict) else None
        if isinstance(d, dict):
            return {
                "abuse_score": int(d.get("abuseConfidenceScore") or 0),
                "total_reports": int(d.get("totalReports") or 0),
                "isp": str(d.get("isp") or "")[:120],
                "country": str(d.get("countryCode") or "")[:8],
                "is_tor": bool(d.get("isTor")),
            }
    except Exception:
        return None
    return None


def lookup_ip_intel(
    ip: str,
    *,
    redis_client: Any = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Return structured Threat Intelligence + infrastructure classification for an IP."""
    ip_obj = _is_valid_ip(ip)
    if ip_obj is None:
        return {"ip": str(ip)[:64], "valid": False, "scope": "invalid", "reputation": "unknown", "benign_infra": False}

    ip_str = str(ip_obj)
    if not ip_obj.is_global or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
        scope = "loopback" if ip_obj.is_loopback else ("private" if ip_obj.is_private else "non_global")
        return {
            "ip": ip_str,
            "valid": True,
            "scope": scope,
            "is_global": False,
            "reputation": "internal",
            "abuse_score": 0,
            "is_tor": False,
            "org": "Local / Private Network",
            "benign_infra": True,
            "source": "ipaddress",
        }

    cache_key = f"soar:intel:{ip_str}"
    if use_cache:
        if redis_client is not None:
            try:
                cached = redis_client.get(cache_key)
                if cached:
                    return json.loads(cached)
            except Exception:
                pass
        if ip_str in _LOCAL_INTEL_CACHE:
            return dict(_LOCAL_INTEL_CACHE[ip_str])

    result: dict[str, Any] = {
        "ip": ip_str,
        "valid": True,
        "scope": "public",
        "is_global": True,
        "reputation": "unknown",
        "abuse_score": 0,
        "is_tor": False,
        "org": "",
        "country": "",
        "benign_infra": False,
        "source": "offline_baseline",
    }

    if ip_str in _KNOWN_HIGH_RISK_IPS:
        result.update(_KNOWN_HIGH_RISK_IPS[ip_str])
        result["source"] = "local_threat_feed"

    abuse = _fetch_abuseipdb(ip_str)
    if abuse:
        result["abuse_score"] = max(int(result["abuse_score"]), int(abuse["abuse_score"]))
        result["total_reports"] = abuse["total_reports"]
        result["is_tor"] = bool(result["is_tor"] or abuse["is_tor"])
        result["country"] = abuse["country"]
        if abuse["isp"]:
            result["org"] = abuse["isp"]
        if result["abuse_score"] >= 75:
            result["reputation"] = "malicious"
        elif result["abuse_score"] >= 30 and result["reputation"] == "unknown":
            result["reputation"] = "suspicious"
        result["source"] = "abuseipdb"

    if not result["org"]:
        rdap_org = _fetch_rdap_org(ip_str)
        if rdap_org:
            result["org"] = rdap_org
            if result["source"] == "offline_baseline":
                result["source"] = "rdap"

    if result["org"] and _is_benign_org(result["org"]) and result["abuse_score"] < 50:
        result["benign_infra"] = True
        if result["reputation"] == "unknown":
            result["reputation"] = "known_benign_infra"

    if use_cache:
        _LOCAL_INTEL_CACHE[ip_str] = dict(result)
        if len(_LOCAL_INTEL_CACHE) > 2000:
            _LOCAL_INTEL_CACHE.pop(next(iter(_LOCAL_INTEL_CACHE)))
        if redis_client is not None:
            try:
                redis_client.setex(cache_key, 86400, json.dumps(result))
            except Exception:
                pass

    return result


def inspect_local_socket_owner(port: int) -> dict[str, Any]:
    """Safe read-only local listening socket lookup (validated int port, shell=False)."""
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        return {"checked": False, "reason": "invalid_port"}
    if not (1 <= port_int <= 65535):
        return {"checked": False, "reason": "port_out_of_range"}
    if os.getenv("SOAR_ENABLE_LOCAL_LSOF", "0").strip().lower() not in ("1", "true", "yes"):
        return {"checked": False, "reason": "lsof_disabled"}
    try:
        proc = subprocess.run(
            ["lsof", "-nP", f"-iTCP:{port_int}", "-sTCP:LISTEN"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=2.0,
            shell=False,
        )
    except Exception:
        return {"checked": False, "reason": "lsof_unavailable"}
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if len(lines) < 2:
        return {"checked": True, "port": port_int, "listeners": []}
    listeners = []
    for ln in lines[1:6]:
        parts = ln.split()
        if len(parts) >= 3:
            listeners.append({"command": parts[0][:40], "pid": parts[1], "user": parts[2][:32]})
    return {"checked": True, "port": port_int, "listeners": listeners}


def inspect_local_alert_history(
    src_ip: str,
    alerts_dir: Path | str = DEFAULT_ALERTS_DIR,
    max_scan: int = 200,
) -> dict[str, Any]:
    """Summarize historical alerts for `src_ip` from the local alerts directory."""
    root = Path(alerts_dir)
    if not src_ip or not root.is_dir():
        return {"prior_alert_count": 0, "prior_labels": [], "prior_mitre_ids": [], "honeypot_hits": 0}

    files = sorted(
        (p for p in root.glob("*.json") if p.name not in _NON_ALERT_JSONS),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )[:max_scan]

    count = 0
    labels: set[str] = set()
    mitres: set[str] = set()
    hp_hits = 0

    for p in files:
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        if str(data.get("src_ip") or "") != src_ip:
            continue
        count += 1
        if data.get("label"):
            labels.add(str(data["label"]))
        if str(data.get("label") or "") == "Honeypot_Tripwire":
            hp_hits += 1
        ma = data.get("mitre_analysis") or {}
        ma_techs = ((ma.get("result") or {}).get("techniques") if isinstance(ma.get("result"), Mapping) else None) or ma.get("techniques") or []
        for t in ma_techs:
            if isinstance(t, dict) and t.get("id"):
                mitres.add(str(t["id"]))
        fm = data.get("fast_mitre") or {}
        if isinstance(fm, dict) and fm.get("technique_id") and fm["technique_id"] != "NONE":
            mitres.add(str(fm["technique_id"]))

    return {
        "prior_alert_count": count,
        "prior_labels": sorted(labels)[:10],
        "prior_mitre_ids": sorted(mitres)[:10],
        "honeypot_hits": hp_hits,
    }


def enrich_alert_context(
    metadata: Mapping[str, Any],
    *,
    alerts_dir: Path | str = DEFAULT_ALERTS_DIR,
    redis_client: Any = None,
) -> dict[str, Any]:
    """Run all Tier-0 read-only enrichments deterministically for an alert."""
    src_ip = str(metadata.get("src_ip") or "")
    dst_ip = str(metadata.get("dst_ip") or "")
    dst_port = metadata.get("dst_port") or 0
    sni = str((metadata.get("ssl_evidence") or {}).get("server_name") or "").lower()

    src_intel = lookup_ip_intel(src_ip, redis_client=redis_client)
    dst_intel = lookup_ip_intel(dst_ip, redis_client=redis_client)
    history = inspect_local_alert_history(src_ip, alerts_dir=alerts_dir)
    socket_info = inspect_local_socket_owner(int(dst_port)) if dst_port else {"checked": False}

    if sni and _is_benign_org(sni):
        dst_intel["benign_infra"] = True
        if not dst_intel.get("org"):
            dst_intel["org"] = sni

    return {
        "src_intel": src_intel,
        "dst_intel": dst_intel,
        "history": history,
        "local_socket": socket_info,
    }
