# threat_validator.py
"""
Qwen Threat Validator.

Soru artık "bu hangi MITRE tekniği?" değil:
    "Bu trafik GERÇEKTEN saldırı mı, yoksa normal enterprise davranışı mı?"

- Ollama HTTP API'sine doğrudan konuşur (ek bağımlılık yok, urllib).
- Ağ gerçekleri (multicast, private, link-local, servis adı...) KOD ile
  hesaplanır ama KARAR verilmez; yorum Qwen'e bırakılır (hardcode yok).
- live_soc.py (otomatik) ve soc_api.py (dashboard butonu) aynı modülü kullanır.
"""

import hashlib
import ipaddress
import json
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict

try:  # core/ sys.path'te; paket olarak da import edilebilsin
    from prompt_safety import (
        UNTRUSTED_NOTICE,
        detect_prompt_injection,
        wrap_untrusted,
    )
except ImportError:  # pragma: no cover
    from core.prompt_safety import (
        UNTRUSTED_NOTICE,
        detect_prompt_injection,
        wrap_untrusted,
    )

# ==========================================================
# CONFIG
# ==========================================================

OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
OLLAMA_URL = os.getenv("OLLAMA_URL", f"{OLLAMA_HOST}/api/chat")
VALIDATOR_MODEL = os.getenv("SOC_LLM_MODEL", os.getenv("VALIDATOR_MODEL", "qwen35-uncensored:latest"))
LLM_API_KEY = os.getenv("LLM_API_KEY", "")
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "").strip().lower()
VALIDATOR_CACHE_TTL = float(os.getenv("VALIDATOR_CACHE_TTL", "60"))
VALIDATOR_CACHE_MAX = 512
_VERDICT_CACHE: OrderedDict[str, tuple[float, dict]] = OrderedDict()
_VERDICT_CACHE_LOCK = threading.Lock()


def clear_verdict_cache() -> None:
    """Clear the bounded TTL verdict cache."""
    with _VERDICT_CACHE_LOCK:
        _VERDICT_CACHE.clear()


VALIDATOR_TIMEOUT = 120
VALIDATOR_KEEP_ALIVE = "30m"
# Çıktı ~55-80 token; 17 tok/s üretim hızında kısa tutmak doğrudan ~2-3 sn kazandırır.
VALIDATOR_NUM_PREDICT = 64
# ÖNEMLİ: Validator, MITRE agent ve Action agent AYNI num_ctx'i kullanmalı.
# Farklı num_ctx Ollama'nın modeli her çağrıda yeniden yüklemesine yol açar (~4 sn).
VALIDATOR_NUM_CTX = 3072

# Hızlı yol: HTTP isteğinde deterministik exploit imzası (SQLi / XSS / Path
# Traversal / Command Injection) veya kesin çok-sinyalli davranış kuralı varsa
# LLM'e sormadan "Malicious" verilir.
VALIDATOR_SIGNATURE_FAST_PATH = True
VALIDATOR_BEHAVIOR_FAST_PATH = os.getenv("VALIDATOR_BEHAVIOR_FAST_PATH", "1").strip().lower() not in (
    "0",
    "false",
    "no",
)

# Qwen3 düşünme modunu kapatır (ollama run --think=false eşdeğeri).
VALIDATOR_DISABLE_THINKING = True

# Prompt'a giren ham HTTP isteği için karakter sınırı.
HTTP_PROMPT_MAX_CHARS = 3500
HTTP_SLIM_MAX_CHARS = 400

VERDICTS = (
    "Benign",
    "Likely Benign",
    "Suspicious",
    "Malicious",
)

_VERDICT_LOOKUP = {
    verdict.lower().replace(" ", "_"): verdict
    for verdict in VERDICTS
}

# Skeptical prompt may produce this wording; it is a Benign outcome.
_VERDICT_LOOKUP["false_positive"] = "Benign"

SYSTEM_PROMPT = """SOC analyst validating network/HTTP/DNS telemetry. Separate routine traffic (mDNS, SSDP, normal browsing/TLS) from attacks.

Rules:
- Failed responses (401/403/404/500) on exploits/probes are STILL Malicious.
- Flag Malicious/Suspicious on enumeration, brute force, port scans, floods, C2 beacons, DGA/DNS tunneling, or exfiltration.
- `ind`: copy up to 2 literal substrings from evidence.

Verdicts: Benign | Likely Benign | Suspicious | Malicious
Return ONLY JSON:
{"v":"...","c":0-100,"ind":["<=2"],"r":"<=12 words"}"""


# ==========================================================
# NETWORK FACTS (karar değil, gerçek)
# ==========================================================

PROTOCOL_NAMES = {
    6: "TCP",
    17: "UDP",
    1: "ICMP",
    "tcp": "TCP",
    "udp": "UDP",
    "icmp": "ICMP",
}


def describe_ip(ip):
    try:
        address = ipaddress.ip_address(str(ip))
    except ValueError:
        return {"valid": False}

    return {
        "valid": True,
        "version": address.version,
        "private": address.is_private,
        "global": address.is_global,
        "multicast": address.is_multicast,
        "link_local": address.is_link_local,
        "loopback": address.is_loopback,
        "reserved": address.is_reserved,
        "limited_broadcast": str(address) == "255.255.255.255",
    }


def service_name(port, protocol):
    proto = {6: "tcp", 17: "udp"}.get(_to_int(protocol))

    if proto is None:
        return None

    try:
        return socket.getservbyport(int(port), proto)
    except (OSError, OverflowError, ValueError, TypeError):
        return None


def _to_int(value, default=None):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _scope(properties):
    if not properties.get("valid"):
        return "unknown"

    if properties.get("multicast") or properties.get("limited_broadcast"):
        return "multicast_or_broadcast"

    if properties.get("loopback"):
        return "loopback"

    if properties.get("link_local"):
        return "link_local"

    if properties.get("private"):
        return "internal"

    return "external"


def _normalize_protocol(value):
    ival = _to_int(value)
    if ival is not None:
        return ival
    sval = str(value or "").strip().lower()
    return {"tcp": 6, "udp": 17, "icmp": 1}.get(sval, sval or None)


def build_network_facts(flow_info):
    flow_info = flow_info or {}

    protocol = _normalize_protocol(flow_info.get("protocol"))
    src_props = describe_ip(flow_info.get("src_ip"))
    dst_props = describe_ip(flow_info.get("dst_ip"))

    return {
        "protocol": PROTOCOL_NAMES.get(protocol, str(protocol)),
        "src_ip": flow_info.get("src_ip"),
        "src_port": flow_info.get("src_port"),
        "dst_ip": flow_info.get("dst_ip"),
        "dst_port": flow_info.get("dst_port"),
        "src_scope": _scope(src_props),
        "dst_scope": _scope(dst_props),
        "direction": f"{_scope(src_props)}_to_{_scope(dst_props)}",
        "src_ip_properties": src_props,
        "dst_ip_properties": dst_props,
        "src_port_service": service_name(flow_info.get("src_port"), protocol),
        "dst_port_service": service_name(flow_info.get("dst_port"), protocol),
    }


# ==========================================================
# CONTEXT
# ==========================================================

def _compact(value, max_len=600):
    """Prompt'u kısa tutmak için uzun alanları kırpar."""
    try:
        text = json.dumps(value, ensure_ascii=False, default=str)
    except Exception:
        text = str(value)

    if len(text) <= max_len:
        return value

    return text[:max_len] + "...(truncated)"


def _compact_http(http_evidence):
    """HTTP kanıtını LLM için derler: ham istek + çözümlenmiş (URL-decoded) query/path öncelikli."""
    if not isinstance(http_evidence, dict) or not http_evidence:
        return None

    from urllib.parse import unquote_plus

    raw_request = http_evidence.get("raw_request")
    query = http_evidence.get("query")
    decoded_query = unquote_plus(str(query)) if query else None
    path = http_evidence.get("path")
    decoded_path = unquote_plus(str(path)) if path else None

    if raw_request:
        raw_str = str(raw_request)[:HTTP_PROMPT_MAX_CHARS]
        result = {
            "method": http_evidence.get("method"),
            "path": path,
            "query": query,
            "decoded_query": decoded_query,
            "response_summary": http_evidence.get("response_summary"),
            "request_count": http_evidence.get("request_count"),
            "raw_request": raw_str,
        }
        if decoded_path and decoded_path != path:
            result["decoded_path"] = decoded_path
        decoded_raw = unquote_plus(raw_str)
        if decoded_raw != raw_str:
            result["decoded_raw_request"] = decoded_raw[:HTTP_PROMPT_MAX_CHARS]
        return result

    # Eski alert kayıtları: ham istek yok, eldeki alanları ver.
    return _compact(http_evidence, HTTP_PROMPT_MAX_CHARS)


def _compact_dns(dns_evidence):
    if not isinstance(dns_evidence, dict) or not dns_evidence:
        return None
    return {
        "query": str(dns_evidence.get("query") or "")[:255],
        "qtype_name": dns_evidence.get("qtype_name"),
        "rcode_name": dns_evidence.get("rcode_name"),
        "dns_label": dns_evidence.get("dns_label") or dns_evidence.get("label"),
        "dns_confidence": dns_evidence.get("dns_confidence") or dns_evidence.get("confidence"),
    }


def build_validation_context(
        flow_info,
        behavioral_findings=None,
        http_evidence=None,
        activity=None,
        packet_count=None,
        flow_telemetry=None,
        dns_evidence=None,
        ssl_evidence=None,
        protocol_evidence=None,
        **_ignored,
):
    """
    BLIND context: yalnızca ağ kanıtı. Layer 1 etiketi, güveni, kararı,
    top tahminleri, korelasyon skoru ve Layer 2 sonucu bilerek YOKTUR.
    Eski çağrılar bunları keyword olarak verirse sessizce yok sayılır.
    """
    behaviors = []

    for item in behavioral_findings or []:
        if not isinstance(item, dict):
            continue

        behaviors.append(
            {
                "behavior": item.get("behavior"),
                "score": item.get("score"),
                "confidence": item.get("confidence"),
                "evidence": _compact(item.get("evidence"), 300),
            }
        )

    ctx = {
        "blind": True,
        "flow": {
            "src_ip": flow_info.get("src_ip"),
            "dst_ip": flow_info.get("dst_ip"),
            "src_port": flow_info.get("src_port"),
            "dst_port": flow_info.get("dst_port"),
            "protocol": flow_info.get("protocol"),
            "timestamp": flow_info.get("timestamp"),
            "packet_count": packet_count,
        },
        "network_facts": build_network_facts(flow_info),
        "source_activity": activity or {},
        "behavioral_findings": behaviors,
        "http_evidence": _compact_http(http_evidence),
    }
    if isinstance(flow_telemetry, dict) and flow_telemetry:
        ctx["flow_telemetry"] = flow_telemetry
    compact_dns = _compact_dns(dns_evidence)
    if compact_dns is not None:
        ctx["dns_evidence"] = compact_dns
    if isinstance(ssl_evidence, dict) and ssl_evidence:
        ctx["ssl_evidence"] = _compact(ssl_evidence, 500)
    if isinstance(protocol_evidence, dict) and protocol_evidence:
        ctx["protocol_evidence"] = _compact(protocol_evidence, 500)
    return ctx


def context_from_alert(metadata):
    """
    Dashboard butonu için bağlamı kurar. Kaydedilmiş bağlam yalnızca kör
    (blind) ise kullanılır; eski kayıtlardaki etiketli bağlam (classifier /
    correlation / layer2_payload) atılır ve metadata'dan kör olarak yeniden
    kurulur. Layer 1 alanları metadata'da durur ama LLM'e GİTMEZ.
    """
    saved = metadata.get("validation_context")

    if (
        isinstance(saved, dict)
        and saved.get("blind")
        and saved.get("flow")
    ):
        return saved

    flow_info = {
        "src_ip": metadata.get("src_ip"),
        "dst_ip": metadata.get("dst_ip"),
        "src_port": metadata.get("src_port"),
        "dst_port": metadata.get("dst_port"),
        "protocol": metadata.get("protocol"),
        "timestamp": metadata.get("timestamp"),
    }

    return build_validation_context(
        flow_info=flow_info,
        behavioral_findings=metadata.get("behavioral_findings"),
        http_evidence=metadata.get("http_evidence"),
        activity=metadata.get("source_activity"),
        packet_count=metadata.get("packet_count"),
        flow_telemetry=metadata.get("flow_telemetry"),
        dns_evidence=metadata.get("dns_evidence"),
        ssl_evidence=metadata.get("ssl_evidence"),
        protocol_evidence=metadata.get("protocol_evidence"),
    )


# ==========================================================
# OLLAMA / OPENAI-COMPATIBLE LLM CLIENT
# ==========================================================

def _is_azure_endpoint(url: str | None = None, provider: str | None = None) -> bool:
    prov = (provider if provider is not None else os.getenv("LLM_PROVIDER", LLM_PROVIDER)).strip().lower()
    target_url = (url if url is not None else OLLAMA_URL).lower()
    return prov in ("azure", "azure_openai") or "azure.com" in target_url or "services.ai.azure.com" in target_url


def _is_openai_compatible_endpoint():
    path_only = OLLAMA_URL.split("?", 1)[0].rstrip("/").lower()
    return (
        path_only.endswith("/chat/completions")
        or _is_azure_endpoint()
        or (bool(LLM_API_KEY) and "/v1/" in path_only)
    )


def _post_chat(payload):
    if urllib.parse.urlparse(OLLAMA_URL).scheme not in ("http", "https"):
        raise ValueError(f"Unsupported OLLAMA_URL scheme: {OLLAMA_URL!r}")
    headers = {"Content-Type": "application/json"}
    body = payload

    if _is_openai_compatible_endpoint():
        if LLM_API_KEY:
            if _is_azure_endpoint():
                headers["api-key"] = LLM_API_KEY
            else:
                headers["Authorization"] = f"Bearer {LLM_API_KEY}"
        options = payload.get("options") or {}
        openai_body = {
            "model": payload.get("model", VALIDATOR_MODEL),
            "messages": payload.get("messages", []),
            "temperature": options.get("temperature", 0),
            "max_tokens": options.get("num_predict", VALIDATOR_NUM_PREDICT),
        }
        if payload.get("format") == "json":
            openai_body["response_format"] = {"type": "json_object"}
        body = openai_body

    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    with urllib.request.urlopen(request, timeout=VALIDATOR_TIMEOUT) as response:
        raw = json.loads(response.read().decode("utf-8"))

    if isinstance(raw, dict) and "choices" in raw and "message" not in raw:
        choices = raw.get("choices") or []
        msg = (choices[0].get("message") or {}) if choices else {}
        return {
            "message": {"content": msg.get("content", "")},
            "model": raw.get("model", VALIDATOR_MODEL),
        }
    return raw


def _chat(messages, num_predict=VALIDATOR_NUM_PREDICT, json_format=True):
    payload = {
        "model": VALIDATOR_MODEL,
        "messages": messages,
        "stream": False,
        "keep_alive": VALIDATOR_KEEP_ALIVE,
        "options": {
            "temperature": 0,
            "num_predict": num_predict,
            "num_ctx": VALIDATOR_NUM_CTX,
        },
    }

    if json_format:
        payload["format"] = "json"

    if VALIDATOR_DISABLE_THINKING:
        payload["think"] = False

    try:
        return _post_chat(payload)

    except urllib.error.HTTPError as exc:
        # Eski Ollama sürümleri "think" alanını tanımayabilir.
        if "think" in payload:
            payload.pop("think", None)
            return _post_chat(payload)

        raise exc


def _strip_thinking(text):
    return re.sub(
        r"<think>.*?</think>",
        "",
        str(text or ""),
        flags=re.DOTALL | re.IGNORECASE,
    ).strip()


def _parse_json(text):
    text = _strip_thinking(text)

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    first = text.find("{")
    last = text.rfind("}")

    if first != -1 and last > first:
        try:
            return json.loads(text[first:last + 1])
        except json.JSONDecodeError:
            pass

    return None


def normalize_verdict(value):
    key = (
        str(value or "")
        .strip()
        .lower()
        .replace("-", "_")
        .replace(" ", "_")
    )

    return _VERDICT_LOOKUP.get(key)


def _normalize_confidence(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0

    if number > 1.0:
        number = number / 100.0

    return max(0.0, min(1.0, number))


def _ollama_metrics(response):
    keys = (
        "total_duration",
        "load_duration",
        "prompt_eval_count",
        "prompt_eval_duration",
        "eval_count",
        "eval_duration",
    )

    return {key: response.get(key) for key in keys if key in response}


# ==========================================================
# PROMPT KÜÇÜLTME + İMZA HIZLI YOLU
# ==========================================================

def _strip_server_comment_prefix(raw_text):
    """live_soc'un başa eklediği `# server_responses: ...` yorumunu kaldırır."""
    lines = str(raw_text or "").splitlines()
    while lines and (not lines[0].strip() or lines[0].lstrip().startswith("#")):
        lines.pop(0)
    return "\n".join(lines)


def _slim_findings_for_prompt(findings):
    slim_list = []
    for item in findings or []:
        if not isinstance(item, dict):
            continue
        entry = dict(item)
        ev = entry.get("evidence")
        if isinstance(ev, dict):
            ev_copy = dict(ev)
            for list_key in ("recent_requests", "observed_queries", "scanned_ports", "recent_attempts", "probed_paths"):
                val = ev_copy.get(list_key)
                if isinstance(val, list):
                    cap = 8 if list_key == "scanned_ports" else 5
                    if len(val) > cap:
                        ev_copy[list_key] = val[:cap] if list_key == "scanned_ports" else val[-cap:]
            entry["evidence"] = ev_copy
        slim_list.append(entry)
    return slim_list


def _slim_telemetry_for_prompt(telemetry):
    if not isinstance(telemetry, dict):
        return telemetry
    t = dict(telemetry)
    for drop_key in ("tcp_packets", "avg_packet_size", "bytes_per_second", "fwd_payload_bytes", "bwd_payload_bytes"):
        t.pop(drop_key, None)
    flags = t.get("tcp_flags")
    if isinstance(flags, dict):
        t["tcp_flags"] = {k: v for k, v in flags.items() if v}
    return {k: v for k, v in t.items() if v not in (None, "", 0, 0.0, {}, [])}


def _slim_context_for_prompt(context):
    """
    LLM'e giden kanıtı küçültür (kayıtlı bağlam DEĞİŞMEZ, sadece prompt kopyası).
    Gereksiz tekrarlar ve sıfır/boş alanlar atılır.
    """
    if not isinstance(context, dict):
        return context

    slim = {}

    facts = dict(context.get("network_facts") or {})
    for key in (
        "src_ip_properties",
        "dst_ip_properties",
        "src_port",
        "dst_port_service",
        "src_port_service",
        "src_scope",
        "dst_scope",
    ):
        facts.pop(key, None)
    slim["network"] = facts

    flow = context.get("flow") or {}
    if flow.get("packet_count") is not None:
        slim["packet_count"] = flow.get("packet_count")

    activity = dict(context.get("source_activity") or {})
    http = context.get("http_evidence")
    if http and isinstance(http, dict):
        activity.pop("recent_http_requests", None)
    if activity:
        slim["source_activity"] = activity

    findings = context.get("behavioral_findings") or []
    if findings:
        slim["behavioral_findings"] = _slim_findings_for_prompt(findings)

    if isinstance(http, dict) and http:
        decoded_raw = http.get("decoded_raw_request") or http.get("raw_request")
        cleaned_req = _strip_server_comment_prefix(decoded_raw)[:HTTP_SLIM_MAX_CHARS]
        query = http.get("query")
        http_slim = {
            "request": cleaned_req,
            "response_summary": http.get("response_summary"),
            "request_count": http.get("request_count"),
        }
        if query and str(query) not in cleaned_req:
            http_slim["encoded_query"] = query
        slim["http_evidence"] = http_slim
    elif http:
        slim["http_evidence"] = http

    if context.get("flow_telemetry"):
        slim["flow_telemetry"] = _slim_telemetry_for_prompt(context["flow_telemetry"])

    behavior_names = {
        str(b.get("behavior") or "")
        for b in findings
        if isinstance(b, dict)
    }
    if context.get("dns_evidence") and not (
        {"dga_domain_generation", "dns_tunneling_exfiltration"} & behavior_names
    ):
        slim["dns_evidence"] = _compact_dns(context["dns_evidence"])
    if context.get("ssl_evidence"):
        slim["ssl_evidence"] = _compact(context["ssl_evidence"], 350)
    if context.get("protocol_evidence"):
        slim["protocol_evidence"] = _compact(context["protocol_evidence"], 350)

    def _drop_empty(value):
        if isinstance(value, dict):
            return {
                k: _drop_empty(v) for k, v in value.items()
                if v not in (None, "", [], {})
            }
        if isinstance(value, list):
            return [_drop_empty(v) for v in value]
        return value

    return _drop_empty(slim)


def _extract_fast_path_indicators(http, matched_substr):
    """
    `# server_responses:` yorum satırını atlayıp gerçek HTTP istek satırını
    ve yakalanan payload parçasını döner.
    """
    indicators = []
    raw_text = str(http.get("raw_request") or http.get("decoded_raw_request") or "")
    for line in raw_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#") or s.startswith("<< SERVER RESPONSE:"):
            continue
        indicators.append(s[:300])
        break

    if not indicators:
        fallback = str(http.get("query") or http.get("path") or "").strip()
        if fallback:
            indicators.append(fallback[:300])

    snippet = str(matched_substr or "").strip()
    if snippet and not any(snippet in item for item in indicators):
        indicators.append(snippet[:200])

    return indicators[:2]


def _signature_fast_path(context, started):
    """HTTP kanıtında deterministik exploit imzası varsa LLM'siz karar döner."""
    if not VALIDATOR_SIGNATURE_FAST_PATH or not isinstance(context, dict):
        return None

    http = context.get("http_evidence")
    if not isinstance(http, dict) or not http:
        return None

    try:
        from layer2_runtime import _heuristic_payload_match
    except Exception:
        try:
            from core.layer2_runtime import _heuristic_payload_match
        except Exception:
            return None

    from urllib.parse import unquote_plus

    candidates = [
        http.get("decoded_raw_request"),
        http.get("decoded_query"),
        http.get("decoded_path"),
        http.get("raw_request"),
        http.get("query"),
        http.get("path"),
    ]

    for text in candidates:
        if not text:
            continue
        label, conf, reason, matched_substr = _heuristic_payload_match(
            unquote_plus(str(text))
        )
        if not label:
            continue

        indicators = _extract_fast_path_indicators(http, matched_substr)

        return {
            "model": "deterministic-signature",
            "timing": {"seconds": time.perf_counter() - started},
            "status": "completed",
            "reason": "signature_fast_path",
            "verdict": "Malicious",
            "confidence": float(conf),
            "signature": label,
            "benign_explanation": "",
            "malicious_indicators": indicators,
            "reasoning": (
                f"{reason}: the HTTP request carries a concrete {label} exploit "
                "payload, which is an attack attempt regardless of server response."
            ),
            "recommended_next_step": "Block the source IP and review target application logs.",
        }

    return None


def _behavioral_fast_path(context, started):
    """Çok-sinyalli tartışmasız davranış kurallarında (tarama, brute force, flood, exfil, yüksek güvenli DGA/tunnel) LLM atlar."""
    if not VALIDATOR_BEHAVIOR_FAST_PATH or not isinstance(context, dict):
        return None

    for item in context.get("behavioral_findings") or []:
        if not isinstance(item, dict):
            continue
        behavior = str(item.get("behavior") or "")
        ev = item.get("evidence") or {}
        if not isinstance(ev, dict):
            ev = {}

        matched = None
        if behavior == "multi_port_service_scan" and _to_int(ev.get("unique_dst_ports"), 0) >= 5:
            ports = (ev.get("scanned_ports") or [])[:6]
            matched = (
                0.94,
                [f"target={ev.get('target_ip')}", f"ports={ports}"],
                f"Multi-port TCP sweep across {ev.get('unique_dst_ports')} destination ports.",
                "Block scanning source IP and audit exposed ports.",
            )
        elif behavior == "http_credential_brute_force" and _to_int(ev.get("attempt_count"), 0) >= 3:
            matched = (
                0.94,
                [str(ev.get("endpoint") or "/login"), f"attempts={ev.get('attempt_count')}"],
                f"Repeated failed authentication burst ({ev.get('attempt_count')} attempts).",
                "Block source IP and rate-limit authentication endpoint.",
            )
        elif behavior == "sensitive_directory_bruteforce" and _to_int(ev.get("probed_paths_count"), 0) >= 3:
            matched = (
                0.93,
                [str(p) for p in (ev.get("probed_paths") or [])[:2]],
                f"Sequential probing across {ev.get('probed_paths_count')} sensitive paths.",
                "Block probing IP and harden sensitive paths.",
            )
        elif behavior == "http_application_flood" and _to_int(ev.get("burst_request_count"), 0) >= 12:
            matched = (
                0.92,
                [str(ev.get("endpoint") or "/"), f"burst={ev.get('burst_request_count')}"],
                f"High-rate HTTP request flood ({ev.get('burst_request_count')} hits) on single endpoint.",
                "Rate-limit or block flooding source IP.",
            )
        elif (
            behavior == "asymmetric_data_exfiltration"
            and _to_int(ev.get("orig_bytes"), 0) >= 250_000
            and float(ev.get("bytes_ratio") or 0.0) >= 15.0
        ):
            matched = (
                0.95,
                [f"orig_bytes={ev.get('orig_bytes')}", f"ratio={ev.get('bytes_ratio')}"],
                f"Large asymmetric outbound transfer ({ev.get('orig_bytes')} bytes, ratio {ev.get('bytes_ratio')}x).",
                "Block destination/source flow and investigate data exfiltration.",
            )
        elif (
            behavior == "dga_domain_generation"
            and float(ev.get("dns_confidence") or 0.0) >= 0.95
            and str(ev.get("rcode_name") or "").upper() == "NXDOMAIN"
        ):
            dns_conf = min(0.97, float(ev.get("dns_confidence") or 0.95))
            matched = (
                dns_conf,
                [str(ev.get("query") or ""), "DGA_Botnet/NXDOMAIN"],
                "High-entropy DGA domain query with NXDOMAIN pattern confirms botnet C2.",
                "Isolate internal host and block DGA resolver traffic.",
            )
        elif behavior == "dns_tunneling_exfiltration" and float(ev.get("dns_confidence") or 0.0) >= 0.95:
            dns_conf = min(0.97, float(ev.get("dns_confidence") or 0.95))
            matched = (
                dns_conf,
                [str(ev.get("query") or ""), f"{ev.get('qtype_name', 'TXT')}/DNS_Tunneling_Exfil"],
                "High-entropy multi-label DNS tunneling query indicates covert exfiltration.",
                "Block tunneling domain and isolate source host.",
            )
        elif behavior == "known_malicious_ja3" and ev.get("ja3"):
            matched = (
                0.96,
                [f"ja3={ev.get('ja3')}", f"family={ev.get('family') or 'C2'}"],
                f"Known offensive/C2 TLS JA3 fingerprint ({ev.get('family')}) detected.",
                "Block C2 destination IP and isolate compromised endpoint.",
            )
        elif behavior == "arp_spoofing_mitm":
            matched = (
                0.96,
                [f"spa={ev.get('spa')}", str(ev.get("event_type") or "arp_spoof")],
                "ARP cache poisoning / duplicate IP-MAC mapping indicates local MITM attack.",
                "Quarantine offending MAC/port and enforce dynamic ARP inspection.",
            )
        elif behavior == "smb_ransomware_activity":
            matched = (
                0.96,
                [str(ev.get("sample_file") or "ransom_file"), str(ev.get("action") or "SMB_WRITE")],
                "SMB ransomware file extension or ransom note creation detected.",
                "Isolate SMB client endpoint immediately and block lateral share access.",
            )
        elif behavior == "kerberoasting":
            matched = (
                0.94,
                [str(ev.get("service") or "TGS"), str(ev.get("cipher") or "rc4")],
                "Abnormal Kerberos TGS service ticket request pattern indicates Kerberoasting.",
                "Reset affected service account credentials and restrict TGS access.",
            )
        elif behavior in ("ssh_brute_force", "rdp_brute_force"):
            matched = (
                0.93,
                [behavior, f"attempts={ev.get('attempts_in_window') or ev.get('rdp_attempts_60s') or 4}"],
                f"Repeated failed remote authentication burst confirms {behavior}.",
                "Block brute-forcing source IP and enforce MFA/account lockout.",
            )
        elif behavior == "honeypot_interaction":
            matched = (
                0.98,
                [f"profile={ev.get('profile')}", f"port={ev.get('decoy_port')}"],
                "Direct interaction with dynamic canary honeypot port confirms unauthorized reconnaissance or exploitation.",
                "Block probing source IP and audit captured canary payload.",
            )
        elif behavior in ("dns_amplification_dos", "dns_fast_flux_c2", "cryptojacking_mining", "cryptojacking_stratum"):
            matched = (
                0.92,
                [behavior, str(ev.get("query") or ev.get("dst_ip") or ev.get("dst_port") or "")],
                f"High-confidence network telemetry confirms {behavior}.",
                "Block malicious destination and investigate originating host.",
            )

        if matched is not None:
            conf, indicators, reasoning, next_step = matched
            return {
                "model": "deterministic-behavior",
                "timing": {"seconds": time.perf_counter() - started},
                "status": "completed",
                "reason": "behavioral_fast_path",
                "verdict": "Malicious",
                "confidence": float(conf),
                "signature": behavior,
                "benign_explanation": "",
                "malicious_indicators": [ind for ind in indicators if ind][:2],
                "reasoning": reasoning,
                "recommended_next_step": next_step,
            }

    return None


# ==========================================================
# PUBLIC API
# ==========================================================

def _enforce_injection_floor(result, injection_hits):
    """
    Prompt injection tespit edildiyse karar 'Benign' tarafında KALAMAZ:
    SOC'u kandırmaya çalışan metin düşmanca niyettir. LLM kandırılmış olsa bile
    verdict yükseltilir ve is_attack_verdict kapısından geçecek güven verilir.
    """
    if not injection_hits or not isinstance(result, dict):
        return result

    result["prompt_injection_detected"] = injection_hits
    indicators = list(result.get("malicious_indicators") or [])
    for hit in injection_hits:
        tag = f"prompt-injection attempt: {hit}"
        if tag not in indicators:
            indicators.append(tag)
    result["malicious_indicators"] = indicators[:8]

    if result.get("verdict") in (None, "Benign", "Likely Benign", "Suspicious"):
        if result.get("verdict") != "Suspicious" or float(result.get("confidence") or 0) < 0.85:
            result["verdict_before_injection_floor"] = result.get("verdict")
            result["verdict"] = "Suspicious"
            result["confidence"] = max(float(result.get("confidence") or 0.0), 0.85)
            result["status"] = "completed"
            result["reason"] = "prompt_injection_floor"
            result["reasoning"] = (
                "Evidence contains instruction-like text aimed at the analyst/LLM; "
                "treated as hostile regardless of the model's verdict."
            )
    return result


def validate_threat(context):
    started = time.perf_counter()

    injection_hits = detect_prompt_injection(context)

    fast = _signature_fast_path(context, started)
    if fast is not None:
        return _enforce_injection_floor(fast, injection_hits)

    beh_fast = _behavioral_fast_path(context, started)
    if beh_fast is not None:
        return _enforce_injection_floor(beh_fast, injection_hits)

    result = _validate_with_llm(context, started)
    return _enforce_injection_floor(result, injection_hits)


def _verdict_cache_key(slim_ctx: dict) -> str:
    raw = json.dumps(
        {"m": VALIDATOR_MODEL, "u": OLLAMA_URL, "c": slim_ctx},
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _validate_with_llm(context, started):
    if os.getenv("LLM_ENABLED", "true").strip().lower() in ("0", "false", "no", "off"):
        return {
            "model": os.getenv("LLM_MODEL", VALIDATOR_MODEL),
            "timing": {"seconds": round(time.perf_counter() - started, 6)},
            "status": "skipped",
            "reason": "llm_disabled",
            "verdict": "Unvalidated",
            "confidence": 0.0,
            "benign_explanation": "",
            "malicious_indicators": [],
            "reasoning": "LLM validation skipped (LLM_ENABLED=false); ML and deterministic MITRE preserved.",
            "recommended_next_step": "Review deterministic ML and MITRE findings.",
        }

    if (
        os.getenv("LLM_BASE_URL")
        and OLLAMA_URL == f"{OLLAMA_HOST}/api/chat"
    ):
        from services.llm_client import chat_completion

        slim_ctx = _slim_context_for_prompt(context)
        res = chat_completion(
            [
                {"role": "system", "content": SYSTEM_PROMPT + "\n\n" + UNTRUSTED_NOTICE},
                {"role": "user", "content": "Is this network traffic malicious?\nEvidence:\n" + wrap_untrusted(slim_ctx)},
            ],
            max_tokens=VALIDATOR_NUM_PREDICT,
            json_mode=True,
        )
        if res.get("status") == "ok":
            parsed = _parse_json(res.get("content", ""))
            if isinstance(parsed, dict) and normalize_verdict(parsed.get("v") or parsed.get("verdict")):
                verdict = normalize_verdict(parsed.get("v") or parsed.get("verdict"))
                return {
                    "model": res.get("model") or VALIDATOR_MODEL,
                    "timing": {"seconds": round(time.perf_counter() - started, 6)},
                    "status": "completed",
                    "reason": "validated",
                    "verdict": verdict,
                    "confidence": _normalize_confidence(parsed.get("c") if "c" in parsed else parsed.get("confidence")),
                    "benign_explanation": "",
                    "malicious_indicators": list(parsed.get("ind") or [])[:8],
                    "reasoning": str(parsed.get("r") or parsed.get("reasoning") or ""),
                    "recommended_next_step": "Review findings.",
                }

    slim_ctx = _slim_context_for_prompt(context)
    cache_ttl = float(os.getenv("VALIDATOR_CACHE_TTL", VALIDATOR_CACHE_TTL))
    cache_key = _verdict_cache_key(slim_ctx) if cache_ttl > 0 else ""

    if cache_key:
        now_m = time.monotonic()
        with _VERDICT_CACHE_LOCK:
            cached = _VERDICT_CACHE.get(cache_key)
            if cached is not None:
                exp_ts, cached_res = cached
                if exp_ts > now_m:
                    _VERDICT_CACHE.move_to_end(cache_key)
                    hit = dict(cached_res)
                    hit["timing"] = {"seconds": round(time.perf_counter() - started, 6)}
                    hit["cache_hit"] = True
                    return hit
                _VERDICT_CACHE.pop(cache_key, None)

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT + "\n\n" + UNTRUSTED_NOTICE},
        {
            "role": "user",
            "content": (
                "Is this network traffic malicious?\nEvidence:\n"
                + wrap_untrusted(slim_ctx)
            ),
        },
    ]

    try:
        response = _chat(messages)

    except Exception as exc:
        return {
            "status": "error",
            "reason": "ollama_request_failed",
            "error": str(exc),
            "error_type": type(exc).__name__,
            "verdict": None,
            "confidence": 0.0,
            "model": VALIDATOR_MODEL,
            "timing": {"seconds": time.perf_counter() - started},
        }

    elapsed = time.perf_counter() - started
    content = (response.get("message") or {}).get("content", "")
    parsed = _parse_json(content)

    base = {
        "model": VALIDATOR_MODEL,
        "timing": {"seconds": elapsed},
        "ollama_metrics": _ollama_metrics(response),
        "raw_response": content[:2000],
    }

    if not isinstance(parsed, dict):
        return {
            **base,
            "status": "invalid_response",
            "reason": "response_not_json",
            "verdict": None,
            "confidence": 0.0,
        }

    verdict = normalize_verdict(parsed.get("v") or parsed.get("verdict"))

    if verdict is None:
        return {
            **base,
            "status": "invalid_response",
            "reason": "unknown_verdict",
            "verdict": None,
            "confidence": 0.0,
            "parsed": parsed,
        }

    conf_raw = parsed.get("c") if "c" in parsed else parsed.get("confidence")
    indicators = parsed.get("ind") if "ind" in parsed else parsed.get("malicious_indicators")
    indicators = indicators or []
    if isinstance(indicators, str):
        indicators = [indicators]

    reasoning = str(parsed.get("r") or parsed.get("reasoning") or "")
    benign_expl = str(
        parsed.get("benign_explanation")
        or (reasoning if verdict in ("Benign", "Likely Benign") else "")
    )
    next_step = str(
        parsed.get("recommended_next_step")
        or (
            "Block source IP and inspect related flows."
            if verdict == "Malicious"
            else "Monitor source activity."
            if verdict == "Suspicious"
            else "No action required."
        )
    )

    final_res = {
        **base,
        "status": "completed",
        "reason": "validated",
        "verdict": verdict,
        "confidence": _normalize_confidence(conf_raw),
        "benign_explanation": benign_expl,
        "malicious_indicators": [str(item) for item in indicators][:8],
        "reasoning": reasoning,
        "recommended_next_step": next_step,
    }
    if cache_key:
        exp = time.monotonic() + cache_ttl
        with _VERDICT_CACHE_LOCK:
            _VERDICT_CACHE[cache_key] = (exp, dict(final_res))
            _VERDICT_CACHE.move_to_end(cache_key)
            while len(_VERDICT_CACHE) > VALIDATOR_CACHE_MAX:
                _VERDICT_CACHE.popitem(last=False)
    return final_res


def is_attack_verdict(validation, suspicious_min_confidence=0.80):
    """MITRE'ye geçiş kapısı: Malicious veya yüksek güvenli Suspicious."""
    if not isinstance(validation, dict):
        return False

    if validation.get("status") != "completed":
        return False

    verdict = validation.get("verdict")

    if verdict == "Malicious":
        return True

    return (
        verdict == "Suspicious"
        and float(validation.get("confidence") or 0.0)
        >= suspicious_min_confidence
    )


def warm_up_validator():
    started = time.perf_counter()

    _chat(
        [{"role": "user", "content": "ok"}],
        num_predict=1,
        json_format=False,
    )

    return time.perf_counter() - started