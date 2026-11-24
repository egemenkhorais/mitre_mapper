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

import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.request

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

OLLAMA_URL = "http://127.0.0.1:11434/api/chat"
VALIDATOR_MODEL = "qwen3:8b"
VALIDATOR_TIMEOUT = 120
VALIDATOR_KEEP_ALIVE = "30m"
# Çıktı ~55-80 token; 17 tok/s üretim hızında kısa tutmak doğrudan ~2-3 sn kazandırır.
VALIDATOR_NUM_PREDICT = 120
# ÖNEMLİ: Validator, MITRE agent ve Action agent AYNI num_ctx'i kullanmalı.
# Farklı num_ctx Ollama'nın modeli her çağrıda yeniden yüklemesine yol açar (~4 sn).
VALIDATOR_NUM_CTX = 3072

# Hızlı yol: HTTP isteğinde deterministik exploit imzası (SQLi / XSS / Path
# Traversal / Command Injection) varsa LLM'e sormadan "Malicious" verilir.
# Bu imzalar regex ile kanıtlanmış somut payload'lardır; LLM zaten bu durumda
# her seferinde %100 "Malicious" diyor ve ~18 sn harcıyordu.
VALIDATOR_SIGNATURE_FAST_PATH = True

# Qwen3 düşünme modunu kapatır (ollama run --think=false eşdeğeri).
VALIDATOR_DISABLE_THINKING = True

# Prompt'a giren ham HTTP isteği için karakter sınırı.
HTTP_PROMPT_MAX_CHARS = 3500
HTTP_SLIM_MAX_CHARS = 600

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

SYSTEM_PROMPT = """Senior SOC analyst validating raw network/HTTP telemetry. Separate normal traffic (mDNS, SSDP, routine browsing, single normal TCP flows) from attacks.

Rules:
1. Inspect `http_evidence` (including URL-encoded payloads) carefully. Failed responses (401/403/404/500) on an exploit or probing attempt are STILL Malicious.
2. Flag Malicious/Suspicious on rapid sequential requests (ID/path enumeration, credential brute force), port scans, floods, or sensitive data exfiltration.
3. Flag Benign/Likely Benign only when traffic is routine discovery or normal without attack/scan/flood signals.
4. `malicious_indicators`: copy up to 2 literal substrings from the evidence; never invent indicators.

Verdicts: Benign | Likely Benign | Suspicious | Malicious
Return ONLY JSON:
{"verdict":"...","confidence":0-100,"benign_explanation":"<=8 words or empty if Malicious","malicious_indicators":["<=2 literal items"],"reasoning":"<=15 words","recommended_next_step":"<=8 words"}"""


# ==========================================================
# NETWORK FACTS (karar değil, gerçek)
# ==========================================================

PROTOCOL_NAMES = {
    6: "TCP",
    17: "UDP",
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


def build_network_facts(flow_info):
    flow_info = flow_info or {}

    protocol = _to_int(flow_info.get("protocol"))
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


def build_validation_context(
        flow_info,
        behavioral_findings=None,
        http_evidence=None,
        activity=None,
        packet_count=None,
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

    return {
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
    )


# ==========================================================
# OLLAMA
# ==========================================================

def _post_chat(payload):
    request = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(request, timeout=VALIDATOR_TIMEOUT) as response:
        return json.loads(response.read().decode("utf-8"))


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
            for list_key in ("recent_requests", "observed_queries", "scanned_ports"):
                val = ev_copy.get(list_key)
                if isinstance(val, list) and len(val) > 5:
                    ev_copy[list_key] = val[-5:] if list_key != "scanned_ports" else val[:8]
            entry["evidence"] = ev_copy
        slim_list.append(entry)
    return slim_list


def _slim_telemetry_for_prompt(telemetry):
    if not isinstance(telemetry, dict):
        return telemetry
    t = dict(telemetry)
    t.pop("tcp_packets", None)
    flags = t.get("tcp_flags")
    if isinstance(flags, dict):
        t["tcp_flags"] = {k: v for k, v in flags.items() if v}
    return t


def _slim_context_for_prompt(context):
    """
    LLM'e giden kanıtı küçültür (kayıtlı bağlam DEĞİŞMEZ, sadece prompt kopyası).
    Gereksiz tekrarlar (IP boolean özellikleri, `src_port`, `dst_port_service`,
    `# server_responses:` öneki, sıfır TCP bayrakları, uzun tekrarlayan gövde) atılır.
    """
    if not isinstance(context, dict):
        return context

    slim = {}

    facts = dict(context.get("network_facts") or {})
    for key in ("src_ip_properties", "dst_ip_properties", "src_port", "dst_port_service"):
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

    if context.get("behavioral_findings"):
        slim["behavioral_findings"] = _slim_findings_for_prompt(
            context["behavioral_findings"]
        )

    if isinstance(http, dict) and http:
        decoded_raw = http.get("decoded_raw_request") or http.get("raw_request")
        cleaned_req = _strip_server_comment_prefix(decoded_raw)
        slim["http_evidence"] = {
            "request": cleaned_req[:HTTP_SLIM_MAX_CHARS],
            "encoded_query": http.get("query"),
            "response_summary": http.get("response_summary"),
            "request_count": http.get("request_count"),
        }
    elif http:
        slim["http_evidence"] = http

    if context.get("flow_telemetry"):
        slim["flow_telemetry"] = _slim_telemetry_for_prompt(context["flow_telemetry"])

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

    result = _validate_with_llm(context, started)
    return _enforce_injection_floor(result, injection_hits)


def _validate_with_llm(context, started):
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT + "\n\n" + UNTRUSTED_NOTICE},
        {
            "role": "user",
            "content": (
                "Is this network traffic malicious?\nEvidence:\n"
                + wrap_untrusted(_slim_context_for_prompt(context))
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

    verdict = normalize_verdict(parsed.get("verdict"))

    if verdict is None:
        return {
            **base,
            "status": "invalid_response",
            "reason": "unknown_verdict",
            "verdict": None,
            "confidence": 0.0,
            "parsed": parsed,
        }

    indicators = parsed.get("malicious_indicators") or []

    if isinstance(indicators, str):
        indicators = [indicators]

    return {
        **base,
        "status": "completed",
        "reason": "validated",
        "verdict": verdict,
        "confidence": _normalize_confidence(parsed.get("confidence")),
        "benign_explanation": str(parsed.get("benign_explanation") or ""),
        "malicious_indicators": [str(item) for item in indicators][:8],
        "reasoning": str(parsed.get("reasoning") or ""),
        "recommended_next_step": str(parsed.get("recommended_next_step") or ""),
    }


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