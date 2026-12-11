"""
app/main.py
===========
Adım 3: FastAPI ile Asenkron Hibrit Inference Servisi (<10ms Senkron + Arka Plan LLM).

Mimari Akış:
1. Gelen ağ akışı (39 NetFlow v2 özniteliği + opsiyonel HTTP L7 payload) `app/schemas.py`
   içindeki Pydantic v2 modelleri ile doğrulanır.
2. Katman 1 (XGBoost) + Katman 2 (TF-IDF + Heuristik Payload) senkron olarak <10ms içinde
   koşar; saldırı sınıfını, birleşik risk skorunu, deterministik temel MITRE ATT&CK
   ID'sini (örn. T1190, T1110, T1046) ve Güvenlik Duvarı / NAC aksiyon direktifini
   (`DROP_AND_QUARANTINE_IP`, `RATE_LIMIT_AND_WAF_CHALLENGE`, `ALLOW`) anında döner.
3. Eğer trafik Anomali (`ALERT` veya `REVIEW`) olarak işaretlendiyse, 1-3 saniye süren
   Ollama (`qwen3:8b`) Threat Validator + RAG MITRE ATT&CK açıklaması + SOAR Aksiyon Planı
   FastAPI `BackgroundTasks` üzerinden asenkron olarak arka planda tetiklenir ve sonuç
   `alerts/<alert_id>.json` dosyasına (mevcut `soc_api.py` ve `dashboard.html` ile %100 uyumlu)
   yazılır.
"""

from __future__ import annotations

import asyncio
import hmac
import os
import re
import sys
import threading
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

# Proje kök dizinini ve core/dashboard paketlerini sys.path'e ekle
BASE_DIR = Path(__file__).resolve().parent.parent
for _sub in (BASE_DIR, BASE_DIR / "core", BASE_DIR / "dashboard"):
    if str(_sub) not in sys.path:
        sys.path.insert(0, str(_sub))

from mlops.train_and_log import EXPECTED_39_FEATURES, ensure_macos_libomp

# macOS Apple Silicon üzerinde libomp.dylib'i otomatik bağla
ensure_macos_libomp()

import joblib
import json
import numpy as np
from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, StreamingResponse
from pydantic import BaseModel, Field

from action_agent import run_action_agent, skipped_action
from app.schemas import (
    AsyncLLMTaskStatus,
    FastMitreMapping,
    HybridInferenceRequest,
    HybridInferenceResponse,
    ImmediateFirewallDirective,
    Layer1PredictionSummary,
    Layer2PredictionSummary,
)
from behaviour_engine import detect_behaviors, update_host_state
from core.event_bus import (
    CHANNEL_ALERTS_PUBSUB,
    STREAM_ZEEK_CONN,
    STREAM_ZEEK_DNS,
    STREAM_ZEEK_HONEYPOT,
    STREAM_ZEEK_HTTP,
    STREAM_ZEEK_PROTO,
    STREAM_ZEEK_SSL,
    RedisStreamBus,
    create_event_bus,
)
from services.llm_client import LLMConfig
from services.pcap_analyzer import analyze_pcap_file, run_on_demand_ai_analysis
from services.security_guards import (
    RATE_LIMITER,
    get_client_ip,
    safe_unlink_temp_pcap,
    stream_validate_and_save_pcap,
    verify_demo_access_code,
    verify_turnstile,
)

DEMO_CACHE_DIR = BASE_DIR / "demo_cache"
PCAP_DEMO_HTML = BASE_DIR / "dashboard" / "pcap_demo.html"
_DEMO_ID_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
from correlation_engine import correlate
from layer2_runtime import Layer2PayloadClassifier
from mitre_runner import run_mitre_from_alert, safe_json_value, skipped_mitre
from threat_validator import (
    VALIDATOR_MODEL,
    context_from_alert,
    is_attack_verdict,
    validate_threat,
)

MODEL_PATH = BASE_DIR / "artifacts" / "xgb_nfv2_model.joblib"
ENCODER_PATH = BASE_DIR / "artifacts" / "label_encoder.joblib"
LAYER2_MODEL_PATH = BASE_DIR / "models" / "payload_attack_classifier_v2.joblib"
ALERTS_DIR = BASE_DIR / "alerts"

# =====================================================================
# DETERMINİSTİK HIZLI MITRE ATT&CK HARİTASI (<1ms NAC/Firewall Yanıtı İçin)
# Yalnızca ağdan gözlemlenebilir (network-observable) MITRE teknikleri!
# =====================================================================
FAST_MITRE_MAP: dict[str, dict[str, str]] = {
    "Benign": {
        "technique_id": "NONE",
        "technique_name": "Normal Network Traffic",
        "tactic": "None",
        "visibility_tier": "none",
    },
    "Web Attack": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "sql_injection": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (SQLi)",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "xss": {
        "technique_id": "T1189",
        "technique_name": "Drive-by Compromise / Cross-Site Scripting (XSS)",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "path_traversal": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (Path Traversal / LFI)",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "command_injection": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (OS Command Injection)",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "ssrf": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (SSRF / Metadata)",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "ssti_rce": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (SSTI RCE)",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "jndi_exploit": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (Log4Shell JNDI)",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "privilege_escalation": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts (Privilege Escalation / JWT Bypass)",
        "tactic": "Privilege Escalation",
        "visibility_tier": "content_visible",
    },
    "Exploitation": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "Brute Force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force (Credential Guessing)",
        "tactic": "Credential Access",
        "visibility_tier": "flow_visible",
    },
    "password": {
        "technique_id": "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "visibility_tier": "flow_visible",
    },
    "Reconnaissance": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "visibility_tier": "flow_visible",
    },
    "Fuzzers": {
        "technique_id": "T1595.002",
        "technique_name": "Active Scanning: Vulnerability Scanning / Fuzzing",
        "tactic": "Reconnaissance",
        "visibility_tier": "content_visible",
    },
    "DoS": {
        "technique_id": "T1499",
        "technique_name": "Endpoint Denial of Service",
        "tactic": "Impact",
        "visibility_tier": "flow_visible",
    },
    "DDoS": {
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
        "tactic": "Impact",
        "visibility_tier": "flow_visible",
    },
    "Bot": {
        "technique_id": "T1071.001",
        "technique_name": "Application Layer Protocol: Web Protocols (C2)",
        "tactic": "Command and Control",
        "visibility_tier": "flow_visible",
    },
    "Backdoor": {
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol (Backdoor C2 Channel)",
        "tactic": "Command and Control",
        "visibility_tier": "flow_visible",
    },
    "MITM": {
        "technique_id": "T1557",
        "technique_name": "Adversary-in-the-Middle",
        "tactic": "Credential Access",
        "visibility_tier": "flow_visible",
    },
    "Theft": {
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "visibility_tier": "flow_visible",
    },
    "Infiltration": {
        "technique_id": "T1021",
        "technique_name": "Remote Services (Lateral Movement)",
        "tactic": "Lateral Movement",
        "visibility_tier": "flow_visible",
    },
    "Worms": {
        "technique_id": "T1210",
        "technique_name": "Exploitation of Remote Services (Worm Propagation)",
        "tactic": "Lateral Movement",
        "visibility_tier": "content_visible",
    },
    "Ransomware": {
        "technique_id": "T1071",
        "technique_name": "Application Layer Protocol (Ransomware C2 / Extortion)",
        "tactic": "Command and Control",
        "visibility_tier": "flow_visible",
    },
    "xxe": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (XXE Injection)",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "deserialization": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (Insecure Deserialization)",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "webshell_c2": {
        "technique_id": "T1505.003",
        "technique_name": "Server Software Component: Web Shell",
        "tactic": "Persistence",
        "visibility_tier": "content_visible",
    },
    "malicious_file_upload": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (Malicious Upload)",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "api_graphql_abuse": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application (API/GraphQL Abuse)",
        "tactic": "Initial Access",
        "visibility_tier": "content_visible",
    },
    "Cryptojacking": {
        "technique_id": "T1496",
        "technique_name": "Resource Hijacking (Cryptojacking)",
        "tactic": "Impact",
        "visibility_tier": "flow_visible",
    },
    "ARP_Spoofing_MITM": {
        "technique_id": "T1557.002",
        "technique_name": "Adversary-in-the-Middle: ARP Cache Poisoning",
        "tactic": "Credential Access",
        "visibility_tier": "flow_visible",
    },
    "Impact_Ransomware": {
        "technique_id": "T1486",
        "technique_name": "Data Encrypted for Impact (Ransomware)",
        "tactic": "Impact",
        "visibility_tier": "flow_visible",
    },
    "Credential_Access": {
        "technique_id": "T1558.003",
        "technique_name": "Steal or Forge Kerberos Tickets: Kerberoasting",
        "tactic": "Credential Access",
        "visibility_tier": "flow_visible",
    },
    "Honeypot_Tripwire": {
        "technique_id": "T1046",
        "technique_name": "Dynamic Canary Honeypot Interaction",
        "tactic": "Discovery",
        "visibility_tier": "flow_visible",
    },
}


class _RuntimeState:
    xgb_model: Any = None
    label_encoder: Any = None
    layer2_classifier: Layer2PayloadClassifier | None = None
    lock = threading.Lock()


STATE = _RuntimeState()


def _load_models_if_needed() -> None:
    with STATE.lock:
        if STATE.xgb_model is None:
            STATE.xgb_model = joblib.load(MODEL_PATH)
            # Tekil akış çıkarımında OpenMP thread başlatma gecikmesini önle (<3ms çıkarım)
            STATE.xgb_model.set_params(n_jobs=1)
            try:
                STATE.xgb_model.get_booster().set_param({"nthread": 1})
            except Exception:
                pass
        if STATE.label_encoder is None:
            STATE.label_encoder = joblib.load(ENCODER_PATH)
        if STATE.layer2_classifier is None and LAYER2_MODEL_PATH.is_file():
            STATE.layer2_classifier = Layer2PayloadClassifier(
                model_path=str(LAYER2_MODEL_PATH),
                confidence_threshold=0.80,
                max_payload_length=16384,
                decode_payload=True,
            )


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ALERTS_DIR.mkdir(parents=True, exist_ok=True)
    try:
        _load_models_if_needed()
        if STATE.xgb_model is not None:
            dummy = np.zeros((1, len(EXPECTED_39_FEATURES)), dtype=np.float32)
            STATE.xgb_model.predict_proba(dummy)
    except Exception:
        pass
    yield


_IS_PRODUCTION = os.getenv("APP_ENV", "local").strip().lower() == "production"

app = FastAPI(
    title="MITRE ATT&CK Hybrid SOC Inference API",
    description=(
        "Gerçek zamanlı (<10ms) Katman 1 XGBoost + Katman 2 TF-IDF/Heuristik "
        "sınıflandırma ve BackgroundTasks tabanlı asenkron Ollama (Qwen) SOC raporlama servisi."
    ),
    version="2.0.0",
    lifespan=lifespan,
    docs_url=None if _IS_PRODUCTION else "/docs",
    redoc_url=None if _IS_PRODUCTION else "/redoc",
    openapi_url=None if _IS_PRODUCTION else "/openapi.json",
)

_RAW_CORS_ORIGINS = os.getenv("SOC_CORS_ORIGINS", "http://127.0.0.1:8765,http://localhost:8765")
_ALLOWED_CORS_ORIGINS = [
    origin.strip()
    for origin in _RAW_CORS_ORIGINS.split(",")
    if origin.strip() and origin.strip() != "*"
] or ["http://127.0.0.1:8765", "http://localhost:8765"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-SOC-Token", "Authorization", "X-Demo-Access-Code", "X-Turnstile-Token"],
)


@app.middleware("http")
async def _security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    if os.getenv("APP_ENV", "local").strip().lower() == "production":
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


def _resolve_fast_mitre(label: str, layer2_attack_type: str | None) -> FastMitreMapping:
    if layer2_attack_type and layer2_attack_type in FAST_MITRE_MAP:
        entry = FAST_MITRE_MAP[layer2_attack_type]
    else:
        entry = FAST_MITRE_MAP.get(label, FAST_MITRE_MAP["Exploitation"])
    return FastMitreMapping(
        technique_id=entry["technique_id"],
        technique_name=entry["technique_name"],
        tactic=entry["tactic"],
        visibility_tier=entry["visibility_tier"],  # type: ignore[arg-type]
    )


def _build_firewall_directive(
    src_ip: str,
    decision: str,
    severity: str,
    risk_score: int,
    final_label: str,
) -> ImmediateFirewallDirective:
    if decision == "BENIGN" or final_label == "Benign":
        return ImmediateFirewallDirective(
            action="ALLOW",
            severity="informational",
            risk_score=max(0, min(100, risk_score)),
            block_recommended=False,
            ttl_seconds=0,
            nac_rule_preview=f"# Benign flow from {src_ip} - no block rule applied",
        )

    if severity in ("critical", "high") or risk_score >= 70:
        return ImmediateFirewallDirective(
            action="DROP_AND_QUARANTINE_IP",
            severity=severity if severity in ("critical", "high") else "high",  # type: ignore[arg-type]
            risk_score=max(70, min(100, risk_score)),
            block_recommended=True,
            ttl_seconds=3600,
            nac_rule_preview=f"pfctl -t soc_blocklist -T add {src_ip}  # TTL=3600s ({final_label})",
        )

    if decision == "ALERT" or risk_score >= 45:
        return ImmediateFirewallDirective(
            action="RATE_LIMIT_AND_WAF_CHALLENGE",
            severity="medium",
            risk_score=max(45, min(100, risk_score)),
            block_recommended=False,
            ttl_seconds=900,
            nac_rule_preview=f"pfctl -t soc_ratelimit -T add {src_ip}  # TTL=900s ({final_label})",
        )

    return ImmediateFirewallDirective(
        action="MONITOR",
        severity="low",
        risk_score=max(20, min(100, risk_score)),
        block_recommended=False,
        ttl_seconds=300,
        nac_rule_preview=f"# Monitor suspicious source {src_ip} ({final_label})",
    )


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    with tmp_path.open("w", encoding="utf-8") as f:
        json.dump(safe_json_value(payload), f, indent=2, ensure_ascii=False)
    tmp_path.replace(path)


# =====================================================================
# ARKA PLAN (ASYNC BACKGROUND TASK): OLLAMA LLM + MITRE RAG + SOAR
# =====================================================================
def _run_deep_soc_llm_pipeline(alert_json_path: Path, alert_payload: dict[str, Any]) -> None:
    """
    FastAPI `BackgroundTasks` tarafından HTTP yanıtı döndükten hemen sonra
    arka planda çalıştırılır. 1-3 saniye süren yerel LLM (Ollama Qwen3:8b)
    doğrulamasını, MITRE ATT&CK eşlemesini ve SOAR aksiyon planını üretip
    `alerts/<alert_id>.json` dosyasını atomik olarak günceller.
    """
    try:
        alert_payload["llm_pipeline_status"] = "running"
        _atomic_write_json(alert_json_path, alert_payload)

        validation_context = context_from_alert(alert_payload)
        threat_validation = validate_threat(validation_context)
        threat_validation["triggered_by"] = "fastapi_background_task"
        threat_validation["validated_at"] = time.time()

        alert_payload["threat_validation"] = safe_json_value(threat_validation)
        alert_payload["validation_context"] = safe_json_value(validation_context)
        alert_payload["final_verdict"] = (threat_validation or {}).get("verdict") or "Unvalidated"

        if is_attack_verdict(threat_validation, 0.80):
            mitre_analysis = run_mitre_from_alert(alert_payload, threat_validation)
            mitre_analysis["triggered_by"] = "fastapi_background_task"
            alert_payload["mitre_analysis"] = safe_json_value(mitre_analysis)

            action_resp = run_action_agent(alert_payload, force=False)
            action_resp["triggered_by"] = "fastapi_background_task"
            alert_payload["action_response"] = safe_json_value(action_resp)
        else:
            verdict_name = (threat_validation or {}).get("verdict", "Unknown")
            alert_payload["mitre_analysis"] = skipped_mitre(
                "skipped",
                "verdict_not_attack",
                f"MITRE not needed: verdict={verdict_name}.",
            )
            alert_payload["action_response"] = skipped_action(
                "skipped",
                "verdict_not_attack",
                f"Action Agent skipped: verdict={verdict_name}.",
            )

        alert_payload["llm_pipeline_status"] = "completed"
        alert_payload["llm_completed_at"] = time.time()
        _atomic_write_json(alert_json_path, alert_payload)
    except Exception as exc:
        alert_payload["llm_pipeline_status"] = "error"
        alert_payload["llm_error"] = str(exc)
        _atomic_write_json(alert_json_path, alert_payload)


# =====================================================================
# FASTAPI ENDPOINTS
# =====================================================================
class ZeekIngestRequest(BaseModel):
    log_type: Literal["conn", "http", "dns", "ssl", "ssh", "smb_mapping", "smb_files", "kerberos", "rdp", "arp", "honeypot"]
    records: list[dict[str, Any]] = Field(default_factory=list, max_length=2000)


_ZEEK_INGEST_STREAMS = {
    "conn": STREAM_ZEEK_CONN,
    "http": STREAM_ZEEK_HTTP,
    "dns": STREAM_ZEEK_DNS,
    "ssl": STREAM_ZEEK_SSL,
    "ssh": STREAM_ZEEK_PROTO,
    "smb_mapping": STREAM_ZEEK_PROTO,
    "smb_files": STREAM_ZEEK_PROTO,
    "kerberos": STREAM_ZEEK_PROTO,
    "rdp": STREAM_ZEEK_PROTO,
    "arp": STREAM_ZEEK_PROTO,
    "honeypot": STREAM_ZEEK_HONEYPOT,
}
_LOOPBACK_CLIENTS = {"127.0.0.1", "::1", "localhost", "testclient"}
_NON_ALERT_JSONS = frozenset(
    {"actions_ledger.json", "waf_rules.json", "blocked_ips.json", "rate_limits.json", "incidents.json"}
)
_ALERT_ID_RE = re.compile(r"^[A-Za-z0-9_.-]+\.json$")


def _require_soc_auth(request: Request) -> None:
    """
    Allow loopback bypass ONLY in non-production local mode without proxy headers;
    require SOC_API_TOKEN for all remote callers, proxied requests, or production deployments.
    """
    app_env = os.getenv("APP_ENV", "local").strip().lower()
    client_host = request.client.host if request.client else ""
    if app_env != "production" and client_host in _LOOPBACK_CLIENTS and not request.headers.get("x-forwarded-for"):
        return
    token = os.getenv("SOC_API_TOKEN", "")
    if not token:
        raise HTTPException(
            status_code=401,
            detail="Remote access requires SOC_API_TOKEN (X-SOC-Token or Bearer token).",
        )
    supplied = request.headers.get("X-SOC-Token") or ""
    auth = request.headers.get("Authorization") or ""
    if auth.lower().startswith("bearer "):
        supplied = auth[7:].strip()
    if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Invalid or missing SOC_API_TOKEN.")


class PcapAiAnalyzeRequest(BaseModel):
    flows: list[dict[str, Any]] = Field(default_factory=list, max_length=100)
    turnstile_token: str | None = Field(default=None, max_length=2048)
    access_code: str | None = Field(default=None, max_length=256)


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    """Lightweight liveness/readiness endpoint with zero ML/Redis/LLM overhead."""
    return {"status": "ok"}


@app.get("/", response_class=HTMLResponse)
async def serve_pcap_demo_ui() -> HTMLResponse:
    """Serve the zero-cost / on-demand PCAP Web Demo frontend."""
    if not PCAP_DEMO_HTML.is_file():
        raise HTTPException(status_code=404, detail="Web demo UI not found.")
    return HTMLResponse(content=PCAP_DEMO_HTML.read_text(encoding="utf-8"))


@app.get("/api/v1/config")
async def get_public_demo_config() -> dict[str, Any]:
    cfg = LLMConfig.from_env()
    try:
        max_mb = float(os.getenv("MAX_PCAP_SIZE_MB", "20"))
    except ValueError:
        max_mb = 20.0
    return {
        "app_env": os.getenv("APP_ENV", "local"),
        "llm_enabled": cfg.enabled,
        "llm_provider": cfg.provider,
        "max_pcap_size_mb": max_mb,
        "max_flows_per_pcap": cfg.max_flows_per_pcap,
        "turnstile_enabled": os.getenv("TURNSTILE_ENABLED", "false").strip().lower() in ("1", "true", "yes"),
        "turnstile_site_key": os.getenv("TURNSTILE_SITE_KEY", ""),
        "access_code_required": bool(os.getenv("DEMO_ACCESS_CODE", "").strip()),
    }


@app.get("/api/v1/demos")
async def list_static_demos() -> dict[str, Any]:
    """List pre-computed zero-cost static demo scenarios from demo_cache/."""
    demos: list[dict[str, Any]] = []
    if DEMO_CACHE_DIR.is_dir():
        for path in sorted(DEMO_CACHE_DIR.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            stats = data.get("stats") or {}
            demos.append({
                "id": path.stem,
                "title": data.get("title") or path.stem,
                "subtitle": data.get("subtitle") or "",
                "severity": data.get("severity") or "high",
                "techniques": stats.get("techniques_detected") or [],
                "flow_count": stats.get("total_flows") or 0,
                "anomalous_flows": stats.get("anomalous_flows") or 0,
            })
    return {"demos": demos}


@app.get("/api/v1/demos/{demo_id}")
async def get_static_demo(demo_id: str) -> dict[str, Any]:
    """Return pre-computed demo analysis JSON directly (0 ML CPU / 0 LLM tokens)."""
    if not _DEMO_ID_RE.fullmatch(demo_id):
        raise HTTPException(status_code=400, detail="Invalid demo identifier.")
    cache_root = DEMO_CACHE_DIR.resolve()
    target = (cache_root / f"{demo_id}.json").resolve()
    if target.parent != cache_root or not target.is_file():
        raise HTTPException(status_code=404, detail="Demo scenario not found.")
    return json.loads(target.read_text(encoding="utf-8"))


@app.post("/api/v1/pcap/analyze")
async def upload_and_analyze_pcap(
    request: Request,
    file: UploadFile = File(...),
    turnstile_token: str | None = Form(default=None),
    access_code: str | None = Form(default=None),
) -> dict[str, Any]:
    """Abuse-hardened PCAP/PCAPNG streaming upload + ML/MITRE analysis (0 LLM tokens)."""
    supplied_code = access_code or request.headers.get("X-Demo-Access-Code")
    verify_demo_access_code(supplied_code)
    client_ip = get_client_ip(request)
    verify_turnstile(turnstile_token or request.headers.get("X-Turnstile-Token"), client_ip)
    RATE_LIMITER.check_pcap_limit(client_ip)

    temp_path: Path | None = None
    try:
        temp_path, file_size, _ = await stream_validate_and_save_pcap(file)
        result = await asyncio.to_thread(analyze_pcap_file, temp_path, cleanup=True)
        result["file_size_bytes"] = file_size
        return result
    except HTTPException:
        raise
    except TimeoutError as exc:
        raise HTTPException(status_code=504, detail=str(exc))
    finally:
        safe_unlink_temp_pcap(temp_path)
        await file.close()


@app.post("/api/v1/pcap/ai-analyze")
async def ai_analyze_pcap_flows(request: Request, body: PcapAiAnalyzeRequest) -> dict[str, Any]:
    """On-demand LLM triage over at most LLM_MAX_FLOWS_PER_PCAP highest-risk flows."""
    supplied_code = body.access_code or request.headers.get("X-Demo-Access-Code")
    verify_demo_access_code(supplied_code)
    client_ip = get_client_ip(request)
    verify_turnstile(body.turnstile_token or request.headers.get("X-Turnstile-Token"), client_ip)
    RATE_LIMITER.check_llm_limit(client_ip)
    return await asyncio.to_thread(run_on_demand_ai_analysis, body.flows)


@app.get("/api/v1/health", dependencies=[Depends(_require_soc_auth)])
async def health_check() -> dict[str, Any]:
    try:
        _load_models_if_needed()
    except Exception:
        pass
    zeek_v2_ready = {
        "xgb_zeek_v2": (BASE_DIR / "artifacts" / "xgb_zeek_v2.joblib").is_file(),
        "http_zeek_tfidf_v2": (BASE_DIR / "models" / "http_zeek_tfidf_v2.joblib").is_file(),
        "dns_zeek_detector_v2": (BASE_DIR / "models" / "dns_zeek_detector_v2.joblib").is_file(),
        "ssl_zeek_detector_v2": (BASE_DIR / "models" / "ssl_zeek_detector_v2.joblib").is_file(),
    }
    redis_health = RedisStreamBus().stream_health()
    return {
        "status": "ok",
        "service": "MITRE-SOC-Hybrid-FastAPI",
        "llm_model": VALIDATOR_MODEL,
        "layer1_model_loaded": STATE.xgb_model is not None,
        "layer1_classes": list(STATE.label_encoder.classes_) if STATE.label_encoder else [],
        "layer2_model_loaded": STATE.layer2_classifier is not None,
        "expected_feature_count": len(EXPECTED_39_FEATURES),
        "zeek_v2_models_ready": zeek_v2_ready,
        "redis_streams": redis_health,
    }


@app.post("/api/v1/zeek/ingest", dependencies=[Depends(_require_soc_auth)])
async def ingest_zeek_logs(request: ZeekIngestRequest) -> dict[str, Any]:
    """Zeek JSON kayıtlarını doğrudan yapılandırılmış EventBus (Redis/Kafka) hattına yayınlar."""
    stream = _ZEEK_INGEST_STREAMS[request.log_type]
    bus = create_event_bus()
    if isinstance(bus, RedisStreamBus):
        try:
            bus.client.ping()
        except Exception:
            raise HTTPException(status_code=503, detail="Redis service unavailable.")

    items: list[dict[str, Any]] = []
    for rec in request.records:
        item = dict(rec)
        if stream == STREAM_ZEEK_PROTO:
            item["_proto_log"] = request.log_type
        items.append(item)
    msg_ids = bus.publish_batch(stream, items)
    return {"status": "queued", "stream": stream, "published": len(msg_ids), "last_id": msg_ids[-1] if msg_ids else None}


@app.get("/api/v1/stream", dependencies=[Depends(_require_soc_auth)])
async def stream_alerts_sse() -> StreamingResponse:
    """Redis Pub/Sub üzerinden canlı SOC uyarılarını SSE (text/event-stream) olarak yayınlar."""
    async def _event_gen():
        redis_url = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
        async_client = None
        pubsub = None
        try:
            import redis.asyncio as aioredis

            async_client = aioredis.from_url(redis_url, decode_responses=True)
            await async_client.ping()
            pubsub = async_client.pubsub()
            await pubsub.subscribe(CHANNEL_ALERTS_PUBSUB)
        except Exception:
            pubsub = None

        last_beat = time.monotonic()
        try:
            yield ": connected\n\n"
            while True:
                if pubsub is not None:
                    msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                    if msg and msg.get("data"):
                        yield f"event: alert\ndata: {msg['data']}\n\n"
                        last_beat = time.monotonic()
                        continue
                else:
                    await asyncio.sleep(1.0)

                if time.monotonic() - last_beat >= 15.0:
                    yield ": keepalive\n\n"
                    last_beat = time.monotonic()
        finally:
            if pubsub is not None:
                try:
                    await pubsub.unsubscribe(CHANNEL_ALERTS_PUBSUB)
                    await pubsub.close()
                except Exception:
                    pass
            if async_client is not None:
                try:
                    await async_client.close()
                except Exception:
                    pass

    return StreamingResponse(
        _event_gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/v1/infer/flow", response_model=HybridInferenceResponse, dependencies=[Depends(_require_soc_auth)])
async def infer_flow_hybrid(
    request: HybridInferenceRequest,
    background_tasks: BackgroundTasks,
) -> HybridInferenceResponse:
    """
    Gerçek zamanlı hibrit çıkarım uç noktası:
    - <10ms içinde XGBoost + TF-IDF/Heuristik sınıflandırmayı tamamlar.
    - Güvenlik duvarı (Firewall / NAC) için anlık aksiyon ve temel MITRE ID döner.
    - Anomali tespit edildiyse LLM tabanlı derinlemesine SOC raporunu `BackgroundTasks`
      ile arka planda tetikler ve `alerts/` dizinine kaydeder.
    """
    t0 = time.perf_counter()
    _load_models_if_needed()

    # 1. 39 NF-UQ-NIDS-v2 öznitelik vektörünü hızlıca oluştur
    feat_map = dict(request.features or {})
    feat_map.setdefault("PROTOCOL", float(request.protocol))
    if "L7_PROTO" not in feat_map and request.dst_port in (80, 443, 8080, 8765, 22, 21, 53):
        feat_map["L7_PROTO"] = float(request.dst_port)

    row_array = np.array(
        [[float(feat_map.get(col, 0.0)) for col in EXPECTED_39_FEATURES]],
        dtype=np.float32,
    )

    # 2. Katman 1 (XGBoost) senkron çıkarım (~1-2 ms)
    probs = STATE.xgb_model.predict_proba(row_array)[0]
    classes = STATE.label_encoder.classes_
    top3_idx = np.argsort(probs)[::-1][:3]

    top1_label = str(classes[top3_idx[0]])
    top1_prob = float(probs[top3_idx[0]])
    top3_list = [
        {"label": str(classes[idx]), "probability": round(float(probs[idx]), 4)}
        for idx in top3_idx
    ]

    # 3. Katman 2 (TF-IDF + Heuristik HTTP Payload) senkron çıkarım (~0.5-1 ms)
    layer2_summary = Layer2PredictionSummary(inspected=False, status="not_applicable")
    l2_dict_for_corr: dict[str, Any] = {"inspected": False}

    if request.http is not None and STATE.layer2_classifier is not None:
        l2_res = STATE.layer2_classifier.classify_http_request(
            method=request.http.method,
            path=request.http.uri,
            query=request.http.query,
            body=request.http.body,
            headers=request.http.headers,
        )
        is_l2_attack = bool(
            l2_res.status == "classified"
            and l2_res.label
            and l2_res.label.strip().lower() not in {"benign", "normal", "none", "0"}
        )
        layer2_summary = Layer2PredictionSummary(
            inspected=True,
            status="malicious" if is_l2_attack else l2_res.status,
            attack_type=l2_res.label,
            confidence=round(float(l2_res.confidence), 4) if l2_res.confidence is not None else None,
            reason=l2_res.reason,
        )
        l2_dict_for_corr = {
            "inspected": True,
            "status": l2_res.status,
            "attack_type": l2_res.label,
            "confidence": l2_res.confidence,
            "score": l2_res.score,
            "reason": l2_res.reason,
        }

    # 4. Davranış + Korelasyon motoru ve Nihai Karar (<0.5 ms)
    final_label = top1_label
    final_conf = top1_prob

    # Katman 2 somut bir web saldırısı yakaladıysa (SQLi, XSS, Traversal, CmdInj) önceliklendir
    if (
        layer2_summary.inspected
        and layer2_summary.status == "malicious"
        and layer2_summary.attack_type
    ):
        final_label = "Web Attack"
        final_conf = max(top1_prob, float(layer2_summary.confidence or 0.94))

    flow_summary_dict = {
        "src_ip": request.src_ip,
        "dst_ip": request.dst_ip,
        "src_port": request.src_port,
        "dst_port": request.dst_port,
        "protocol": request.protocol,
        "top_1_label": final_label,
        "top_1_probability": final_conf,
    }
    update_host_state(flow_summary_dict)
    behavior_res = detect_behaviors(request.src_ip)
    corr_res = correlate(
        xgb_result={"label": final_label, "confidence": final_conf},
        payload_result=l2_dict_for_corr,
        behavioral_findings=behavior_res,
    )

    risk_score = int(corr_res.get("risk_score", 0))
    severity = str(corr_res.get("severity", "informational")).lower()

    if final_label == "Benign" and layer2_summary.status != "malicious":
        decision = "BENIGN"
        is_anomaly = False
    elif final_conf >= 0.80 or layer2_summary.status == "malicious" or risk_score >= 55:
        decision = "ALERT"
        is_anomaly = True
    elif final_conf >= 0.50 or risk_score >= 30:
        decision = "REVIEW"
        is_anomaly = True
    else:
        decision = "BENIGN"
        is_anomaly = False

    fast_mitre = _resolve_fast_mitre(final_label, layer2_summary.attack_type)
    firewall_dir = _build_firewall_directive(
        src_ip=request.src_ip,
        decision=decision,
        severity=severity,
        risk_score=risk_score,
        final_label=layer2_summary.attack_type or final_label,
    )

    now_ts = time.time()
    alert_id = f"{decision}_{final_label.replace(' ', '_')}_{int(now_ts * 1000)}_{uuid.uuid4().hex[:6]}"
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    # 5. Anomali ise kaydı oluştur ve derin LLM analizini BackgroundTasks ile kuyruğa at
    if is_anomaly:
        alert_json_path = ALERTS_DIR / f"{alert_id}.json"
        in_pkts = int(feat_map.get("IN_PKTS", 1))
        out_pkts = int(feat_map.get("OUT_PKTS", 0))
        in_bytes = int(feat_map.get("IN_BYTES", 0))
        out_bytes = int(feat_map.get("OUT_BYTES", 0))
        dur_ms = float(feat_map.get("FLOW_DURATION_MILLISECONDS", 0.0))

        alert_payload: dict[str, Any] = {
            "alert_id": alert_id,
            "timestamp": now_ts,
            "decision": decision,
            "src_ip": request.src_ip,
            "dst_ip": request.dst_ip,
            "src_port": request.src_port,
            "dst_port": request.dst_port,
            "protocol": request.protocol,
            "label": final_label,
            "confidence": round(final_conf, 4),
            "top_3_predictions": top3_list,
            "layer2": l2_dict_for_corr,
            "http_evidence": (
                {
                    "method": request.http.method,
                    "path": request.http.uri,
                    "query": request.http.query,
                    "body_preview": request.http.body[:512] if request.http.body else "",
                    "status_codes": request.http.status_codes,
                }
                if request.http
                else None
            ),
            "behavioral_findings": behavior_res,
            "correlation_summary": corr_res,
            "flow_telemetry": {
                "duration_ms": dur_ms,
                "total_packets": in_pkts + out_pkts,
                "total_bytes": in_bytes + out_bytes,
                "in_packets": in_pkts,
                "out_packets": out_pkts,
                "in_bytes": in_bytes,
                "out_bytes": out_bytes,
            },
            "fast_mitre": fast_mitre.model_dump(),
            "firewall_directive": firewall_dir.model_dump(),
            "inference_latency_ms": latency_ms,
            "llm_pipeline_status": "queued" if request.trigger_async_llm else "skipped",
            "final_verdict": "Pending" if request.trigger_async_llm else "Unvalidated",
            "threat_validation": {
                "status": "queued_async_llm" if request.trigger_async_llm else "skipped",
                "verdict": "Pending",
            },
            "mitre_analysis": skipped_mitre(
                "queued",
                "async_background_task",
                "Queued in FastAPI BackgroundTasks for deep MITRE RAG mapping.",
            ),
            "action_response": skipped_action(
                "queued",
                "async_background_task",
                "Queued in FastAPI BackgroundTasks for SOAR active response.",
            ),
        }

        _atomic_write_json(alert_json_path, alert_payload)

        if request.trigger_async_llm:
            background_tasks.add_task(
                _run_deep_soc_llm_pipeline,
                alert_json_path,
                alert_payload,
            )
            async_status = AsyncLLMTaskStatus(
                queued=True,
                pipeline_status="queued",
                alert_id=alert_id,
                alert_json_path=str(alert_json_path),
                status_endpoint=f"/api/v1/alerts/{alert_id}",
                message="Anomali tespit edildi; Ollama (Qwen) + MITRE RAG + SOAR analizi arka planda başlatıldı.",
            )
        else:
            async_status = AsyncLLMTaskStatus(
                queued=False,
                pipeline_status="skipped",
                alert_id=alert_id,
                alert_json_path=str(alert_json_path),
                status_endpoint=f"/api/v1/alerts/{alert_id}",
                message="Anomali kaydedildi (trigger_async_llm=False olduğu için LLM atlandı).",
            )
    else:
        async_status = AsyncLLMTaskStatus(
            queued=False,
            pipeline_status="not_required",
            alert_id=None,
            alert_json_path=None,
            status_endpoint=None,
            message="Trafik Benign (Normal) olarak sınıflandırıldı; LLM analizi tetiklenmedi.",
        )

    return HybridInferenceResponse(
        alert_id=alert_id,
        timestamp_epoch=now_ts,
        inference_latency_ms=latency_ms,
        is_anomaly=is_anomaly,
        decision=decision,  # type: ignore[arg-type]
        final_label=final_label,
        final_confidence=round(final_conf, 4),
        layer1=Layer1PredictionSummary(
            top_1_label=top1_label,
            top_1_probability=round(top1_prob, 4),
            top_3_predictions=top3_list,
            unified_credential_family=top1_label in ("Brute Force", "password"),
        ),
        layer2=layer2_summary,
        fast_mitre=fast_mitre,
        firewall_directive=firewall_dir,
        async_llm_task=async_status,
    )


@app.get("/api/v1/alerts/{alert_id}", dependencies=[Depends(_require_soc_auth)])
async def get_alert_status(alert_id: str) -> dict[str, Any]:
    """Arka planda çalışan veya tamamlanan SOC raporunun güncel durumunu döner."""
    safe_id = Path(alert_id).name
    if not safe_id.endswith(".json"):
        safe_id = f"{safe_id}.json"
    if not _ALERT_ID_RE.fullmatch(safe_id) or safe_id in _NON_ALERT_JSONS:
        raise HTTPException(status_code=400, detail="Invalid alert identifier.")
    alerts_root = ALERTS_DIR.resolve()
    alert_path = (alerts_root / safe_id).resolve()
    if alert_path.parent != alerts_root or not alert_path.is_file():
        raise HTTPException(status_code=404, detail="Alert not found.")

    with alert_path.open("r", encoding="utf-8") as f:
        return json.load(f)
