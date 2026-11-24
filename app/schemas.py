"""
app/schemas.py
==============
Adım 3: FastAPI Asenkron Hibrit Inference için Pydantic v2 Veri Doğrulama Şemaları.

Gelen ağ akışı (NetFlow v2 39 öznitelik + opsiyonel HTTP L7 payload) anında
Pydantic ile doğrulanır; <10ms içinde senkron güvenlik duvarı / NAC aksiyonu +
temel MITRE ATT&CK tekniği dönerken, anomali durumunda arka planda (BackgroundTasks)
Ollama (Qwen3:8b) derinlemesine SOC raporu tetiklenir.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class HTTPInspectionInput(BaseModel):
    """Katman 2 (Layer 2) TF-IDF + Heuristik HTTP Payload analizi için opsiyonel girdi."""

    model_config = ConfigDict(extra="ignore")

    method: str = Field(default="GET", description="HTTP metodu (GET, POST, PUT, vb.)")
    uri: str = Field(default="/", description="İstek yolu veya tam URI")
    query: str = Field(default="", description="URL sorgu parametreleri (query string)")
    body: str = Field(default="", description="HTTP istek gövdesi (POST/PUT payload)")
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="Güvenli HTTP başlıkları (User-Agent, Content-Type, Referer)",
    )
    status_codes: list[int] = Field(
        default_factory=list,
        description="Akış içinde gözlemlenen HTTP yanıt kodları (401, 403, 404, 500 vb.)",
    )


class HybridInferenceRequest(BaseModel):
    """
    Gerçek zamanlı ağ akışı (NetFlow v2 + opsiyonel HTTP Payload) çıkarım isteği.
    `features` sözlüğü 39 NF-UQ-NIDS-v2 özniteliğinin tamamını veya bir alt kümesini
    alabilir (eksik öznitelikler güvenli varsayılan 0.0 ile tamamlanır).
    """

    model_config = ConfigDict(extra="ignore")

    src_ip: str = Field(default="185.220.101.46", description="Kaynak IPv4/IPv6 adresi")
    dst_ip: str = Field(default="172.20.10.3", description="Hedef IPv4/IPv6 adresi")
    src_port: int = Field(default=44120, ge=0, le=65535, description="Kaynak L4 port numarası")
    dst_port: int = Field(default=8765, ge=0, le=65535, description="Hedef L4 port numarası")
    protocol: int = Field(default=6, ge=0, le=255, description="IANA protokol numarası (6=TCP, 17=UDP)")
    features: dict[str, float] = Field(
        default_factory=dict,
        description="39 NF-UQ-NIDS-v2 öznitelik sözlüğü (örn. IN_BYTES, IN_PKTS, TCP_FLAGS, L7_PROTO...)",
    )
    http: HTTPInspectionInput | None = Field(
        default=None,
        description="Eğer akış HTTP trafiği içeriyorsa Katman 2 (TF-IDF + Regex) payload verisi",
    )
    trigger_async_llm: bool = Field(
        default=True,
        description="Anomali tespit edilirse arka planda Ollama (Qwen) SOC raporunu tetikle",
    )

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def validate_ip_address(cls, value: str) -> str:
        text = str(value).strip()
        try:
            ipaddress.ip_address(text)
        except ValueError as exc:
            raise ValueError(f"Geçersiz IP adresi formatı: '{text}'") from exc
        return text


class FastMitreMapping(BaseModel):
    """
    <1ms içinde deterministik olarak dönen, yalnızca ağdan gözlemlenebilir
    (network-observable) temel MITRE ATT&CK eşlemesi.
    """

    technique_id: str = Field(..., description="Temel MITRE ATT&CK Teknik ID (örn. T1190, T1110)")
    technique_name: str = Field(..., description="Teknik adı")
    tactic: str = Field(..., description="MITRE ATT&CK taktiği")
    visibility_tier: Literal["flow_visible", "content_visible", "none"] = Field(
        ..., description="Ağ sensörü görünürlük katmanı"
    )


class ImmediateFirewallDirective(BaseModel):
    """
    Güvenlik duvarı (Firewall / NAC / WAF) tarafından <10ms içinde
    uygulanabilecek anlık aksiyon direktifi.
    """

    action: Literal[
        "ALLOW",
        "MONITOR",
        "RATE_LIMIT_AND_WAF_CHALLENGE",
        "DROP_AND_QUARANTINE_IP",
    ]
    severity: Literal["informational", "low", "medium", "high", "critical"]
    risk_score: int = Field(..., ge=0, le=100)
    block_recommended: bool
    ttl_seconds: int = Field(..., ge=0, description="Önerilen karantina/kural süresi (saniye)")
    nac_rule_preview: str = Field(..., description="Örnek pfctl/iptables güvenlik duvarı komutu")


class Layer1PredictionSummary(BaseModel):
    """Katman 1 XGBoost NetFlow sınıflandırma özeti."""

    top_1_label: str
    top_1_probability: float
    top_3_predictions: list[dict[str, Any]]
    unified_credential_family: bool = Field(
        default=False,
        description="Tahmin Brute Force veya password (MITRE T1110 ailesi) ise True",
    )


class Layer2PredictionSummary(BaseModel):
    """Katman 2 TF-IDF + Heuristik HTTP Payload sınıflandırma özeti."""

    inspected: bool
    status: str
    attack_type: str | None = None
    confidence: float | None = None
    reason: str | None = None


class AsyncLLMTaskStatus(BaseModel):
    """Arka planda çalışan Ollama (Qwen) + MITRE RAG + Action Agent görev durumu."""

    queued: bool
    pipeline_status: Literal["not_required", "queued", "running", "completed", "skipped"]
    alert_id: str | None = None
    alert_json_path: str | None = None
    status_endpoint: str | None = None
    message: str


class HybridInferenceResponse(BaseModel):
    """
    FastAPI `/api/v1/infer/flow` uç noktasının <10ms içinde döndüğü
    senkron karar + asenkron LLM görev referansı yanıtı.
    """

    alert_id: str
    timestamp_epoch: float
    inference_latency_ms: float = Field(
        ..., description="XGBoost + TF-IDF senkron sınıflandırma süresi (milisaniye)"
    )
    is_anomaly: bool
    decision: Literal["BENIGN", "REVIEW", "ALERT"]
    final_label: str
    final_confidence: float
    layer1: Layer1PredictionSummary
    layer2: Layer2PredictionSummary
    fast_mitre: FastMitreMapping
    firewall_directive: ImmediateFirewallDirective
    async_llm_task: AsyncLLMTaskStatus
