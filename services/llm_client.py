"""
services/llm_client.py
======================
Unified OpenAI-compatible + Ollama LLM client controlled by env vars
(`LLM_ENABLED`, `LLM_PROVIDER`, `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL`,
`LLM_MAX_TOKENS`, `LLM_MAX_FLOWS_PER_PCAP`, `LLM_TIMEOUT_SECONDS`).

Supports:
  - `ollama`: local Ollama `/v1/chat/completions` or native `/api/chat`
  - `azure_openai` (or `azure`): Azure OpenAI / AI Foundry (`api-key` header)
  - `openai_compatible`: OpenAI-compatible endpoints (`Authorization: Bearer`)
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Mapping, Sequence


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() not in ("0", "false", "no", "off")


@dataclass(frozen=True)
class LLMConfig:
    enabled: bool
    provider: str
    base_url: str
    api_key: str
    model: str
    max_tokens: int
    max_flows_per_pcap: int
    timeout_seconds: float

    @classmethod
    def from_env(cls) -> "LLMConfig":
        enabled = _env_bool("LLM_ENABLED", True)
        provider = os.getenv("LLM_PROVIDER", "ollama").strip().lower() or "ollama"
        base_url = (
            os.getenv("LLM_BASE_URL")
            or os.getenv("OLLAMA_URL")
            or (os.getenv("OLLAMA_HOST", "http://localhost:11434").rstrip("/") + "/v1")
        ).strip()
        api_key = (os.getenv("LLM_API_KEY") if os.getenv("LLM_API_KEY") is not None else "ollama").strip()
        model = (
            os.getenv("LLM_MODEL")
            or os.getenv("SOC_LLM_MODEL")
            or "qwen35-uncensored:latest"
        ).strip()
        try:
            max_tokens = max(1, int(os.getenv("LLM_MAX_TOKENS", "400")))
        except ValueError:
            max_tokens = 400
        try:
            max_flows = max(1, int(os.getenv("LLM_MAX_FLOWS_PER_PCAP", "5")))
        except ValueError:
            max_flows = 5
        try:
            timeout_s = max(1.0, float(os.getenv("LLM_TIMEOUT_SECONDS", "25")))
        except ValueError:
            timeout_s = 25.0

        return cls(
            enabled=enabled,
            provider=provider,
            base_url=base_url,
            api_key=api_key,
            model=model,
            max_tokens=max_tokens,
            max_flows_per_pcap=max_flows,
            timeout_seconds=timeout_s,
        )


def is_llm_enabled() -> bool:
    return _env_bool("LLM_ENABLED", True)


def _redact_secret(text: str, secret: str) -> str:
    if secret and len(secret) >= 6 and secret != "ollama":
        return text.replace(secret, "[REDACTED]")
    return text


def _is_azure(cfg: LLMConfig) -> bool:
    url_low = cfg.base_url.lower()
    return cfg.provider in ("azure", "azure_openai") or "azure.com" in url_low or "services.ai.azure.com" in url_low


def _resolve_chat_url(cfg: LLMConfig) -> tuple[str, bool]:
    """Return (target_url, is_native_ollama_chat)."""
    parsed = urllib.parse.urlparse(cfg.base_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported LLM_BASE_URL scheme: {cfg.base_url!r}")

    path_low = parsed.path.rstrip("/").lower()
    if path_low.endswith("/api/chat"):
        return cfg.base_url, True
    if path_low.endswith("/api/generate"):
        new_path = parsed.path[: -len("/api/generate")] + "/api/chat"
        return urllib.parse.urlunparse(parsed._replace(path=new_path)), True
    if path_low.endswith("/chat/completions"):
        return cfg.base_url, False

    new_path = (parsed.path.rstrip("/") or "") + "/chat/completions"
    return urllib.parse.urlunparse(parsed._replace(path=new_path)), False


def chat_completion(
    messages: Sequence[Mapping[str, Any]],
    *,
    max_tokens: int | None = None,
    temperature: float = 0.0,
    json_mode: bool = True,
    model: str | None = None,
    timeout: float | None = None,
    config: LLMConfig | None = None,
) -> dict[str, Any]:
    """Call configured LLM endpoint with bounded tokens/timeout and graceful error handling."""
    cfg = config or LLMConfig.from_env()
    target_model = str(model or cfg.model)

    if not cfg.enabled:
        return {
            "status": "disabled",
            "reason": "llm_disabled",
            "content": "",
            "model": target_model,
            "provider": cfg.provider,
        }

    eff_tokens = min(int(max_tokens), cfg.max_tokens) if max_tokens is not None else cfg.max_tokens
    eff_tokens = max(1, eff_tokens)
    eff_timeout = min(float(timeout), cfg.timeout_seconds) if timeout is not None else cfg.timeout_seconds
    eff_timeout = max(1.0, eff_timeout)

    try:
        url, is_native_ollama = _resolve_chat_url(cfg)
    except ValueError as exc:
        return {
            "status": "error",
            "reason": "invalid_llm_url",
            "error": str(exc),
            "content": "",
            "model": target_model,
            "provider": cfg.provider,
        }

    headers = {"Content-Type": "application/json"}
    msg_list = [dict(m) for m in messages]

    if is_native_ollama:
        body: dict[str, Any] = {
            "model": target_model,
            "messages": msg_list,
            "stream": False,
            "think": False,
            "options": {"temperature": float(temperature), "num_predict": eff_tokens},
        }
        if json_mode:
            body["format"] = "json"
    else:
        if _is_azure(cfg):
            if cfg.api_key:
                headers["api-key"] = cfg.api_key
        elif cfg.api_key and cfg.api_key != "ollama":
            headers["Authorization"] = f"Bearer {cfg.api_key}"

        body = {
            "model": target_model,
            "messages": msg_list,
            "temperature": float(temperature),
            "max_tokens": eff_tokens,
        }
        if json_mode:
            body["response_format"] = {"type": "json_object"}

    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers=headers,
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=eff_timeout) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_detail = ""
        try:
            err_detail = exc.read().decode("utf-8", errors="ignore")[:300]
        except Exception:
            err_detail = str(exc)
        safe_err = _redact_secret(err_detail or str(exc), cfg.api_key)
        return {
            "status": "error",
            "reason": f"http_{exc.code}",
            "error": safe_err,
            "content": "",
            "model": target_model,
            "provider": cfg.provider,
        }
    except Exception as exc:
        return {
            "status": "error",
            "reason": "llm_request_failed",
            "error": _redact_secret(str(exc), cfg.api_key),
            "content": "",
            "model": target_model,
            "provider": cfg.provider,
        }

    content = ""
    if isinstance(raw, dict):
        if "choices" in raw and isinstance(raw.get("choices"), list) and raw["choices"]:
            msg = (raw["choices"][0] or {}).get("message") or {}
            content = str(msg.get("content") or "")
        elif "message" in raw and isinstance(raw.get("message"), dict):
            content = str(raw["message"].get("content") or "")
        elif "response" in raw:
            content = str(raw.get("response") or "")

    return {
        "status": "ok",
        "content": content,
        "model": str((raw or {}).get("model") or target_model) if isinstance(raw, dict) else target_model,
        "provider": cfg.provider,
        "raw": raw,
    }
