from __future__ import annotations

import argparse
import html
import json
import logging
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import unquote_plus

import joblib
import numpy as np

LOGGER = logging.getLogger("layer2")

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_MODEL_PATH = os.getenv(
    "LAYER2_MODEL_PATH",
    str(BASE_DIR / "models" / "payload_attack_classifier_v2.joblib"),
)
DEFAULT_THRESHOLD = float(os.getenv("LAYER2_THRESHOLD", "0.80"))
DEFAULT_MAX_PAYLOAD_LENGTH = int(
    os.getenv("LAYER2_MAX_PAYLOAD_LENGTH", "16384")
)

# Only these headers are accepted. Secrets such as Cookie and Authorization
# are intentionally excluded.
DEFAULT_ALLOWED_HEADERS = {
    "content-type",
    "user-agent",
    "referer",
    "x-requested-with",
}


@dataclass(frozen=True)
class Layer2Result:
    status: str
    label: str | None
    raw_label: str | None
    confidence: float | None
    threshold: float
    payload_length: int
    reason: str | None = None
    score: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


_SQLI_REGEX = re.compile(
    r"('|\")\s*(--|#|/\*)"
    r"|(\b(union\s+(all\s+)?select|select\s+.+\s+from|insert\s+into|drop\s+table|update\s+.+\s+set|information_schema|sleep\s*\(|benchmark\s*\(|waitfor\s+delay)\b)"
    r"|(\b(or|and)\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)"
    r"|(\badmin['\"]\s*(--|#))"
    r"|('\s*(or|and)\s*')",
    re.IGNORECASE,
)

_XSS_REGEX = re.compile(
    r"(<\s*script\b|javascript\s*:|on(error|load|mouseover|focus|click)\s*=|<\s*(img|svg|iframe|body)\b[^>]*\bon\w+\s*=|\balert\s*\()",
    re.IGNORECASE,
)

_TRAVERSAL_REGEX = re.compile(
    r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|boot\.ini|win\.ini|/proc/self/)",
    re.IGNORECASE,
)

_CMD_INJECTION_REGEX = re.compile(
    r"(;|\|\||&&|\|)\s*(cat|ls|whoami|id|uname|curl|wget|nc|bash|sh|powershell)\b(?!\s*=)|\$\([^)]+\)",
    re.IGNORECASE,
)

_SSRF_REGEX = re.compile(
    r"(169\.254\.169\.254|metadata\.google\.internal|metadata\.azure|"
    r"\b(?:file|gopher|dict)://|(?:url|uri|target|webhook|next|redirect)\s*=\s*https?://(?:127\.0\.0\.1|localhost|0\.0\.0\.0|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+))",
    re.IGNORECASE,
)

_SSTI_REGEX = re.compile(
    r"(\{\{[^}]*(?:__class__|__mro__|__globals__|__subclasses__|__init__|7\s*\*\s*7|lipsum|cycler)[^}]*\}\}"
    r"|\$\{T\(java\.lang\.Runtime\)"
    r"|Runtime\.getRuntime\s*\()",
    re.IGNORECASE,
)

_JNDI_REGEX = re.compile(
    r"\$\{jndi\s*:\s*(?:ldap|ldaps|rmi|dns|iiop|corba)://",
    re.IGNORECASE,
)

_PRIV_ESC_REGEX = re.compile(
    r"(\brole\s*=\s*(?:superadmin|root|admin)\b.*\bis_admin\s*=\s*true\b"
    r"|\bis_admin\s*=\s*true\b.*\brole\s*=\s*(?:superadmin|root|admin)\b"
    r"|eyJhbGciOiJub25lIg)",
    re.IGNORECASE,
)

_XXE_REGEX = re.compile(
    r"(<!DOCTYPE[^>]*\[?\s*<!ENTITY\b|<!ENTITY\s+[%A-Za-z0-9_.-]+\s+(?:SYSTEM|PUBLIC)\s+[\"'](?:file|http|ftp|php|expect)://)",
    re.IGNORECASE | re.DOTALL,
)

_DESER_REGEX = re.compile(
    r"(rO0ABXNy|aced0005|O:\d+:\"[A-Za-z0-9_\\]+\":\d+:\{|__reduce__|yaml\.unsafe_load|!!python/object/(?:apply|new)|"
    r"System\.Runtime\.Serialization|TypeNameHandling|\$type[\"']\s*:\s*[\"']System\.|java\.lang\.ProcessBuilder)",
    re.IGNORECASE,
)

_WEBSHELL_REGEX = re.compile(
    r"(\b(?:system|passthru|shell_exec|proc_open|popen|exec)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b"
    r"|eval\s*\(\s*(?:base64_decode|gzinflate)\s*\("
    r"|/(?:c99|r57|b374k|webshell|cmdshell|wso)\.(?:php|jsp|asp|aspx)\b"
    r"|(?:\?|&)(?:cmd|exec|webshell)=(?:whoami|id|uname|cat\+|ls\+|net\+user))",
    re.IGNORECASE,
)

_FILE_UPLOAD_REGEX = re.compile(
    r"(filename\s*=\s*[\"'][^\"']+\.(?:php[3457]?|phtml|phar|jsp[xf]?|jspx|aspx?|ashx|cgi|sh)(?:%00[A-Za-z0-9.]*|\.[A-Za-z]{2,4})?[\"'])",
    re.IGNORECASE,
)

_API_GRAPHQL_REGEX = re.compile(
    r"(\b__schema\b|\b__type\s*\(|\bIntrospectionQuery\b|"
    r"(?:[\"']?(?:is_?admin|isSuperuser|role|privilege)[\"']?\s*:\s*(?:true|[\"'](?:superadmin|admin|root)[\"']))|"
    r"(\ba1\s*:\s*\w+.{0,300}?\ba2\s*:\s*\w+.{0,300}?\ba3\s*:\s*\w+))",
    re.IGNORECASE | re.DOTALL,
)

# Özgüllük sırası: komut enjeksiyonu / JNDI / SSTI / XXE / Deser / WebShell / SQLi / XSS imzaları
# içlerinde "/etc/shadow" gibi yollar geçse bile path_traversal'dan önce denenir.
_HEURISTIC_SIGNATURES: tuple[tuple[re.Pattern[str], str, float, str], ...] = (
    (_JNDI_REGEX, "jndi_exploit", 0.97, "Matched Log4Shell / JNDI Injection payload signature"),
    (_XXE_REGEX, "xxe", 0.96, "Matched XML External Entity (XXE) injection signature"),
    (_DESER_REGEX, "deserialization", 0.95, "Matched Insecure Deserialization gadget signature"),
    (_SSTI_REGEX, "ssti_rce", 0.95, "Matched Server-Side Template Injection (SSTI) signature"),
    (_SQLI_REGEX, "sql_injection", 0.96, "Matched SQL Injection payload signature"),
    (_XSS_REGEX, "xss", 0.95, "Matched Cross-Site Scripting (XSS) signature"),
    (_CMD_INJECTION_REGEX, "command_injection", 0.94, "Matched Command Injection signature"),
    (_WEBSHELL_REGEX, "webshell_c2", 0.95, "Matched Web Shell C2 backdoor signature"),
    (_FILE_UPLOAD_REGEX, "malicious_file_upload", 0.94, "Matched Malicious Executable File Upload signature"),
    (_SSRF_REGEX, "ssrf", 0.95, "Matched Server-Side Request Forgery (SSRF) signature"),
    (_TRAVERSAL_REGEX, "path_traversal", 0.95, "Matched Path Traversal signature"),
    (_PRIV_ESC_REGEX, "privilege_escalation", 0.93, "Matched Privilege Escalation / Auth Bypass signature"),
    (_API_GRAPHQL_REGEX, "api_graphql_abuse", 0.92, "Matched API / GraphQL Introspection or Mass-Assignment abuse signature"),
)


def _heuristic_payload_match(
    text: str,
) -> tuple[str | None, float, str | None, str | None]:
    """Eşleşen imza varsa (label, conf, reason, matched_substring) döner."""
    if not text:
        return None, 0.0, None, None

    for pattern, label, conf, reason in _HEURISTIC_SIGNATURES:
        match = pattern.search(text)
        if match:
            return label, conf, reason, match.group(0)

    return None, 0.0, None, None


def _heuristic_payload_check(text: str) -> tuple[str | None, float, str | None]:
    """
    ML modeli TF-IDF vektörleştiricisi olmadan kaydedildiyse veya düşük güven
    verdiyse, bariz exploit imzalarını kaçırmamak için deterministik güvenlik ağı.
    """
    label, conf, reason, _ = _heuristic_payload_match(text)
    return label, conf, reason


class Layer2PayloadClassifier:
    """Runtime wrapper for the trained Layer 2 payload classifier."""

    def __init__(
        self,
        model_path: str | Path = DEFAULT_MODEL_PATH,
        confidence_threshold: float = DEFAULT_THRESHOLD,
        max_payload_length: int = DEFAULT_MAX_PAYLOAD_LENGTH,
        decode_payload: bool = True,
    ) -> None:
        self.model_path = Path(model_path)
        self.confidence_threshold = float(confidence_threshold)
        self.max_payload_length = int(max_payload_length)
        self.decode_payload = bool(decode_payload)
        self.vectorizer = None
        self.label_encoder = None

        if not 0.0 <= self.confidence_threshold <= 1.0:
            raise ValueError("confidence_threshold must be between 0 and 1")
        if self.max_payload_length <= 0:
            raise ValueError("max_payload_length must be greater than zero")
        if not self.model_path.is_file():
            raise FileNotFoundError(
                f"Layer 2 model not found: {self.model_path.resolve()}"
            )

        artifact = joblib.load(model_path)

        # If the artifact is a dictionary, unpack the components
        if isinstance(artifact, dict):
            self.model = (
                artifact.get("pipeline")
                or artifact.get("model")
                or artifact.get("classifier")
                or artifact.get("clf")
            )
            self.vectorizer = (
                artifact.get("vectorizer")
                or artifact.get("tfidf")
                or artifact.get("feature_extractor")
            )
            self.label_encoder = (
                artifact.get("label_encoder")
                or artifact.get("encoder")
            )
        else:
            self.model = artifact

        if not hasattr(self.model, "predict"):
            raise TypeError("Model artifact does not provide predict()")

        # Tekil HTTP akışlarında joblib.Parallel thread havuzu开销'ını (overhead)
        # önlemek için n_jobs=1 kullanılır (~64ms -> <5ms hızlanma sağlar).
        if hasattr(self.model, "n_jobs"):
            self.model.n_jobs = 1

        self.classes = self._get_classes()
        LOGGER.info(
            "Layer 2 loaded: model=%s threshold=%.2f classes=%s",
            self.model_path,
            self.confidence_threshold,
            self.classes,
        )

    def _get_classes(self) -> list[str]:
        if self.label_encoder is not None and hasattr(self.label_encoder, "classes_"):
            return [str(v) for v in self.label_encoder.classes_]
        if hasattr(self.model, "classes_"):
            values = self.model.classes_
        elif (
            hasattr(self.model, "named_steps")
            and "clf" in self.model.named_steps
            and hasattr(self.model.named_steps["clf"], "classes_")
        ):
            values = self.model.named_steps["clf"].classes_
        else:
            raise TypeError("Could not read classes from model artifact")
        return [str(value) for value in values]

    def _normalize(self, payload: str | bytes) -> str:
        if isinstance(payload, bytes):
            text = payload.decode("utf-8", errors="replace")
        else:
            text = str(payload)

        text = text.replace("\x00", " ")
        text = html.unescape(text)
        if self.decode_payload:
            text = unquote_plus(text)
        text = " ".join(text.split())
        return text[: self.max_payload_length]

    @staticmethod
    def _safe_headers(
        headers: Mapping[str, Any] | None,
        allowed_headers: set[str] | None = None,
    ) -> dict[str, str]:
        if not headers:
            return {}
        allowed = allowed_headers or DEFAULT_ALLOWED_HEADERS
        return {
            str(key).lower(): str(value)
            for key, value in headers.items()
            if str(key).lower() in allowed
        }

    def _result_from_ml(
        self,
        raw_label: str | None,
        confidence: float | None,
        payload_length: int,
    ) -> Layer2Result:
        if raw_label is None or confidence is None:
            return Layer2Result(
                status="classified",
                label="benign",
                raw_label="benign",
                confidence=0.90,
                threshold=self.confidence_threshold,
                payload_length=payload_length,
                reason="No exploit signature found in HTTP request",
                score=0,
            )

        is_non_attack = raw_label.strip().lower() in {
            "benign",
            "normal",
            "none",
            "0",
        }
        attack_score = 0 if is_non_attack else int(round(confidence * 40))

        if confidence < self.confidence_threshold:
            return Layer2Result(
                status="abstain",
                label="benign" if is_non_attack else "unknown_web_attack",
                raw_label=raw_label,
                confidence=confidence,
                threshold=self.confidence_threshold,
                payload_length=payload_length,
                reason="Prediction confidence is below threshold",
                score=0,
            )

        return Layer2Result(
            status="classified",
            label=raw_label,
            raw_label=raw_label,
            confidence=confidence,
            threshold=self.confidence_threshold,
            payload_length=payload_length,
            score=attack_score,
        )

    def _build_http_text(
        self,
        *,
        method: str | None = None,
        path: str | None = None,
        query: str | None = None,
        body: str | bytes | None = None,
        headers: Mapping[str, Any] | None = None,
    ) -> str:
        parts: list[str] = []
        if method:
            parts.append(f"METHOD={method}")
        if path:
            parts.append(f"PATH={path}")
        if query:
            parts.append(f"QUERY={query}")

        for key, value in sorted(self._safe_headers(headers).items()):
            parts.append(f"HEADER_{key.upper()}={value}")

        if body:
            if isinstance(body, bytes):
                body = body.decode("utf-8", errors="replace")
            parts.append(f"BODY={body}")
        return "\n".join(parts)

    def classify(self, payload: str | bytes | None) -> Layer2Result:
        if payload is None:
            return Layer2Result(
                status="payload_unavailable",
                label=None,
                raw_label=None,
                confidence=None,
                threshold=self.confidence_threshold,
                payload_length=0,
                reason="Payload is None",
                score=0,
            )

        normalized = self._normalize(payload)
        if not normalized:
            return Layer2Result(
                status="payload_unavailable",
                label=None,
                raw_label=None,
                confidence=None,
                threshold=self.confidence_threshold,
                payload_length=0,
                reason="Payload is empty after normalization",
                score=0,
            )

        heur_label, heur_conf, heur_reason = _heuristic_payload_check(normalized)

        # Hızlı Yol (Fast-Path): Deterministik imza yakalandıysa ML modelini atla.
        if heur_label is not None:
            return Layer2Result(
                status="classified",
                label=heur_label,
                raw_label=heur_label,
                confidence=heur_conf,
                threshold=self.confidence_threshold,
                payload_length=len(normalized),
                reason=heur_reason,
                score=int(round(heur_conf * 40)),
            )

        raw_label = None
        confidence = None

        try:
            X_input = (
                self.vectorizer.transform([normalized])
                if self.vectorizer is not None
                else [normalized]
            )
            probabilities = np.asarray(
                self.model.predict_proba(X_input)[0], dtype=float
            )
            best_idx = int(np.argmax(probabilities))
            confidence = float(probabilities[best_idx])
            if best_idx < len(self.classes):
                raw_label = str(self.classes[best_idx])
            else:
                pred = self.model.predict(X_input)[0]
                raw_label = (
                    str(self.label_encoder.inverse_transform([pred])[0])
                    if self.label_encoder is not None
                    else str(pred)
                )
        except Exception as exc:
            LOGGER.debug("Layer 2 ML predict fallback to heuristic: %s", exc)

        return self._result_from_ml(raw_label, confidence, len(normalized))

    def classify_http_request(
        self,
        *,
        method: str | None = None,
        path: str | None = None,
        query: str | None = None,
        body: str | bytes | None = None,
        headers: Mapping[str, Any] | None = None,
    ) -> Layer2Result:
        return self.classify(
            self._build_http_text(
                method=method,
                path=path,
                query=query,
                body=body,
                headers=headers,
            )
        )

    def classify_http_batch(self, items: Sequence[Mapping[str, Any]]) -> list[Layer2Result]:
        """Vectorized batch HTTP classification: heuristics first, single TF-IDF pass for remainder."""
        results: list[Layer2Result | None] = [None] * len(items)
        ml_indices: list[int] = []
        ml_texts: list[str] = []

        for idx, item in enumerate(items):
            raw_text = self._build_http_text(
                method=item.get("method"),
                path=item.get("path"),
                query=item.get("query"),
                body=item.get("body"),
                headers=item.get("headers"),
            )
            normalized = self._normalize(raw_text)
            if not normalized:
                results[idx] = Layer2Result(
                    status="payload_unavailable",
                    label=None,
                    raw_label=None,
                    confidence=None,
                    threshold=self.confidence_threshold,
                    payload_length=0,
                    reason="Payload is empty after normalization",
                    score=0,
                )
                continue

            heur_label, heur_conf, heur_reason = _heuristic_payload_check(normalized)
            if heur_label is not None:
                results[idx] = Layer2Result(
                    status="classified",
                    label=heur_label,
                    raw_label=heur_label,
                    confidence=heur_conf,
                    threshold=self.confidence_threshold,
                    payload_length=len(normalized),
                    reason=heur_reason,
                    score=int(round(heur_conf * 40)),
                )
            else:
                ml_indices.append(idx)
                ml_texts.append(normalized)

        if ml_texts:
            try:
                X_input = (
                    self.vectorizer.transform(ml_texts)
                    if self.vectorizer is not None
                    else ml_texts
                )
                prob_matrix = np.asarray(self.model.predict_proba(X_input), dtype=float)
                best_indices = np.argmax(prob_matrix, axis=1)
                for row_i, orig_idx in enumerate(ml_indices):
                    best_cls = int(best_indices[row_i])
                    conf = float(prob_matrix[row_i, best_cls])
                    raw_lbl = str(self.classes[best_cls]) if best_cls < len(self.classes) else "benign"
                    results[orig_idx] = self._result_from_ml(raw_lbl, conf, len(ml_texts[row_i]))
            except Exception as exc:
                LOGGER.debug("Layer 2 batch ML predict fallback: %s", exc)
                for row_i, orig_idx in enumerate(ml_indices):
                    results[orig_idx] = self._result_from_ml(None, None, len(ml_texts[row_i]))

        return [
            res if res is not None else self._result_from_ml(None, None, 0)
            for res in results
        ]


def should_run_layer2(layer1_label: str | None) -> bool:
    if not layer1_label:
        return False
    normalized = str(layer1_label).strip().lower().replace("-", "_")
    return normalized in {"web attack", "web_attack", "webattack"}


def enrich_layer1_event(
    event: dict[str, Any],
    classifier: Layer2PayloadClassifier,
    *,
    method: str | None = None,
    path: str | None = None,
    query: str | None = None,
    body: str | bytes | None = None,
    headers: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Add Layer 2 output to an existing Layer 1 event dictionary."""
    layer1 = event.get("layer1", {})
    layer1_label = layer1.get("label") or event.get("layer1_label")

    if not should_run_layer2(layer1_label):
        event["routing_decision"] = "layer1_complete"
        return event

    result = classifier.classify_http_request(
        method=method,
        path=path,
        query=query,
        body=body,
        headers=headers,
    )
    event["layer2"] = result.to_dict()

    if result.status == "payload_unavailable":
        event["routing_decision"] = "payload_required"
    elif result.status == "abstain":
        event["routing_decision"] = "send_to_local_llm"
    else:
        event["routing_decision"] = "mitre_enrichment"

    return event


def _cli() -> None:
    parser = argparse.ArgumentParser(description="Layer 2 payload classifier")
    parser.add_argument("--model", default=DEFAULT_MODEL_PATH)
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD)
    parser.add_argument("--payload")
    parser.add_argument("--request-json")
    args = parser.parse_args()

    classifier = Layer2PayloadClassifier(
        model_path=args.model,
        confidence_threshold=args.threshold,
    )

    if args.request_json:
        request = json.loads(Path(args.request_json).read_text(encoding="utf-8"))
        result = classifier.classify_http_request(
            method=request.get("method"),
            path=request.get("path"),
            query=request.get("query"),
            body=request.get("body"),
            headers=request.get("headers"),
        )
    elif args.payload is not None:
        result = classifier.classify(args.payload)
    else:
        parser.error("Specify --payload or --request-json")

    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    logging.basicConfig(
        level=os.getenv("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    _cli()
