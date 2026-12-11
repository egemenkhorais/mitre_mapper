"""
core/zeek_features.py
=====================
Shared Zeek-native feature extraction for both batch MLOps training (Faz 0)
and real-time Redis Stream workers (Faz 1), ensuring zero train-serve skew.

Never includes raw IPs, ephemeral source ports, timestamps, or uids in model
feature vectors.
"""

from __future__ import annotations

import ipaddress
import math
from collections import Counter, defaultdict, deque
from typing import Any, Mapping

import numpy as np

ZEEK_8_CLASSES: list[str] = [
    "Benign",
    "Reconnaissance",
    "DoS_DDoS",
    "Brute_Force",
    "C2_Beaconing",
    "Exfiltration",
    "Web_Exploitation",
    "Lateral_Movement",
]

ZEEK_24_FEATURES: list[str] = [
    "proto_id",
    "service_id",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state_id",
    "missed_bytes",
    "orig_pkts",
    "orig_ip_bytes",
    "resp_pkts",
    "resp_ip_bytes",
    "resp_p_bucket",
    "hist_len",
    "hist_has_syn",
    "hist_has_rst",
    "hist_has_data",
    "bytes_ratio",
    "pkts_ratio",
    "pkts_per_sec",
    "avg_orig_pkt_size",
    "avg_resp_pkt_size",
    "src_unique_dst_ports_60s",
    "src_flows_to_same_target_60s",
    "src_rej_s0_ratio_60s",
]

DNS_12_FEATURES: list[str] = [
    "fqdn_len",
    "subdomain_len",
    "label_count",
    "max_label_len",
    "shannon_entropy",
    "subdomain_entropy",
    "digit_ratio",
    "consonant_ratio",
    "hyphen_underscore_ratio",
    "hex_char_ratio",
    "is_uncommon_qtype",
    "nxdomain_ratio_60s",
]

_PROTO_MAP: dict[str, float] = {
    "tcp": 1.0,
    "udp": 2.0,
    "icmp": 3.0,
}

_CONN_STATE_MAP: dict[str, float] = {
    "SF": 1.0,
    "S0": 2.0,
    "REJ": 3.0,
    "RSTO": 4.0,
    "RSTR": 5.0,
    "S1": 6.0,
    "S2": 7.0,
    "S3": 8.0,
    "RSTOS0": 9.0,
    "RSTRH": 10.0,
    "SH": 11.0,
    "SHR": 12.0,
    "OTH": 13.0,
}

_FAILED_CONN_STATES: frozenset[str] = frozenset({"S0", "REJ", "RSTO", "RSTOS0", "SH"})

_WEB_PORTS = frozenset({80, 81, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000})
_REMOTE_ADMIN_PORTS = frozenset({22, 23, 2222, 3389, 5900, 5985, 5986})
_SMB_FILE_DIR_PORTS = frozenset({20, 21, 135, 137, 138, 139, 389, 445, 636, 2049})
_DNS_INFRA_PORTS = frozenset({53, 67, 68, 123, 161, 162, 500, 853, 5353})
_DB_CACHE_PORTS = frozenset({1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017})

_UNCOMMON_DNS_QTYPES = frozenset({"TXT", "NULL", "CNAME", "MX", "SRV", "KEY", "ANY"})
_VOWELS = frozenset("aeiou")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")

# Ordered by priority when Zeek reports comma-separated multi-protocol stacks
_SERVICE_PRIORITY: tuple[tuple[tuple[str, ...], float], ...] = (
    (("quic",), 3.0),
    (("smb", "ntlm", "gssapi", "dce_rpc", "krb"), 6.0),
    (("http",), 1.0),
    (("dns",), 4.0),
    (("ssh",), 5.0),
    (("rdp",), 9.0),
    (("ftp",), 7.0),
    (("smtp",), 8.0),
    (("irc",), 11.0),
    (("ntp",), 10.0),
    (("ssl", "tls"), 2.0),
)


def safe_float(val: Any, default: float = 0.0, non_negative: bool = True) -> float:
    """Parse numeric Zeek fields safely, converting '-', None, NaN, Inf."""
    if val is None:
        return default
    if isinstance(val, (int, float)):
        fval = float(val)
    else:
        sval = str(val).strip()
        if not sval or sval in ("-", "(empty)", "nan", "NaN", "None", "none"):
            return default
        try:
            fval = float(sval)
        except (TypeError, ValueError):
            return default
    if math.isnan(fval) or math.isinf(fval):
        return default
    if non_negative and fval < 0.0:
        return 0.0
    return fval


def safe_int(val: Any, default: int = 0) -> int:
    fval = safe_float(val, float(default), non_negative=False)
    return int(round(fval))


def encode_proto(proto: Any) -> float:
    s = str(proto or "").strip().lower()
    return _PROTO_MAP.get(s, 0.0)


def encode_service(service: Any) -> float:
    """Normalize single or comma-separated Zeek service strings by priority."""
    s = str(service or "").strip().lower()
    if not s or s in ("-", "(empty)", "none", "nan"):
        return 0.0
    tokens = [tok.strip() for tok in s.split(",") if tok.strip()]
    for keywords, code in _SERVICE_PRIORITY:
        for tok in tokens:
            if any(kw in tok for kw in keywords):
                return code
    return 12.0


def encode_conn_state(conn_state: Any) -> float:
    s = str(conn_state or "").strip().upper()
    return _CONN_STATE_MAP.get(s, 0.0)


def encode_resp_port_bucket(port_val: Any) -> float:
    """Bucket destination port into functional categories to avoid port memorization."""
    port = safe_int(port_val, 0)
    if port <= 0:
        return 0.0
    if port in _WEB_PORTS:
        return 1.0
    if port in _REMOTE_ADMIN_PORTS:
        return 2.0
    if port in _SMB_FILE_DIR_PORTS:
        return 3.0
    if port in _DNS_INFRA_PORTS:
        return 4.0
    if port in _DB_CACHE_PORTS:
        return 5.0
    if port <= 1023:
        return 6.0
    if port <= 49151:
        return 7.0
    return 8.0 if port <= 65535 else 0.0


def _pick_first(record: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in record and record[key] is not None:
            return record[key]
    return None


class SlidingWindowTracker:
    """Causal 60s sliding-window tracker for Zeek connection records."""

    def __init__(self, window_seconds: float = 60.0, max_events_per_host: int = 2000) -> None:
        self.window_seconds = float(window_seconds)
        self.max_events_per_host = int(max_events_per_host)
        # orig_h -> deque[(ts, resp_h, resp_p, is_failed)]
        self._events: dict[str, deque[tuple[float, str, int, int]]] = defaultdict(
            lambda: deque(maxlen=self.max_events_per_host)
        )

    def update(self, record: Mapping[str, Any]) -> dict[str, float]:
        """Update host window with a chronological record and return 3 causal context metrics."""
        orig_h = str(_pick_first(record, "id.orig_h", "src_ip_zeek", "src_ip") or "")
        resp_h = str(_pick_first(record, "id.resp_h", "dest_ip_zeek", "dst_ip") or "")
        resp_p = safe_int(_pick_first(record, "id.resp_p", "dest_port_zeek", "dst_port"), 0)
        ts = safe_float(_pick_first(record, "ts", "timestamp"), 0.0, non_negative=False)
        conn_state = str(record.get("conn_state") or "").strip().upper()
        is_failed = 1 if conn_state in _FAILED_CONN_STATES else 0

        if not orig_h:
            return {
                "src_unique_dst_ports_60s": 1.0,
                "src_flows_to_same_target_60s": 1.0,
                "src_rej_s0_ratio_60s": float(is_failed),
            }

        dq = self._events[orig_h]
        dq.append((ts, resp_h, resp_p, is_failed))

        cutoff = ts - self.window_seconds
        while dq and dq[0][0] < cutoff:
            dq.popleft()

        ports_by_target: dict[str, set[int]] = defaultdict(set)
        same_target_flows = 0
        failed_count = 0
        total = len(dq)

        for _, ev_resp_h, ev_resp_p, ev_failed in dq:
            ports_by_target[ev_resp_h].add(ev_resp_p)
            if ev_resp_h == resp_h and ev_resp_p == resp_p:
                same_target_flows += 1
            failed_count += ev_failed

        max_unique_ports = max((len(p) for p in ports_by_target.values()), default=1)
        return {
            "src_unique_dst_ports_60s": float(max(1, max_unique_ports)),
            "src_flows_to_same_target_60s": float(max(1, same_target_flows)),
            "src_rej_s0_ratio_60s": float(failed_count / total) if total > 0 else float(is_failed),
        }


def extract_conn_features(
    record: Mapping[str, Any],
    window_stats: Mapping[str, float] | None = None,
) -> dict[str, float]:
    """Extract the 24 Zeek-native connection + window features from a conn.log record."""
    proto_id = encode_proto(record.get("proto"))
    service_id = encode_service(record.get("service"))
    duration = safe_float(record.get("duration"), 0.0)
    orig_bytes = safe_float(record.get("orig_bytes"), 0.0)
    resp_bytes = safe_float(record.get("resp_bytes"), 0.0)
    conn_state_id = encode_conn_state(record.get("conn_state"))
    missed_bytes = safe_float(record.get("missed_bytes"), 0.0)
    orig_pkts = safe_float(record.get("orig_pkts"), 0.0)
    orig_ip_bytes = safe_float(record.get("orig_ip_bytes"), 0.0)
    resp_pkts = safe_float(record.get("resp_pkts"), 0.0)
    resp_ip_bytes = safe_float(record.get("resp_ip_bytes"), 0.0)
    resp_p_bucket = encode_resp_port_bucket(
        _pick_first(record, "id.resp_p", "dest_port_zeek", "dst_port")
    )

    raw_hist = str(record.get("history") or "").strip()
    if raw_hist in ("", "-", "(empty)"):
        hist_len = 0.0
        hist_has_syn = 0.0
        hist_has_rst = 0.0
        hist_has_data = 0.0
    else:
        hist_len = float(len(raw_hist))
        hist_has_syn = 1.0 if ("S" in raw_hist or "s" in raw_hist) else 0.0
        hist_has_rst = 1.0 if ("R" in raw_hist or "r" in raw_hist) else 0.0
        hist_has_data = 1.0 if ("D" in raw_hist or "d" in raw_hist) else 0.0

    bytes_ratio = orig_bytes / (resp_bytes + 1.0)
    pkts_ratio = orig_pkts / (resp_pkts + 1.0)
    pkts_per_sec = (orig_pkts + resp_pkts) / max(duration, 0.001)
    avg_orig_pkt_size = orig_ip_bytes / max(orig_pkts, 1.0)
    avg_resp_pkt_size = resp_ip_bytes / max(resp_pkts, 1.0)

    ws = window_stats or {}
    is_failed = 1.0 if str(record.get("conn_state") or "").strip().upper() in _FAILED_CONN_STATES else 0.0
    src_unique_dst_ports_60s = safe_float(ws.get("src_unique_dst_ports_60s"), 1.0)
    src_flows_to_same_target_60s = safe_float(ws.get("src_flows_to_same_target_60s"), 1.0)
    src_rej_s0_ratio_60s = safe_float(ws.get("src_rej_s0_ratio_60s"), is_failed)

    return {
        "proto_id": proto_id,
        "service_id": service_id,
        "duration": duration,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "conn_state_id": conn_state_id,
        "missed_bytes": missed_bytes,
        "orig_pkts": orig_pkts,
        "orig_ip_bytes": orig_ip_bytes,
        "resp_pkts": resp_pkts,
        "resp_ip_bytes": resp_ip_bytes,
        "resp_p_bucket": resp_p_bucket,
        "hist_len": hist_len,
        "hist_has_syn": hist_has_syn,
        "hist_has_rst": hist_has_rst,
        "hist_has_data": hist_has_data,
        "bytes_ratio": bytes_ratio,
        "pkts_ratio": pkts_ratio,
        "pkts_per_sec": pkts_per_sec,
        "avg_orig_pkt_size": avg_orig_pkt_size,
        "avg_resp_pkt_size": avg_resp_pkt_size,
        "src_unique_dst_ports_60s": src_unique_dst_ports_60s,
        "src_flows_to_same_target_60s": src_flows_to_same_target_60s,
        "src_rej_s0_ratio_60s": src_rej_s0_ratio_60s,
    }


def extract_conn_vector(
    record: Mapping[str, Any],
    window_stats: Mapping[str, float] | None = None,
) -> list[float]:
    """Return ordered list matching ZEEK_24_FEATURES."""
    feats = extract_conn_features(record, window_stats=window_stats)
    return [feats[col] for col in ZEEK_24_FEATURES]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = 0.0
    for cnt in counts.values():
        p = cnt / length
        entropy -= p * math.log2(p)
    return entropy


def extract_dns_features(
    query: str,
    qtype_name: str = "A",
    rcode_name: str = "NOERROR",
    nxdomain_ratio_60s: float = 0.0,
) -> dict[str, float]:
    """Extract the 12 Zeek dns.log lexical & query features."""
    cleaned = str(query or "").strip().strip(".").lower()
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    body = "".join(labels)
    body_len = max(len(body), 1)

    if len(labels) > 2:
        sub_labels = labels[:-2]
        sub_joined = ".".join(sub_labels)
        sub_body = "".join(sub_labels)
    else:
        sub_joined = ""
        sub_body = ""

    digits = sum(1 for ch in body if ch.isdigit())
    consonants = sum(1 for ch in body if ch.isalpha() and ch not in _VOWELS)
    hyphen_under = sum(1 for ch in cleaned if ch in ("-", "_"))
    hex_chars = sum(1 for ch in body if ch in _HEX_CHARS)

    qtype_upper = str(qtype_name or "A").strip().upper()
    is_uncommon_qtype = 1.0 if qtype_upper in _UNCOMMON_DNS_QTYPES else 0.0

    rcode_upper = str(rcode_name or "NOERROR").strip().upper()
    effective_nxd_ratio = safe_float(nxdomain_ratio_60s, 0.0)
    if rcode_upper == "NXDOMAIN" and effective_nxd_ratio == 0.0:
        effective_nxd_ratio = 1.0

    return {
        "fqdn_len": float(len(cleaned)),
        "subdomain_len": float(len(sub_joined)),
        "label_count": float(len(labels)),
        "max_label_len": float(max((len(l) for l in labels), default=0)),
        "shannon_entropy": float(_shannon_entropy(body)),
        "subdomain_entropy": float(_shannon_entropy(sub_body)),
        "digit_ratio": float(digits / body_len),
        "consonant_ratio": float(consonants / body_len),
        "hyphen_underscore_ratio": float(hyphen_under / max(len(cleaned), 1)),
        "hex_char_ratio": float(hex_chars / body_len),
        "is_uncommon_qtype": is_uncommon_qtype,
        "nxdomain_ratio_60s": float(max(0.0, min(1.0, effective_nxd_ratio))),
    }


def extract_dns_vector(
    query: str,
    qtype_name: str = "A",
    rcode_name: str = "NOERROR",
    nxdomain_ratio_60s: float = 0.0,
) -> list[float]:
    """Return ordered list matching DNS_12_FEATURES."""
    feats = extract_dns_features(
        query=query,
        qtype_name=qtype_name,
        rcode_name=rcode_name,
        nxdomain_ratio_60s=nxdomain_ratio_60s,
    )
    return [feats[col] for col in DNS_12_FEATURES]


# =====================================================================
# SSL / TLS Features (Pillar 1)
# =====================================================================

SSL_4_CLASSES: list[str] = [
    "Benign",
    "Malicious_TLS_C2",
    "SelfSigned_Cert_Anomaly",
    "Suspicious_SNI_DoH",
]

SSL_12_FEATURES: list[str] = [
    "sni_len",
    "sni_entropy",
    "sni_digit_ratio",
    "sni_is_ip_or_empty",
    "is_self_signed",
    "is_cert_error",
    "is_known_bad_ja3",
    "is_old_tls",
    "is_doh_resolver",
    "is_mining_sni",
    "ja4_alpn_missing",
    "dst_port_nonstandard_tls",
]

KNOWN_MALICIOUS_JA3: dict[str, str] = {
    "72a589da586844d7f0818ce684948eea": "CobaltStrike_Beacon",
    "a0e9f5d64349fb13191bc781f81f42e1": "Metasploit_Meterpreter",
    "51c64c77e60f3980eea90869b68c58a8": "Sliver_C2_Go",
    "6734f37431670b3ab4292b8f60f29984": "TrickBot_C2",
    "e7d705a3286e19ea42f587b344ee6865": "Empire_Agent",
    "4d7a28d6f2263ed61de88ca66eb011e3": "QakBot_TLS",
    "3b5074b1b5d032e5620f69f9f700ff0e": "AsyncRAT_Client",
    "839bbe3ed07fed922ded5aaf714d6842": "Dridex_C2",
}

KNOWN_DOH_HOSTS: frozenset[str] = frozenset({
    "dns.google",
    "dns.google.com",
    "cloudflare-dns.com",
    "mozilla.cloudflare-dns.com",
    "1dot1dot1dot1.cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
    "doh.cleanbrowsing.org",
    "dns.nextdns.io",
    "dns.adguard-dns.com",
})

KNOWN_MINING_DOMAINS: tuple[str, ...] = (
    "minexmr",
    "xmrpool",
    "nanopool",
    "supportxmr",
    "hashvault",
    "f2pool",
    "c3pool",
    "nicehash",
    "ethermine",
    "moneroocean",
    "herominers",
    "2miners",
    "cryptonight",
    "pool.minergate",
)


def is_mining_domain(domain: str) -> bool:
    d = str(domain or "").strip().strip(".").lower()
    if not d or "." not in d:
        return False
    return any(tok in d for tok in KNOWN_MINING_DOMAINS)


def is_doh_domain(domain: str) -> bool:
    d = str(domain or "").strip().strip(".").lower()
    if not d:
        return False
    return d in KNOWN_DOH_HOSTS or any(d.endswith(f".{h}") for h in KNOWN_DOH_HOSTS)


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def extract_ssl_features(record: Mapping[str, Any]) -> dict[str, float]:
    """Extract the 12 Zeek ssl.log TLS/JA3/JA4/cert features."""
    sni = str(record.get("server_name") or "").strip().strip(".").lower()
    if sni in ("-", "(empty)"):
        sni = ""
    sni_body = "".join(p for p in sni.split(".") if p)
    digits = sum(1 for c in sni_body if c.isdigit())

    val_status = str(record.get("validation_status") or "").strip().lower()
    if val_status in ("-", "(empty)"):
        val_status = ""
    is_self_signed = 1.0 if ("self signed" in val_status or "self-signed" in val_status) else 0.0
    is_cert_error = 1.0 if (
        val_status
        and val_status != "ok"
        and any(k in val_status for k in ("self", "expired", "unable to get local issuer", "hostname", "invalid", "untrusted"))
    ) else 0.0

    ja3 = str(record.get("ja3") or "").strip().lower()
    is_known_bad_ja3 = 1.0 if ja3 in KNOWN_MALICIOUS_JA3 else 0.0

    version = str(record.get("version") or "").strip().upper()
    is_old_tls = 1.0 if version in ("TLSV10", "TLSV11", "SSLV3", "SSLV2") else 0.0

    ja4 = str(record.get("ja4") or "").strip().lower()
    ja4_prefix = ja4.split("_", 1)[0] if ja4 else ""
    # In JA4, last 2 chars before '_' are ALPN (00 when missing)
    ja4_alpn_missing = 1.0 if (ja4_prefix.endswith("00") and len(ja4_prefix) >= 10) else 0.0

    resp_p = safe_int(record.get("id.resp_p") or record.get("dst_port"), 443)
    dst_port_nonstandard_tls = 1.0 if resp_p not in (443, 465, 587, 636, 853, 993, 995, 8443) else 0.0

    return {
        "sni_len": float(len(sni)),
        "sni_entropy": float(_shannon_entropy(sni_body)),
        "sni_digit_ratio": float(digits / max(len(sni_body), 1)),
        "sni_is_ip_or_empty": 1.0 if (not sni or _is_ip_literal(sni)) else 0.0,
        "is_self_signed": is_self_signed,
        "is_cert_error": is_cert_error,
        "is_known_bad_ja3": is_known_bad_ja3,
        "is_old_tls": is_old_tls,
        "is_doh_resolver": 1.0 if is_doh_domain(sni) else 0.0,
        "is_mining_sni": 1.0 if is_mining_domain(sni) else 0.0,
        "ja4_alpn_missing": ja4_alpn_missing,
        "dst_port_nonstandard_tls": dst_port_nonstandard_tls,
    }


def extract_ssl_vector(record: Mapping[str, Any]) -> list[float]:
    """Return ordered list matching SSL_12_FEATURES."""
    feats = extract_ssl_features(record)
    return [feats[col] for col in SSL_12_FEATURES]


def fast_predict_proba(model: Any, X: np.ndarray) -> np.ndarray:
    """Fast CPU XGBoost probability inference via Booster.inplace_predict with sklearn fallback."""
    arr = np.ascontiguousarray(X, dtype=np.float32)
    if arr.ndim == 1:
        arr = arr.reshape(1, -1)
    if arr.shape[0] == 0:
        return np.empty((0, 0), dtype=np.float64)

    if hasattr(model, "get_booster"):
        try:
            preds = np.asarray(model.get_booster().inplace_predict(arr), dtype=np.float64)
            if preds.ndim == 1 and preds.shape[0] == arr.shape[0]:
                preds = np.column_stack([1.0 - preds, preds])
            if preds.ndim == 2 and preds.shape[0] == arr.shape[0] and np.all(np.isfinite(preds)):
                return preds
        except Exception:
            pass
    return np.asarray(model.predict_proba(arr), dtype=np.float64)
