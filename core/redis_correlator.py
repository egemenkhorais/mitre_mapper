"""
core/redis_correlator.py
========================
Redis Hash/TTL evidence store (uid correlation across conn/http/dns),
60-second Sorted Set sliding-window telemetry & behavior engine, burst
deduplication, and atomic alert JSON persistence compatible with `soc_store.py`.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import time
import uuid
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Mapping

from core.zeek_features import safe_float, safe_int
from core.threat_validator import build_validation_context
from core.mitre_runner import skipped_mitre
from core.action_agent import skipped_action

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_ALERTS_DIR = BASE_DIR / "alerts"

_FAILED_CONN_STATES = frozenset({"S0", "REJ", "RSTO", "RSTOS0", "SH"})
_NON_BURST_ROUTINE_PORTS = frozenset({53, 123, 5353})


def _is_private_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False
_HTTP_PORTS = frozenset({80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8765, 8888, 9000})
_AUTH_TOKENS = ("/login", "/signin", "/auth", "/session", "/token")
_SENSITIVE_TOKENS = (
    "/.env", "/.git", "/backup", "/phpinfo", "/actuator", "/wp-admin",
    "/wp-login", "/config.yml", "/server-status", "/.ds_store", "/.htpasswd",
)
_EXFIL_TOKENS = ("/exfil", "/upload", "/export", "/dump")


def _proto_num(proto: Any) -> int | Any:
    if isinstance(proto, int):
        return proto
    s = str(proto or "").strip().lower()
    if s == "tcp":
        return 6
    if s == "udp":
        return 17
    if s == "icmp":
        return 1
    try:
        return int(proto)
    except (TypeError, ValueError):
        return s or 0


class RedisCorrelator:
    """Fast O(1)/O(log N) correlation & sliding-window state backed by Redis."""

    def __init__(
        self,
        redis_client: Any,
        alerts_dir: Path | str = DEFAULT_ALERTS_DIR,
        window_seconds: int = 60,
        uid_ttl_seconds: int = 180,
        dedup_ttl_seconds: int = 20,
    ) -> None:
        self.redis = redis_client
        self.alerts_dir = Path(alerts_dir)
        self.window_seconds = int(window_seconds)
        self.uid_ttl_seconds = int(uid_ttl_seconds)
        self.dedup_ttl_seconds = int(dedup_ttl_seconds)

    # ----------------------------------------------------------
    # Zeek uid Hash/TTL Evidence Correlation
    # ----------------------------------------------------------

    def _uid_key(self, uid: str) -> str:
        return f"zeek:uid:{uid}"

    def store_conn_record(self, uid: str, conn_record: Mapping[str, Any]) -> None:
        if not uid:
            return
        key = self._uid_key(uid)
        self.redis.hset(key, "conn", json.dumps(dict(conn_record), ensure_ascii=False, default=str))
        self.redis.expire(key, self.uid_ttl_seconds)

    def store_http_evidence(
        self,
        uid: str,
        http_evidence: Mapping[str, Any],
        l2_result_dict: Mapping[str, Any],
    ) -> None:
        if not uid:
            return
        key = self._uid_key(uid)
        self.redis.hset(
            key,
            mapping={
                "http": json.dumps(dict(http_evidence), ensure_ascii=False, default=str),
                "layer2": json.dumps(dict(l2_result_dict), ensure_ascii=False, default=str),
            },
        )
        self.redis.expire(key, self.uid_ttl_seconds)

    def store_dns_evidence(
        self,
        uid: str,
        dns_evidence: Mapping[str, Any],
        dns_pred_dict: Mapping[str, Any],
    ) -> None:
        if not uid:
            return
        key = self._uid_key(uid)
        self.redis.hset(
            key,
            mapping={
                "dns": json.dumps(dict(dns_evidence), ensure_ascii=False, default=str),
                "dns_pred": json.dumps(dict(dns_pred_dict), ensure_ascii=False, default=str),
            },
        )
        self.redis.expire(key, self.uid_ttl_seconds)

    def store_ssl_evidence(
        self,
        uid: str,
        ssl_evidence: Mapping[str, Any],
        ssl_pred_dict: Mapping[str, Any],
    ) -> None:
        if not uid:
            return
        key = self._uid_key(uid)
        self.redis.hset(
            key,
            mapping={
                "ssl": json.dumps(dict(ssl_evidence), ensure_ascii=False, default=str),
                "ssl_pred": json.dumps(dict(ssl_pred_dict), ensure_ascii=False, default=str),
            },
        )
        self.redis.expire(key, self.uid_ttl_seconds)

    def get_uid_bundle(self, uid: str) -> dict[str, Any]:
        if not uid:
            return {"alerted": False}
        raw = self.redis.hgetall(self._uid_key(uid)) or {}
        bundle: dict[str, Any] = {
            "alerted": raw.get("alerted") == "1",
            "alert_id": raw.get("alert_id"),
        }
        for field in ("conn", "http", "layer2", "dns", "dns_pred", "ssl", "ssl_pred"):
            val = raw.get(field)
            if isinstance(val, str) and val:
                try:
                    bundle[field] = json.loads(val)
                except json.JSONDecodeError:
                    bundle[field] = None
        return bundle

    def is_uid_alerted(self, uid: str) -> bool:
        if not uid:
            return False
        return self.redis.hget(self._uid_key(uid), "alerted") == "1"

    def mark_uid_alerted(self, uid: str, alert_id: str) -> None:
        if not uid:
            return
        key = self._uid_key(uid)
        self.redis.hset(key, mapping={"alerted": "1", "alert_id": alert_id})
        self.redis.expire(key, self.uid_ttl_seconds)

    # ----------------------------------------------------------
    # 60s Sliding-Window Telemetry & Behavioral Findings
    # ----------------------------------------------------------

    def update_conn_window(
        self,
        conn_record: Mapping[str, Any],
    ) -> tuple[dict[str, float], dict[str, Any], list[dict[str, Any]]]:
        orig_h = str(conn_record.get("id.orig_h") or conn_record.get("src_ip") or "0.0.0.0")
        resp_h = str(conn_record.get("id.resp_h") or conn_record.get("dst_ip") or "0.0.0.0")
        resp_p = safe_int(conn_record.get("id.resp_p") or conn_record.get("dst_port"), 0)
        ts = safe_float(conn_record.get("ts") or conn_record.get("timestamp"), time.time(), non_negative=False)
        uid = str(conn_record.get("uid") or uuid.uuid4().hex[:10])
        conn_state = str(conn_record.get("conn_state") or "").strip().upper()
        proto = str(conn_record.get("proto") or "tcp").lower()

        key = f"zeek:win:conn:{orig_h}"
        member = f"{uid}|{resp_h}|{resp_p}|{conn_state}"
        cutoff = ts - self.window_seconds

        pipe = self.redis.pipeline()
        pipe.zadd(key, {member: ts})
        pipe.zremrangebyscore(key, "-inf", f"({cutoff}")
        pipe.zrange(key, 0, -1)
        pipe.expire(key, max(120, self.window_seconds * 2))
        _, _, members, _ = pipe.execute()

        target_counts: Counter[tuple[str, int]] = Counter()
        ports_per_target: dict[str, set[int]] = defaultdict(set)
        all_dst_ips: set[str] = set()
        all_dst_ports: set[int] = set()
        failed_count = 0

        for m in members or []:
            parts = str(m).split("|")
            if len(parts) < 4:
                continue
            m_resp_h = parts[1]
            m_resp_p = safe_int(parts[2], 0)
            m_state = parts[3]
            all_dst_ips.add(m_resp_h)
            all_dst_ports.add(m_resp_p)
            target_counts[(m_resp_h, m_resp_p)] += 1
            ports_per_target[m_resp_h].add(m_resp_p)
            if m_state in _FAILED_CONN_STATES:
                failed_count += 1

        total_flows = len(members) if members else 1
        top_target_pair, max_flows_single = (
            target_counts.most_common(1)[0] if target_counts else ((resp_h, resp_p), 1)
        )

        top_scan_target = resp_h
        max_unique_ports_target = 1
        for t_ip, t_ports in ports_per_target.items():
            if len(t_ports) > max_unique_ports_target:
                max_unique_ports_target = len(t_ports)
                top_scan_target = t_ip

        failed_ratio = failed_count / max(total_flows, 1)

        window_stats = {
            "src_unique_dst_ports_60s": float(max(1, max_unique_ports_target)),
            "src_flows_to_same_target_60s": float(max(1, max_flows_single)),
            "src_rej_s0_ratio_60s": round(float(failed_ratio), 4),
        }

        source_activity = {
            "window_seconds": self.window_seconds,
            "flow_count": total_flows,
            "unique_dst_ips": len(all_dst_ips),
            "unique_dst_ports": len(all_dst_ports),
            "max_unique_ports_per_target": max_unique_ports_target,
            "top_port_scan_target": top_scan_target,
            "max_flows_to_single_target": max_flows_single,
            "top_target": f"{top_target_pair[0]}:{top_target_pair[1]}",
            "failed_conn_ratio": round(failed_ratio, 4),
        }

        behavioral_findings: list[dict[str, Any]] = []

        # 1) Single-target multi-port scan (T1046) — false-positive safe
        if max_unique_ports_target >= 5:
            scanned = sorted(ports_per_target.get(top_scan_target, set()))
            behavioral_findings.append(
                {
                    "behavior": "multi_port_service_scan",
                    "score": 35,
                    "confidence": 0.93,
                    "mitre": "T1046",
                    "evidence": {
                        "target_ip": top_scan_target,
                        "unique_dst_ports": max_unique_ports_target,
                        "scanned_ports": scanned[:20],
                        "flow_count": total_flows,
                    },
                }
            )

        # 2) HTTP Flood vs Non-HTTP Connection Burst / C2 Beacon
        top_port = int(top_target_pair[1])
        is_target_match = (resp_h, resp_p) == top_target_pair
        is_outbound_cdn_443 = (
            _is_private_ip(orig_h)
            and not _is_private_ip(str(top_target_pair[0]))
            and top_port == 443
        )
        http_flood_threshold = 120 if is_outbound_cdn_443 else 35
        if is_target_match and max_flows_single >= http_flood_threshold and top_port in _HTTP_PORTS:
            behavioral_findings.append(
                {
                    "behavior": "http_request_flood",
                    "score": 35,
                    "confidence": 0.90,
                    "mitre": "T1499",
                    "evidence": {
                        "top_target": source_activity["top_target"],
                        "flows_to_target": max_flows_single,
                        "window_seconds": self.window_seconds,
                    },
                }
            )
        elif is_target_match and max_flows_single >= 15 and top_port not in _HTTP_PORTS and top_port not in _NON_BURST_ROUTINE_PORTS:
            mitre_id = "T1499" if failed_ratio >= 0.4 else "T1071"
            behavioral_findings.append(
                {
                    "behavior": "non_http_connection_burst",
                    "score": 32,
                    "confidence": 0.88,
                    "mitre": mitre_id,
                    "evidence": {
                        "top_target": source_activity["top_target"],
                        "flows_to_target": max_flows_single,
                        "window_seconds": self.window_seconds,
                        "protocol": proto,
                        "failed_conn_ratio": round(failed_ratio, 4),
                    },
                }
            )

        # 3) Asymmetric Data Exfiltration (T1041) — exclude public-to-private inbound downloads to ephemeral ports
        orig_bytes = safe_float(conn_record.get("orig_bytes"), 0.0)
        resp_bytes = safe_float(conn_record.get("resp_bytes"), 0.0)
        is_inbound_download = (not _is_private_ip(orig_h)) and _is_private_ip(resp_h) and resp_p >= 32768
        if not is_inbound_download and orig_bytes >= 250_000 and (orig_bytes / (resp_bytes + 1.0)) >= 15.0:
            behavioral_findings.append(
                {
                    "behavior": "asymmetric_data_exfiltration",
                    "score": 40,
                    "confidence": 0.91,
                    "mitre": "T1041",
                    "evidence": {
                        "orig_bytes": int(orig_bytes),
                        "resp_bytes": int(resp_bytes),
                        "bytes_ratio": round(orig_bytes / (resp_bytes + 1.0), 2),
                        "dst_ip": resp_h,
                        "dst_port": resp_p,
                    },
                }
            )

        return window_stats, source_activity, behavioral_findings

    def update_http_window(
        self,
        orig_h: str,
        ts: float,
        uid: str,
        http_evidence: Mapping[str, Any],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """60s per-source HTTP window; returns (http_activity, behavioral_findings)."""
        method = str(http_evidence.get("method") or "GET").upper()
        path = str(http_evidence.get("path") or "/")
        query = str(http_evidence.get("query") or "")
        body = str(http_evidence.get("post_body") or "")
        status_codes = http_evidence.get("status_codes") or []
        status = int(status_codes[0]) if status_codes else 0

        key = f"zeek:win:http:{orig_h}"
        event = {"u": uid or uuid.uuid4().hex[:8], "m": method, "p": path, "q": query[:200], "s": status}
        cutoff = ts - self.window_seconds
        pipe = self.redis.pipeline()
        pipe.zadd(key, {json.dumps(event): ts})
        pipe.zremrangebyscore(key, "-inf", f"({cutoff}")
        pipe.zrange(key, 0, -1)
        pipe.expire(key, max(120, self.window_seconds * 2))
        _, _, members, _ = pipe.execute()

        history: list[dict[str, Any]] = []
        for m in members or []:
            try:
                history.append(json.loads(m))
            except (json.JSONDecodeError, TypeError):
                continue

        def summ(h: dict[str, Any]) -> str:
            s = f"{h['m']} {h['p']}" + (f"?{h['q']}" if h["q"] else "")
            return s + (f" -> HTTP {h['s']}" if h["s"] else "")

        recent = [summ(h) for h in history][-10:]
        activity = {
            "window_seconds": self.window_seconds,
            "recent_http_requests": recent,
            "http_request_count_in_window": len(history),
        }
        findings: list[dict[str, Any]] = []

        def add(name, mitre, soc_label, score, conf, evidence):
            findings.append({
                "behavior": name, "score": score, "confidence": conf,
                "mitre": mitre, "soc_label": soc_label, "evidence": evidence,
            })

        low_path = path.lower()
        is_auth = any(t in low_path for t in _AUTH_TOKENS)
        auth_hits = [h for h in history if any(t in h["p"].lower() for t in _AUTH_TOKENS) or h["s"] == 401]
        if (is_auth or status == 401) and len(auth_hits) >= 3:
            add("http_credential_brute_force", "T1110.001", "Brute_Force", 40, 0.94,
                {"endpoint": path, "attempt_count": len(auth_hits),
                 "recent_attempts": [summ(h) for h in auth_hits[-8:]]})

        queries = list(dict.fromkeys(h["q"] for h in history if h["p"] == path and h["q"]))
        if len(queries) >= 3:
            add("http_parameter_enumeration", "T1595.002", "Reconnaissance", 35, 0.92,
                {"endpoint": path, "distinct_query_count": len(queries),
                 "observed_queries": queries[-8:], "recent_requests": recent[-8:]})

        probes = [h for h in history if any(t in h["p"].lower() for t in _SENSITIVE_TOKENS)]
        probe_paths = list(dict.fromkeys(h["p"] for h in probes))
        if len(probe_paths) >= 3:
            add("sensitive_directory_bruteforce", "T1595.003", "Reconnaissance", 38, 0.93,
                {"probed_paths_count": len(probe_paths), "probed_paths": probe_paths[-10:]})

        same_path = [h for h in history if h["p"] == path]
        if len(same_path) >= 12 and not is_auth and len(queries) < 5:
            add("http_application_flood", "T1499", "DoS_DDoS", 40, 0.91,
                {"endpoint": path, "burst_request_count": len(same_path),
                 "window_seconds": self.window_seconds})

        if method in ("POST", "PUT") and (
            any(t in low_path for t in _EXFIL_TOKENS)
            or (len(body) >= 300 and ("dump" in body.lower() or "exfil" in body.lower()))
        ):
            add("suspicious_data_exfiltration", "T1041", "Exfiltration", 42, 0.94,
                {"endpoint": path, "method": method, "body_preview": body[:120],
                 "request_count": len(history)})

        blob = f"{query} {body} {http_evidence.get('raw_request') or ''}".lower()
        if "eyjhbgcioijub25l" in blob or (
            ("role=superadmin" in blob or "is_admin=true" in blob)
            and ("/admin" in low_path or "/grant" in low_path)
        ):
            add("privilege_escalation_attempt", "T1078", "Web_Exploitation", 40, 0.93,
                {"endpoint": path, "method": method, "body_preview": body[:120]})

        return activity, findings

    def update_dns_window(self, orig_h: str, ts: float, rcode_name: str, uid: str = "") -> float:
        key = f"zeek:win:dns:{orig_h}"
        is_nxd = 1 if str(rcode_name or "").strip().upper() == "NXDOMAIN" else 0
        uid_part = uid or uuid.uuid4().hex[:8]
        member = f"{uid_part}|{is_nxd}"
        cutoff = ts - self.window_seconds

        pipe = self.redis.pipeline()
        pipe.zadd(key, {member: ts})
        pipe.zremrangebyscore(key, "-inf", f"({cutoff}")
        pipe.zrange(key, 0, -1)
        pipe.expire(key, max(120, self.window_seconds * 2))
        _, _, members, _ = pipe.execute()

        if not members:
            return float(is_nxd)
        nxd_count = sum(1 for m in members if str(m).endswith("|1"))
        return round(nxd_count / len(members), 4)

    # ----------------------------------------------------------
    # Burst Deduplication
    # ----------------------------------------------------------

    def should_suppress_burst(self, orig_h: str, resp_h: str, attack_category: str) -> bool:
        """Return True if this attack burst was already alerted inside dedup_ttl_seconds."""
        safe_cat = re.sub(r"[^A-Za-z0-9_.:/-]+", "_", str(attack_category or "unknown"))[:120]
        key = f"zeek:dedup:{orig_h}:{resp_h}:{safe_cat}"
        acquired = self.redis.set(key, "1", nx=True, ex=self.dedup_ttl_seconds)
        return not bool(acquired)

    def mark_http_source_alerted(self, orig_h: str, resp_h: str, ttl_seconds: int | None = None) -> None:
        key = f"zeek:http_alerted:{orig_h}:{resp_h}"
        self.redis.set(key, "1", ex=int(ttl_seconds or self.dedup_ttl_seconds))

    def has_recent_http_alert(self, orig_h: str, resp_h: str) -> bool:
        return bool(self.redis.exists(f"zeek:http_alerted:{orig_h}:{resp_h}"))

    def mark_dns_source_alerted(self, orig_h: str, resp_h: str, ttl_seconds: int | None = None) -> None:
        key = f"zeek:dns_alerted:{orig_h}:{resp_h}"
        self.redis.set(key, "1", ex=int(ttl_seconds or self.dedup_ttl_seconds))

    def has_recent_dns_alert(self, orig_h: str, resp_h: str) -> bool:
        return bool(self.redis.exists(f"zeek:dns_alerted:{orig_h}:{resp_h}"))

    # ----------------------------------------------------------
    # Atomic Alert JSON Persistence (soc_store.py compatible)
    # ----------------------------------------------------------

    @staticmethod
    def build_flow_telemetry(conn_record: Mapping[str, Any]) -> dict[str, Any]:
        dur = safe_float(conn_record.get("duration"), 0.0)
        orig_pkts = safe_int(conn_record.get("orig_pkts"), 0)
        resp_pkts = safe_int(conn_record.get("resp_pkts"), 0)
        orig_ip_bytes = safe_int(conn_record.get("orig_ip_bytes"), 0)
        resp_ip_bytes = safe_int(conn_record.get("resp_ip_bytes"), 0)
        orig_bytes = safe_int(conn_record.get("orig_bytes"), 0)
        resp_bytes = safe_int(conn_record.get("resp_bytes"), 0)
        total_pkts = orig_pkts + resp_pkts
        total_bytes = orig_ip_bytes + resp_ip_bytes
        history = str(conn_record.get("history") or "")
        return {
            "flow_duration_seconds": round(dur, 4),
            "total_packets": total_pkts,
            "fwd_packets": orig_pkts,
            "bwd_packets": resp_pkts,
            "total_fwd_bytes": orig_ip_bytes,
            "total_bwd_bytes": resp_ip_bytes,
            "fwd_payload_bytes": orig_bytes,
            "bwd_payload_bytes": resp_bytes,
            "fwd_bwd_byte_ratio": round(orig_bytes / resp_bytes, 2) if resp_bytes > 0 else None,
            "avg_packet_size": round(total_bytes / max(total_pkts, 1), 1),
            "packets_per_second": round(total_pkts / max(dur, 0.001), 2),
            "bytes_per_second": round(total_bytes / max(dur, 0.001), 2),
            "conn_state": conn_record.get("conn_state"),
            "service": conn_record.get("service"),
            "history": history,
        }

    def build_and_persist_alert(
        self,
        *,
        decision: str,
        label: str,
        confidence: float,
        conn_or_record: Mapping[str, Any],
        correlation_summary: Mapping[str, Any],
        behavioral_findings: list[dict[str, Any]] | None = None,
        source_activity: Mapping[str, Any] | None = None,
        layer2: Mapping[str, Any] | None = None,
        http_evidence: Mapping[str, Any] | None = None,
        dns_evidence: Mapping[str, Any] | None = None,
        ssl_evidence: Mapping[str, Any] | None = None,
        protocol_evidence: Mapping[str, Any] | None = None,
        top_predictions: list[dict[str, Any]] | None = None,
        retained_reason: str | None = None,
    ) -> tuple[str, Path, dict[str, Any]]:
        self.alerts_dir.mkdir(parents=True, exist_ok=True)

        orig_h = str(conn_or_record.get("id.orig_h") or conn_or_record.get("src_ip") or "0.0.0.0")
        resp_h = str(conn_or_record.get("id.resp_h") or conn_or_record.get("dst_ip") or "0.0.0.0")
        orig_p = safe_int(conn_or_record.get("id.orig_p") or conn_or_record.get("src_port"), 0)
        resp_p = safe_int(conn_or_record.get("id.resp_p") or conn_or_record.get("dst_port"), 0)
        proto_val = _proto_num(conn_or_record.get("proto") or conn_or_record.get("protocol"))
        ts = safe_float(conn_or_record.get("ts") or conn_or_record.get("timestamp"), time.time(), non_negative=False)
        uid = str(conn_or_record.get("uid") or uuid.uuid4().hex[:12])

        flow_telemetry = self.build_flow_telemetry(conn_or_record)
        packet_count = max(1, int(flow_telemetry["total_packets"]))

        flow_info = {
            "src_ip": orig_h,
            "dst_ip": resp_h,
            "src_port": orig_p,
            "dst_port": resp_p,
            "protocol": proto_val,
            "timestamp": ts,
        }

        validation_context = build_validation_context(
            flow_info=flow_info,
            behavioral_findings=behavioral_findings or [],
            http_evidence=dict(http_evidence) if http_evidence else None,
            activity=dict(source_activity) if source_activity else {},
            packet_count=packet_count,
            flow_telemetry=flow_telemetry,
            dns_evidence=dict(dns_evidence) if dns_evidence else None,
            ssl_evidence=dict(ssl_evidence) if ssl_evidence else None,
            protocol_evidence=dict(protocol_evidence) if protocol_evidence else None,
        )

        safe_label = re.sub(r"[^A-Za-z0-9_-]+", "_", label).strip("_") or "Unknown"
        safe_uid = re.sub(r"[^A-Za-z0-9]+", "", uid)[:12] or uuid.uuid4().hex[:8]
        conf_str = f"{confidence:.4f}".replace(".", "_")
        ts_ns = time.time_ns()
        alert_id = f"{decision}_{safe_label}_{conf_str}_{ts_ns}_{safe_uid}"
        alert_path = self.alerts_dir / f"{alert_id}.json"

        llm_model = os.getenv("SOC_LLM_MODEL", "qwen35-uncensored:latest")

        payload: dict[str, Any] = {
            "schema_version": "zeek_v2",
            "zeek_uid": uid,
            "decision": decision,
            "layer1_decision": decision if label != "Benign" else "BENIGN",
            "final_verdict": "Queued",
            "label": label,
            "confidence": float(confidence),
            "top_predictions": top_predictions or [{"label": label, "probability": round(float(confidence), 4)}],
            "src_ip": orig_h,
            "dst_ip": resp_h,
            "src_port": orig_p,
            "dst_port": resp_p,
            "protocol": proto_val,
            "timestamp": ts,
            "pcap_file": None,
            "pcap_exported": False,
            "packet_count": packet_count,
            "correlation_summary": dict(correlation_summary),
            "behavioral_findings": list(behavioral_findings or []),
            "source_activity": dict(source_activity or {}),
            "flow_telemetry": flow_telemetry,
            "http_evidence": dict(http_evidence) if http_evidence else None,
            "dns_evidence": dict(dns_evidence) if dns_evidence else None,
            "ssl_evidence": dict(ssl_evidence) if ssl_evidence else None,
            "protocol_evidence": dict(protocol_evidence) if protocol_evidence else None,
            "layer2": dict(layer2) if layer2 else None,
            "validation_context": validation_context,
            "threat_validation": {
                "status": "queued",
                "reason": "redis_async_queue",
                "message": "Queued in Redis Streams for async Threat Validator & SOAR Agent.",
                "verdict": None,
                "confidence": 0.0,
                "model": llm_model,
                "timing": {"seconds": 0.0},
            },
            "mitre_analysis": skipped_mitre(
                "queued",
                "waiting_for_async_validator",
                "Queued behind Threat Validator.",
            ),
            "action_response": skipped_action(
                "queued",
                "waiting_for_async_pipeline",
                "Queued behind Threat Validator & MITRE Mapper.",
            ),
            "metadata_file": str(alert_path),
        }
        if retained_reason:
            payload["retained_reason"] = retained_reason

        tmp_path = alert_path.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
        tmp_path.replace(alert_path)
        return alert_id, alert_path, payload
