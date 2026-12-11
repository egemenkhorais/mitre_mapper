"""
workers/protocol_worker.py
==========================
Consumes `zeek:proto` Redis Stream (`ssh.log`, `smb_mapping.log`,
`smb_files.log`, `kerberos.log`, `rdp.log`, `arp.log`) and detects:
  - SSH Brute Force (`T1110.001`)
  - SMB Admin Share Enumeration (`T1021.002`)
  - SMB Ransomware File Encryption / Note Drops (`T1486`)
  - Kerberoasting (`T1558.003`) & Pre-Auth Brute Force (`T1110.003`)
  - RDP Brute Force (`T1110` / `T1021.001`)
  - ARP Spoofing / Cache Poisoning MITM (`T1557.002`)
"""

from __future__ import annotations

import sys
import threading
import time
from pathlib import Path
from typing import Any, Mapping

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.correlation_engine import correlate
from core.event_bus import (
    STREAM_PENDING_VALIDATION,
    STREAM_ZEEK_PROTO,
    RedisStreamBus,
)
from core.redis_correlator import RedisCorrelator
from core.zeek_features import safe_float, safe_int

CONSUMER_GROUP = "cg:proto"

_ADMIN_SHARES = ("ADMIN$", "C$", "IPC$", "PRINT$")
_RANSOM_EXTS = (
    ".locked", ".enc", ".encrypted", ".crypt", ".crypto",
    ".lockbit", ".ryuk", ".blackcat", ".akira", ".conti", ".wannacry",
)
_RANSOM_NOTE_TOKENS = ("readme_decrypt", "how_to_decrypt", "restore_files", "decrypt_instructions")


class ProtocolSecurityWorker:
    """Stream worker for internal protocol security logs + ARP MITM detection."""

    def __init__(
        self,
        bus: RedisStreamBus,
        correlator: RedisCorrelator,
        consumer_name: str = "proto-worker-1",
    ) -> None:
        self.bus = bus
        self.correlator = correlator
        self.consumer_name = consumer_name
        self.bus.ensure_group(STREAM_ZEEK_PROTO, CONSUMER_GROUP)

    def _window_add(self, key: str, member: str, ts: float, ttl: int = 120) -> list[str]:
        cutoff = ts - self.correlator.window_seconds
        pipe = self.correlator.redis.pipeline()
        pipe.zadd(key, {member: ts})
        pipe.zremrangebyscore(key, "-inf", f"({cutoff}")
        pipe.zrange(key, 0, -1)
        pipe.expire(key, max(120, ttl))
        _, _, members, _ = pipe.execute()
        return [str(m) for m in (members or [])]

    def _emit_alert(
        self,
        *,
        proto_log: str,
        soc_label: str,
        behavior: str,
        mitre_id: str,
        confidence: float,
        orig_h: str,
        resp_h: str,
        resp_p: int,
        rec: Mapping[str, Any],
        evidence: dict[str, Any],
        dedup_target: str | None = None,
    ) -> str | None:
        uid = str(rec.get("uid") or "")
        if uid and self.correlator.is_uid_alerted(uid):
            return None

        target = dedup_target or resp_h
        if self.correlator.should_suppress_burst(orig_h, target, f"proto:{behavior}"):
            return None

        behavioral_findings = [
            {
                "behavior": behavior,
                "score": int(round(confidence * 42)),
                "confidence": round(confidence, 3),
                "mitre": mitre_id,
                "evidence": evidence,
            }
        ]
        corr_summary = correlate(
            {"label": soc_label, "confidence": confidence},
            payload_result={"status": "analyzed", "score": int(round(confidence * 38)), "findings": [behavior]},
            behavioral_findings=behavioral_findings,
        )

        merged_rec: dict[str, Any] = {
            "proto": str(rec.get("proto") or "tcp"),
            "id.orig_h": orig_h,
            "id.resp_h": resp_h,
            "id.resp_p": resp_p,
            "service": proto_log,
        }
        merged_rec.update(rec)
        merged_rec.setdefault("orig_pkts", 2)
        merged_rec.setdefault("resp_pkts", 2)

        alert_id, _, _ = self.correlator.build_and_persist_alert(
            decision="ALERT",
            label=soc_label,
            confidence=confidence,
            conn_or_record=merged_rec,
            correlation_summary=corr_summary,
            behavioral_findings=behavioral_findings,
            source_activity=evidence,
            protocol_evidence={"log": proto_log, **evidence},
            retained_reason=f"zeek_{proto_log}_{behavior}",
        )
        if uid:
            self.correlator.mark_uid_alerted(uid, alert_id)

        self.bus.publish(STREAM_PENDING_VALIDATION, {"alert_id": alert_id})
        q_len = self.bus.pending_count(STREAM_PENDING_VALIDATION, "cg:llm")
        print(
            f"[PROTO ALERT] {orig_h} -> {resp_h}:{resp_p} ({proto_log}) | {soc_label} ({behavior}) "
            f"({confidence:.2f}) | {alert_id} | llm_queue={q_len}",
            flush=True,
        )
        self.bus.notify_alert({
            "alert_id": alert_id,
            "decision": "ALERT",
            "label": soc_label,
            "protocol_log": proto_log,
            "behavior": behavior,
            "src_ip": orig_h,
            "dst_ip": resp_h,
            "status": "queued",
            "llm_queue": q_len,
        })
        return alert_id

    def _handle_ssh(self, rec: Mapping[str, Any], orig_h: str, resp_h: str, resp_p: int, ts: float) -> str | None:
        auth_success = rec.get("auth_success")
        attempts = safe_int(rec.get("auth_attempts"), 1)
        if auth_success is True and attempts < 4:
            return None

        uid = str(rec.get("uid") or f"{ts}")
        members = self._window_add(f"zeek:win:ssh:{orig_h}:{resp_h}", f"{uid}|{attempts}|{auth_success}", ts)
        total_failed = sum(safe_int(m.split("|")[1], 1) for m in members if "|" in m)
        if auth_success is False and (attempts >= 5 or len(members) >= 4 or total_failed >= 6):
            return self._emit_alert(
                proto_log="ssh",
                soc_label="Brute_Force",
                behavior="ssh_brute_force",
                mitre_id="T1110.001",
                confidence=0.94,
                orig_h=orig_h,
                resp_h=resp_h,
                resp_p=resp_p or 22,
                rec=rec,
                evidence={
                    "attempts_in_window": total_failed,
                    "connections_in_window": len(members),
                    "client": rec.get("client"),
                    "auth_success": auth_success,
                },
            )
        return None

    def _handle_smb_mapping(self, rec: Mapping[str, Any], orig_h: str, resp_h: str, resp_p: int, ts: float) -> str | None:
        path = str(rec.get("path") or rec.get("share") or "").strip()
        share_type = str(rec.get("share_type") or "").strip()
        upper_path = path.upper()
        is_admin = any(s in upper_path for s in _ADMIN_SHARES)
        if not is_admin:
            return None

        members = self._window_add(f"zeek:win:smb_share:{orig_h}", f"{resp_h}|{upper_path}", ts)
        distinct_shares = {m for m in members}
        if len(distinct_shares) >= 3 or "ADMIN$" in upper_path or "C$" in upper_path:
            return self._emit_alert(
                proto_log="smb_mapping",
                soc_label="Lateral_Movement",
                behavior="smb_share_enumeration",
                mitre_id="T1021.002",
                confidence=0.91,
                orig_h=orig_h,
                resp_h=resp_h,
                resp_p=resp_p or 445,
                rec=rec,
                evidence={
                    "path": path,
                    "share_type": share_type,
                    "distinct_admin_shares_60s": len(distinct_shares),
                },
            )
        return None

    def _handle_smb_files(self, rec: Mapping[str, Any], orig_h: str, resp_h: str, resp_p: int, ts: float) -> str | None:
        action = str(rec.get("action") or "").upper()
        name = str(rec.get("name") or rec.get("path") or "").strip()
        low_name = name.lower()
        uid = str(rec.get("uid") or f"{ts}")

        is_ransom_ext = any(low_name.endswith(ext) for ext in _RANSOM_EXTS)
        is_ransom_note = any(tok in low_name for tok in _RANSOM_NOTE_TOKENS)
        if is_ransom_ext or is_ransom_note:
            hits = self._window_add(f"zeek:win:smb_ransom:{orig_h}", f"{uid}|{low_name[:80]}", ts)
            if len(hits) >= 3 or is_ransom_note:
                return self._emit_alert(
                    proto_log="smb_files",
                    soc_label="Impact_Ransomware",
                    behavior="smb_ransomware_activity",
                    mitre_id="T1486",
                    confidence=0.96,
                    orig_h=orig_h,
                    resp_h=resp_h,
                    resp_p=resp_p or 445,
                    rec=rec,
                    evidence={
                        "action": action,
                        "sample_file": name[:120],
                        "suspicious_ops_60s": len(hits),
                    },
                )
        elif any(op in action for op in ("RENAME", "DELETE", "WRITE")):
            ops = self._window_add(f"zeek:win:smb_files:{orig_h}", f"{uid}|{action}|{ts}", ts)
            if len(ops) >= 15:
                return self._emit_alert(
                    proto_log="smb_files",
                    soc_label="Impact_Ransomware",
                    behavior="smb_ransomware_activity",
                    mitre_id="T1486",
                    confidence=0.92,
                    orig_h=orig_h,
                    resp_h=resp_h,
                    resp_p=resp_p or 445,
                    rec=rec,
                    evidence={
                        "action": action,
                        "sample_file": name[:120],
                        "rapid_file_ops_60s": len(ops),
                    },
                )
        return None

    def _handle_kerberos(self, rec: Mapping[str, Any], orig_h: str, resp_h: str, resp_p: int, ts: float) -> str | None:
        req_type = str(rec.get("request_type") or "").upper()
        service = str(rec.get("service") or "").lower()
        cipher = str(rec.get("cipher") or "").lower()
        error_msg = str(rec.get("error_msg") or "").upper()
        uid = str(rec.get("uid") or f"{ts}")

        if "PREAUTH_FAILED" in error_msg or "PRINCIPAL_UNKNOWN" in error_msg:
            errs = self._window_add(f"zeek:win:krb_err:{orig_h}", f"{uid}|{rec.get('client') or ''}|{ts}", ts)
            if len(errs) >= 5:
                return self._emit_alert(
                    proto_log="kerberos",
                    soc_label="Brute_Force",
                    behavior="kerberos_preauth_brute_force",
                    mitre_id="T1110.003",
                    confidence=0.93,
                    orig_h=orig_h,
                    resp_h=resp_h,
                    resp_p=resp_p or 88,
                    rec=rec,
                    evidence={"error_msg": error_msg, "failures_60s": len(errs), "client": rec.get("client")},
                )

        if req_type == "TGS" and service and not service.startswith("krbtgt"):
            is_rc4 = "rc4" in cipher or "23" in cipher or "arcfour" in cipher
            spns = self._window_add(f"zeek:win:krb_spn:{orig_h}", service, ts)
            if is_rc4 or len(spns) >= 4:
                return self._emit_alert(
                    proto_log="kerberos",
                    soc_label="Credential_Access",
                    behavior="kerberoasting",
                    mitre_id="T1558.003",
                    confidence=0.95 if is_rc4 else 0.90,
                    orig_h=orig_h,
                    resp_h=resp_h,
                    resp_p=resp_p or 88,
                    rec=rec,
                    evidence={
                        "request_type": req_type,
                        "service": service,
                        "cipher": cipher,
                        "distinct_spns_60s": len(spns),
                    },
                )
        return None

    def _handle_rdp(self, rec: Mapping[str, Any], orig_h: str, resp_h: str, resp_p: int, ts: float) -> str | None:
        cookie = str(rec.get("cookie") or "").strip().lower()
        uid = str(rec.get("uid") or f"{ts}")
        hits = self._window_add(f"zeek:win:rdp:{orig_h}:{resp_h}", f"{uid}|{cookie}", ts)
        distinct_users = {m.split("|", 1)[1] for m in hits if "|" in m and m.split("|", 1)[1]}
        if len(hits) >= 4 or len(distinct_users) >= 3:
            return self._emit_alert(
                proto_log="rdp",
                soc_label="Brute_Force",
                behavior="rdp_brute_force",
                mitre_id="T1110",
                confidence=0.92,
                orig_h=orig_h,
                resp_h=resp_h,
                resp_p=resp_p or 3389,
                rec=rec,
                evidence={
                    "rdp_attempts_60s": len(hits),
                    "distinct_cookies": len(distinct_users),
                    "sample_cookie": cookie[:64],
                },
            )
        return None

    def _handle_arp(self, rec: Mapping[str, Any], ts: float) -> str | None:
        event_type = str(rec.get("event_type") or "").lower()
        spa = str(rec.get("spa") or "0.0.0.0")
        sha = str(rec.get("sha") or rec.get("mac_src") or "").lower()
        tpa = str(rec.get("tpa") or "0.0.0.0")
        explanation = str(rec.get("explanation") or "")

        if event_type == "bad_arp":
            return self._emit_alert(
                proto_log="arp",
                soc_label="ARP_Spoofing_MITM",
                behavior="arp_spoofing_mitm",
                mitre_id="T1557.002",
                confidence=0.96,
                orig_h=spa,
                resp_h=tpa,
                resp_p=0,
                rec=rec,
                evidence={"event_type": "bad_arp", "spa": spa, "sha": sha, "explanation": explanation},
                dedup_target=sha or spa,
            )

        if not spa or not sha or spa == "0.0.0.0":
            return None

        ip_mac_key = f"zeek:arp:ip_mac:{spa}"
        prev_mac = self.correlator.redis.get(ip_mac_key)
        self.correlator.redis.set(ip_mac_key, sha, ex=300)
        if prev_mac and str(prev_mac).lower() != sha:
            return self._emit_alert(
                proto_log="arp",
                soc_label="ARP_Spoofing_MITM",
                behavior="arp_spoofing_mitm",
                mitre_id="T1557.002",
                confidence=0.96,
                orig_h=spa,
                resp_h=tpa,
                resp_p=0,
                rec=rec,
                evidence={"event_type": "mac_conflict", "spa": spa, "old_mac": prev_mac, "new_mac": sha},
                dedup_target=spa,
            )

        mac_ips = self._window_add(f"zeek:arp:mac_ips:{sha}", spa, ts, ttl=120)
        if len(set(mac_ips)) >= 5:
            return self._emit_alert(
                proto_log="arp",
                soc_label="ARP_Spoofing_MITM",
                behavior="arp_spoofing_mitm",
                mitre_id="T1557.002",
                confidence=0.93,
                orig_h=spa,
                resp_h=tpa,
                resp_p=0,
                rec=rec,
                evidence={"event_type": "multi_ip_arp_claim", "sha": sha, "claimed_ips": sorted(set(mac_ips))[:10]},
                dedup_target=sha,
            )
        return None

    def process_one(self, rec: Mapping[str, Any]) -> str | None:
        proto_log = str(rec.get("_proto_log") or "").strip().lower()
        if not proto_log:
            if "event_type" in rec and "spa" in rec:
                proto_log = "arp"
            elif "auth_success" in rec or "auth_attempts" in rec:
                proto_log = "ssh"
            elif "share_type" in rec:
                proto_log = "smb_mapping"
            elif "action" in rec and "name" in rec:
                proto_log = "smb_files"
            elif "request_type" in rec or "cipher" in rec:
                proto_log = "kerberos"
            elif "cookie" in rec:
                proto_log = "rdp"

        ts = safe_float(rec.get("ts"), time.time(), non_negative=False)
        if proto_log == "arp":
            return self._handle_arp(rec, ts)

        orig_h = str(rec.get("id.orig_h") or rec.get("src_ip") or "0.0.0.0")
        resp_h = str(rec.get("id.resp_h") or rec.get("dst_ip") or "0.0.0.0")
        resp_p = safe_int(rec.get("id.resp_p") or rec.get("dst_port"), 0)

        if proto_log == "ssh":
            return self._handle_ssh(rec, orig_h, resp_h, resp_p, ts)
        if proto_log == "smb_mapping":
            return self._handle_smb_mapping(rec, orig_h, resp_h, resp_p, ts)
        if proto_log == "smb_files":
            return self._handle_smb_files(rec, orig_h, resp_h, resp_p, ts)
        if proto_log == "kerberos":
            return self._handle_kerberos(rec, orig_h, resp_h, resp_p, ts)
        if proto_log == "rdp":
            return self._handle_rdp(rec, orig_h, resp_h, resp_p, ts)
        return None

    def run_batch(self, count: int = 32, block_ms: int = 500) -> int:
        messages = self.bus.read_group(
            STREAM_ZEEK_PROTO, CONSUMER_GROUP, self.consumer_name, count=count, block_ms=block_ms
        )
        if not messages:
            return 0
        ack_ids: list[str] = []
        for msg_id, payload in messages:
            try:
                self.process_one(payload)
            finally:
                ack_ids.append(msg_id)
        self.bus.ack(STREAM_ZEEK_PROTO, CONSUMER_GROUP, *ack_ids)
        return len(messages)

    def run_forever(self, stop_event: threading.Event | None = None) -> None:
        stop = stop_event or threading.Event()
        while not stop.is_set():
            try:
                self.run_batch(count=32, block_ms=500)
            except Exception as exc:
                print(f"[proto_worker error] {exc!r}")
                stop.wait(1.0)
