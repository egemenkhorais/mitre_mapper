"""
services/pcap_analyzer.py
=========================
Memory-safe streaming PCAP / PCAPNG analyzer and On-Demand AI summary runner
for low-cost container deployments (2 GiB RAM, zero Redis dependency for uploads).
"""

from __future__ import annotations

import html
import json
import os
import re
import shutil
import subprocess
import threading
import time
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import unquote_plus

import joblib
import numpy as np
import pandas as pd
from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP
from scapy.packet import Raw
from scapy.utils import PcapNgReader, PcapReader

BASE_DIR = Path(__file__).resolve().parent.parent

from core.correlation_engine import correlate
from core.layer2_runtime import Layer2PayloadClassifier, _heuristic_payload_check
from core.netflowautomationtest import (
    create_flow,
    detect_l7_protocol,
    finalize_flow,
    get_transport_info,
    make_forward_key,
    make_reverse_key,
    update_directional_statistics,
    update_dns_statistics,
    update_ftp_statistics,
    update_icmp_statistics,
    update_length_statistics,
    update_retransmission_statistics,
    update_tcp_statistics,
    validate_feature_schema,
)
from core.prompt_safety import UNTRUSTED_NOTICE, detect_prompt_injection, wrap_untrusted
from core.zeek_features import extract_dns_vector, fast_predict_proba
from services.llm_client import LLMConfig, chat_completion
from services.security_guards import PCAPNG_MAGIC, safe_unlink_temp_pcap

NFV2_MODEL_PATH = BASE_DIR / "artifacts" / "xgb_nfv2_model.joblib"
NFV2_ENCODER_PATH = BASE_DIR / "artifacts" / "label_encoder.joblib"
NFV2_FEATURES_PATH = BASE_DIR / "artifacts" / "feature_names.joblib"
HTTP_L2_MODEL_PATH = BASE_DIR / "models" / "http_zeek_tfidf_v2.joblib"
HTTP_L2_FALLBACK_PATH = BASE_DIR / "models" / "payload_attack_classifier_v2.joblib"
DNS_MODEL_PATH = BASE_DIR / "models" / "dns_zeek_detector_v2.joblib"

_HTTP_REQ_RE = re.compile(
    rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(.+?)\s+HTTP/1\.[01]",
    re.IGNORECASE,
)
_SSH_BANNER_RE = re.compile(rb"^SSH-\d+\.\d+-")
_MAX_STREAM_PACKETS = 50_000
_MAX_UNIQUE_FLOWS = 5_000

_MITRE_TECH_MAP: dict[str, dict[str, str]] = {
    "sql_injection": {"id": "T1190", "name": "Exploit Public-Facing Application (SQLi)", "tactic": "Initial Access"},
    "xss": {"id": "T1190", "name": "Exploit Public-Facing Application (XSS)", "tactic": "Initial Access"},
    "path_traversal": {"id": "T1190", "name": "Exploit Public-Facing Application (Path Traversal)", "tactic": "Initial Access"},
    "command_injection": {"id": "T1059", "name": "Command & Scripting Interpreter (RCE)", "tactic": "Execution"},
    "xxe": {"id": "T1190", "name": "Exploit Public-Facing Application (XXE)", "tactic": "Initial Access"},
    "deserialization": {"id": "T1190", "name": "Exploit Public-Facing Application (Deserialization)", "tactic": "Initial Access"},
    "webshell_c2": {"id": "T1505.003", "name": "Server Software Component: Web Shell", "tactic": "Persistence"},
    "malicious_file_upload": {"id": "T1190", "name": "Exploit Public-Facing Application (Upload)", "tactic": "Initial Access"},
    "api_graphql_abuse": {"id": "T1190", "name": "Exploit Public-Facing Application (API/GraphQL)", "tactic": "Initial Access"},
    "ssrf": {"id": "T1190", "name": "Exploit Public-Facing Application (SSRF)", "tactic": "Initial Access"},
    "ssti_rce": {"id": "T1190", "name": "Exploit Public-Facing Application (SSTI RCE)", "tactic": "Initial Access"},
    "jndi_exploit": {"id": "T1190", "name": "Exploit Public-Facing Application (Log4Shell)", "tactic": "Initial Access"},
    "web_attack": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "Exploitation": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "Reconnaissance": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
    "scanning": {"id": "T1046", "name": "Network Service Discovery", "tactic": "Discovery"},
    "multi_port_service_scan": {"id": "T1046", "name": "Network Service Discovery (Port Scan)", "tactic": "Discovery"},
    "DDoS": {"id": "T1498", "name": "Network Denial of Service", "tactic": "Impact"},
    "DoS": {"id": "T1499", "name": "Endpoint Denial of Service", "tactic": "Impact"},
    "http_request_flood": {"id": "T1499", "name": "Endpoint Denial of Service (HTTP Flood)", "tactic": "Impact"},
    "Brute Force": {"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
    "password": {"id": "T1110", "name": "Brute Force (Password Attack)", "tactic": "Credential Access"},
    "http_credential_brute_force": {"id": "T1110.001", "name": "Brute Force: Password Guessing", "tactic": "Credential Access"},
    "Exfiltration": {"id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
    "asymmetric_data_exfiltration": {"id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
    "DGA_Botnet": {"id": "T1568.002", "name": "Dynamic Resolution: Domain Generation Algorithms", "tactic": "Command and Control"},
    "DNS_Tunneling_Exfil": {"id": "T1048.003", "name": "Exfiltration Over Unencrypted Non-C2 Protocol (DNS)", "tactic": "Exfiltration"},
    "bot": {"id": "T1071", "name": "Application Layer Protocol (C2)", "tactic": "Command and Control"},
    "injection": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    "xss_sqli": {"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
}


class _ModelRegistry:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.xgb_model: Any = None
        self.label_encoder: Any = None
        self.feature_names: list[str] = []
        self.l2_classifier: Layer2PayloadClassifier | None = None
        self.dns_model: Any = None
        self.dns_encoder: Any = None

    def ensure_loaded(self) -> None:
        with self.lock:
            if self.xgb_model is None and NFV2_MODEL_PATH.is_file():
                self.xgb_model = joblib.load(NFV2_MODEL_PATH)
                try:
                    self.xgb_model.set_params(n_jobs=1)
                    self.xgb_model.get_booster().set_param({"nthread": 1})
                except Exception:
                    pass
            if self.label_encoder is None and NFV2_ENCODER_PATH.is_file():
                self.label_encoder = joblib.load(NFV2_ENCODER_PATH)
            if not self.feature_names and NFV2_FEATURES_PATH.is_file():
                self.feature_names = list(joblib.load(NFV2_FEATURES_PATH))
            if self.l2_classifier is None:
                m_path = HTTP_L2_MODEL_PATH if HTTP_L2_MODEL_PATH.is_file() else HTTP_L2_FALLBACK_PATH
                if m_path.is_file():
                    self.l2_classifier = Layer2PayloadClassifier(model_path=m_path, confidence_threshold=0.75)
            if self.dns_model is None and DNS_MODEL_PATH.is_file():
                art = joblib.load(DNS_MODEL_PATH)
                self.dns_model = art["model"]
                self.dns_encoder = art["label_encoder"]


REGISTRY = _ModelRegistry()


def _parse_http_bytes(raw: bytes) -> dict[str, Any] | None:
    if not raw:
        return None
    m = _HTTP_REQ_RE.match(raw)
    if not m:
        return None
    method = m.group(1).decode("ascii", errors="replace").upper()
    uri = m.group(2).decode("utf-8", errors="replace")
    path, _, query = uri.partition("?")
    head_part, _, body_bytes = raw.partition(b"\r\n\r\n")
    headers: dict[str, str] = {}
    for line in head_part.split(b"\r\n")[1:25]:
        if b":" in line:
            k, v = line.split(b":", 1)
            headers[k.decode("latin-1", errors="ignore").strip().lower()] = v.decode(
                "utf-8", errors="replace"
            ).strip()
    body = body_bytes[:2048].decode("utf-8", errors="replace") if body_bytes else ""
    return {
        "method": method,
        "uri": uri,
        "path": path or "/",
        "query": query,
        "headers": headers,
        "body": body,
        "raw_preview": raw[:1200].decode("utf-8", errors="replace"),
    }


def _extract_tshark_http_by_port(pcap_path: Path) -> dict[int, dict[str, Any]]:
    """Optional safe subprocess tshark extraction (`shell=False`) for reassembled HTTP."""
    tshark_bin = shutil.which("tshark")
    if not tshark_bin:
        return {}
    cmd = [
        tshark_bin, "-n", "-r", str(pcap_path),
        "-Y", "http.request", "-T", "fields",
        "-e", "tcp.srcport", "-e", "http.request.method",
        "-e", "http.request.uri", "-e", "http.host",
        "-e", "http.user_agent", "-c", "100",
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
    except Exception:
        return {}
    if proc.returncode != 0 or not proc.stdout.strip():
        return {}
    out: dict[int, dict[str, Any]] = {}
    for line in proc.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) < 3:
            continue
        try:
            sport = int(cols[0])
        except ValueError:
            continue
        uri = cols[2] or "/"
        path, _, query = uri.partition("?")
        out.setdefault(sport, {
            "method": (cols[1] or "GET").upper(),
            "uri": uri,
            "path": path or "/",
            "query": query,
            "headers": {"user-agent": cols[4] if len(cols) > 4 else ""},
            "body": "",
            "raw_preview": f"{cols[1]} {uri}",
        })
    return out


def _open_streaming_reader(pcap_path: Path):
    with pcap_path.open("rb") as fp:
        magic = fp.read(4)
    return PcapNgReader(str(pcap_path)) if magic == PCAPNG_MAGIC else PcapReader(str(pcap_path))


def _resolve_mitre(label: str, l2_label: str | None, behavioral: list[dict[str, Any]], dns_label: str | None) -> dict[str, str]:
    if l2_label and l2_label in _MITRE_TECH_MAP:
        return dict(_MITRE_TECH_MAP[l2_label])
    if dns_label and dns_label in _MITRE_TECH_MAP:
        return dict(_MITRE_TECH_MAP[dns_label])
    if behavioral:
        bname = str(behavioral[0].get("behavior") or "")
        if bname in _MITRE_TECH_MAP:
            return dict(_MITRE_TECH_MAP[bname])
    return dict(_MITRE_TECH_MAP.get(label, {"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"}))


def _detect_local_pcap_behaviors(flow_metas: list[dict[str, Any]]) -> list[list[dict[str, Any]]]:
    """Run stateless per-PCAP multi-flow behavioral rules isolated from global state."""
    ports_by_src_dst: dict[tuple[str, str], set[int]] = defaultdict(set)
    http_hits_by_src_path: dict[tuple[str, str], int] = defaultdict(int)
    ssh_hits_by_src: dict[str, int] = defaultdict(int)

    for m in flow_metas:
        ports_by_src_dst[(m["src_ip"], m["dst_ip"])].add(m["dst_port"])
        http = m.get("http")
        if isinstance(http, dict):
            http_hits_by_src_path[(m["src_ip"], str(http.get("path") or "/"))] += 1
        if m["dst_port"] == 22 or m.get("ssh_detected"):
            ssh_hits_by_src[m["src_ip"]] += 1

    out: list[list[dict[str, Any]]] = []
    for m in flow_metas:
        b: list[dict[str, Any]] = []
        unique_ports = ports_by_src_dst[(m["src_ip"], m["dst_ip"])]
        if len(unique_ports) >= 5:
            b.append({
                "behavior": "multi_port_service_scan",
                "score": 35,
                "confidence": 0.93,
                "mitre": "T1046",
                "evidence": {"target_ip": m["dst_ip"], "unique_dst_ports": len(unique_ports), "scanned_ports": sorted(unique_ports)[:15]},
            })
        http = m.get("http")
        if isinstance(http, dict):
            path_low = str(http.get("path") or "/").lower()
            hits = http_hits_by_src_path[(m["src_ip"], str(http.get("path") or "/"))]
            if any(tok in path_low for tok in ("/login", "/signin", "/auth")) and hits >= 3:
                b.append({
                    "behavior": "http_credential_brute_force",
                    "score": 40,
                    "confidence": 0.94,
                    "mitre": "T1110.001",
                    "evidence": {"endpoint": http.get("path"), "attempt_count": hits},
                })
            elif hits >= 10:
                b.append({
                    "behavior": "http_request_flood",
                    "score": 35,
                    "confidence": 0.90,
                    "mitre": "T1499",
                    "evidence": {"endpoint": http.get("path"), "burst_request_count": hits},
                })
        if ssh_hits_by_src[m["src_ip"]] >= 4 and m["dst_port"] == 22:
            b.append({
                "behavior": "http_credential_brute_force",
                "score": 38,
                "confidence": 0.91,
                "mitre": "T1110.001",
                "evidence": {"endpoint": "ssh:22", "attempt_count": ssh_hits_by_src[m["src_ip"]]},
            })
        if m["in_bytes"] >= 250_000 and (m["in_bytes"] / max(m["out_bytes"], 1)) >= 15.0:
            b.append({
                "behavior": "asymmetric_data_exfiltration",
                "score": 40,
                "confidence": 0.91,
                "mitre": "T1041",
                "evidence": {"orig_bytes": m["in_bytes"], "resp_bytes": m["out_bytes"]},
            })
        out.append(b)
    return out


def analyze_pcap_file(
    pcap_path: Path | str,
    timeout_seconds: float | None = None,
    cleanup: bool = True,
) -> dict[str, Any]:
    """
    Stream-parse PCAP/PCAPNG file, run Layer 1 + Layer 2 + DNS + behavioral + MITRE
    mapping in memory with zero Redis dependency and zero automatic LLM calls.
    """
    started = time.perf_counter()
    path_obj = Path(pcap_path)
    try:
        t_limit = float(timeout_seconds if timeout_seconds is not None else os.getenv("PCAP_PROCESS_TIMEOUT_SECONDS", "60"))
    except ValueError:
        t_limit = 60.0
    deadline = started + max(1.0, t_limit)

    try:
        REGISTRY.ensure_loaded()
        flows: dict[tuple[str, str, int, int, int], dict[str, Any]] = {}
        flow_http: dict[tuple[str, str, int, int, int], dict[str, Any]] = {}
        flow_dns: dict[tuple[str, str, int, int, int], str] = {}
        flow_ssh: set[tuple[str, str, int, int, int]] = set()
        packet_count = 0
        flows_truncated = False

        with _open_streaming_reader(path_obj) as reader:
            for pkt in reader:
                packet_count += 1
                if packet_count % 256 == 0 and time.perf_counter() > deadline:
                    raise TimeoutError(f"PCAP processing exceeded timeout ({t_limit}s).")
                if packet_count > _MAX_STREAM_PACKETS:
                    break
                if IP not in pkt:
                    continue

                src_ip = str(pkt[IP].src)
                dst_ip = str(pkt[IP].dst)
                sport, dport, proto = get_transport_info(pkt)
                fwd_key = make_forward_key(src_ip, dst_ip, sport, dport, proto)
                rev_key = make_reverse_key(src_ip, dst_ip, sport, dport, proto)

                if fwd_key in flows:
                    fkey, direction = fwd_key, "in"
                elif rev_key in flows:
                    fkey, direction = rev_key, "out"
                else:
                    if len(flows) >= _MAX_UNIQUE_FLOWS:
                        flows_truncated = True
                        continue
                    fkey, direction = fwd_key, "in"
                    flows[fkey] = create_flow(src_ip, dst_ip, sport, dport, proto, float(pkt.time))

                flow = flows[fkey]
                update_directional_statistics(flow, pkt, direction)
                update_length_statistics(flow, pkt)
                update_tcp_statistics(flow, pkt, direction)
                update_retransmission_statistics(flow, pkt, direction)
                update_dns_statistics(flow, pkt)
                update_icmp_statistics(flow, pkt)
                update_ftp_statistics(flow, pkt)

                detected_l7 = detect_l7_protocol(pkt, sport, dport)
                if flow["L7_PROTO"] == 0 and detected_l7 != 0:
                    flow["L7_PROTO"] = detected_l7

                if TCP in pkt and Raw in pkt and fkey not in flow_http:
                    raw_load = bytes(pkt[Raw].load)
                    parsed_http = _parse_http_bytes(raw_load)
                    if parsed_http:
                        flow_http[fkey] = parsed_http
                    elif _SSH_BANNER_RE.match(raw_load):
                        flow_ssh.add(fkey)

                if DNS in pkt and fkey not in flow_dns:
                    try:
                        if pkt[DNS].qdcount and pkt[DNS].qd is not None:
                            qname = pkt[DNS].qd.qname
                            if isinstance(qname, bytes):
                                qname = qname.decode("utf-8", errors="ignore")
                            flow_dns[fkey] = str(qname).rstrip(".").lower()
                    except Exception:
                        pass

        # Enrich HTTP via safe shell=False tshark if HTTP ports lacked inline Raw matches
        if not flow_http and any(k[3] in (80, 8080, 8000, 8765) for k in flows):
            tshark_http = _extract_tshark_http_by_port(path_obj)
            if tshark_http:
                for k in flows:
                    if k[2] in tshark_http and k not in flow_http:
                        flow_http[k] = tshark_http[k[2]]

        if not flows:
            return {
                "analysis_id": f"pcap_{uuid.uuid4().hex[:10]}",
                "source": "pcap_upload",
                "stats": {
                    "total_packets": packet_count,
                    "total_flows": 0,
                    "anomalous_flows": 0,
                    "benign_flows": 0,
                    "flows_truncated": False,
                    "processing_ms": round((time.perf_counter() - started) * 1000.0, 2),
                    "tactics_detected": [],
                    "techniques_detected": [],
                },
                "flows": [],
                "matrix": {},
                "llm_enabled": LLMConfig.from_env().enabled,
                "max_ai_flows": LLMConfig.from_env().max_flows_per_pcap,
            }

        flow_keys = list(flows.keys())
        flow_rows = [finalize_flow(flows[k]) for k in flow_keys]
        df = pd.DataFrame(flow_rows)
        if REGISTRY.feature_names:
            df = validate_feature_schema(df, REGISTRY.feature_names)
        df = df.apply(pd.to_numeric, errors="coerce").replace([np.inf, -np.inf], np.nan).fillna(0.0)
        f32_lim = np.finfo(np.float32).max / 10.0
        X_mat = df.clip(lower=-f32_lim, upper=f32_lim).astype(np.float32).to_numpy()

        # Vectorized Layer 1 batch inference
        l1_labels = ["Benign"] * len(flow_keys)
        l1_confs = [0.5] * len(flow_keys)
        if REGISTRY.xgb_model is not None and REGISTRY.label_encoder is not None:
            prob_mat = fast_predict_proba(REGISTRY.xgb_model, X_mat)
            cls_names = [str(c) for c in REGISTRY.label_encoder.classes_]
            best_idx = np.argmax(prob_mat, axis=1)
            for i in range(len(flow_keys)):
                idx = int(best_idx[i])
                l1_labels[i] = cls_names[idx] if idx < len(cls_names) else "Benign"
                l1_confs[i] = float(prob_mat[i, idx])

        # Vectorized Layer 2 HTTP batch inference (with deterministic heuristic fallback)
        http_keys = [k for k in flow_keys if k in flow_http]
        l2_by_key: dict[tuple[str, str, int, int, int], dict[str, Any]] = {}
        if http_keys and REGISTRY.l2_classifier is not None:
            l2_items = [
                {
                    "method": flow_http[k].get("method"),
                    "path": flow_http[k].get("path"),
                    "query": flow_http[k].get("query") or None,
                    "body": flow_http[k].get("body") or None,
                    "headers": flow_http[k].get("headers") or None,
                }
                for k in http_keys
            ]
            l2_res_list = REGISTRY.l2_classifier.classify_http_batch(l2_items)
            for k, res in zip(http_keys, l2_res_list):
                l2_by_key[k] = res.to_dict()
        elif http_keys:
            for k in http_keys:
                h = flow_http[k]
                hdrs = h.get("headers") or {}
                raw_txt = " ".join(
                    part for part in (
                        str(h.get("method") or ""),
                        str(h.get("path") or ""),
                        str(h.get("query") or ""),
                        str(h.get("body") or ""),
                        str(hdrs.get("user-agent") or "") if isinstance(hdrs, Mapping) else "",
                    )
                    if part
                )
                norm_txt = " ".join(unquote_plus(html.unescape(raw_txt.replace("\x00", " "))).split())[:16384]
                h_lbl, h_conf, _ = _heuristic_payload_check(norm_txt)
                if h_lbl:
                    l2_by_key[k] = {
                        "status": "classified",
                        "label": h_lbl,
                        "confidence": h_conf,
                        "score": int(round(h_conf * 40)),
                    }
                else:
                    l2_by_key[k] = {"status": "classified", "label": "benign", "confidence": 0.90, "score": 0}

        # Vectorized DNS inference
        dns_keys = [k for k in flow_keys if k in flow_dns and flow_dns[k]]
        dns_by_key: dict[tuple[str, str, int, int, int], dict[str, Any]] = {}
        if dns_keys and REGISTRY.dns_model is not None and REGISTRY.dns_encoder is not None:
            dns_vecs = np.asarray(
                [extract_dns_vector(flow_dns[k], "A", "NOERROR", 0.0) for k in dns_keys],
                dtype=np.float32,
            )
            dns_probs = fast_predict_proba(REGISTRY.dns_model, dns_vecs)
            dns_cls = [str(c) for c in REGISTRY.dns_encoder.classes_]
            for row_i, k in enumerate(dns_keys):
                bi = int(np.argmax(dns_probs[row_i]))
                dns_by_key[k] = {
                    "query": flow_dns[k],
                    "label": dns_cls[bi],
                    "confidence": round(float(dns_probs[row_i, bi]), 4),
                }

        metas = [
            {
                "src_ip": k[0],
                "dst_ip": k[1],
                "src_port": k[2],
                "dst_port": k[3],
                "proto": k[4],
                "in_bytes": int(flows[k]["IN_BYTES"]),
                "out_bytes": int(flows[k]["OUT_BYTES"]),
                "in_pkts": int(flows[k]["IN_PKTS"]),
                "out_pkts": int(flows[k]["OUT_PKTS"]),
                "http": flow_http.get(k),
                "ssh_detected": k in flow_ssh,
            }
            for k in flow_keys
        ]
        all_behaviors = _detect_local_pcap_behaviors(metas)

        analyzed_flows: list[dict[str, Any]] = []
        matrix: dict[str, list[dict[str, str]]] = defaultdict(list)
        seen_matrix_tech: dict[str, set[str]] = defaultdict(set)
        tactics_set: set[str] = set()
        techniques_set: set[str] = set()
        anomalous_count = 0

        for i, k in enumerate(flow_keys):
            l1_lbl, l1_conf = l1_labels[i], l1_confs[i]
            l2 = l2_by_key.get(k)
            dns_info = dns_by_key.get(k)
            beh = all_behaviors[i]

            l2_attack_lbl = None
            payload_res = None
            if isinstance(l2, dict) and l2.get("status") == "classified" and l2.get("label") not in (None, "benign", "normal"):
                l2_attack_lbl = str(l2["label"])
                payload_res = {"status": "analyzed", "score": int(l2.get("score") or 35), "findings": [l2_attack_lbl]}
            elif isinstance(dns_info, dict) and dns_info.get("label") in ("DGA_Botnet", "DNS_Tunneling_Exfil") and float(dns_info.get("confidence") or 0) >= 0.78:
                payload_res = {"status": "analyzed", "score": 38, "findings": [dns_info["label"]]}

            corr = correlate({"label": l1_lbl, "confidence": l1_conf}, payload_result=payload_res, behavioral_findings=beh)
            is_anom = bool(
                l2_attack_lbl
                or beh
                or (payload_res is not None)
                or (l1_lbl != "Benign" and l1_conf >= 0.70 and not (flow_http.get(k) and isinstance(l2, dict) and l2.get("label") == "benign"))
            )
            if is_anom:
                anomalous_count += 1
                final_lbl = l2_attack_lbl or (dns_info["label"] if payload_res and dns_info else None) or (
                    beh[0]["behavior"] if beh else l1_lbl
                )
                decision = "ALERT" if int(corr.get("risk_score") or 0) >= 65 or l2_attack_lbl or beh else "REVIEW"
                mitre = _resolve_mitre(l1_lbl, l2_attack_lbl, beh, dns_info.get("label") if dns_info else None)
                tactics_set.add(mitre["tactic"])
                techniques_set.add(mitre["id"])
                if mitre["id"] not in seen_matrix_tech[mitre["tactic"]]:
                    seen_matrix_tech[mitre["tactic"]].add(mitre["id"])
                    matrix[mitre["tactic"]].append({"id": mitre["id"], "name": mitre["name"]})
            else:
                final_lbl = "Benign"
                decision = "BENIGN"
                mitre = {"id": "-", "name": "Routine Traffic", "tactic": "Benign"}

            analyzed_flows.append({
                "flow_id": f"flow_{i + 1}",
                "src_ip": k[0],
                "dst_ip": k[1],
                "src_port": k[2],
                "dst_port": k[3],
                "protocol": {6: "TCP", 17: "UDP", 1: "ICMP"}.get(k[4], str(k[4])),
                "packets": metas[i]["in_pkts"] + metas[i]["out_pkts"],
                "bytes": metas[i]["in_bytes"] + metas[i]["out_bytes"],
                "decision": decision,
                "label": final_lbl,
                "layer1_label": l1_lbl,
                "layer1_confidence": round(l1_conf, 4),
                "risk_score": int(corr.get("risk_score") or (10 if decision == "BENIGN" else 65)),
                "severity": str(corr.get("severity") or ("low" if decision == "BENIGN" else "high")),
                "mitre": mitre,
                "http_evidence": flow_http.get(k),
                "dns_evidence": dns_info,
                "behavioral_findings": beh,
            })

        analyzed_flows.sort(key=lambda item: (item["decision"] != "BENIGN", item["risk_score"], item["packets"]), reverse=True)
        cfg = LLMConfig.from_env()
        return {
            "analysis_id": f"pcap_{uuid.uuid4().hex[:10]}",
            "source": "pcap_upload",
            "stats": {
                "total_packets": packet_count,
                "total_flows": len(flow_keys),
                "anomalous_flows": anomalous_count,
                "benign_flows": len(flow_keys) - anomalous_count,
                "flows_truncated": flows_truncated,
                "processing_ms": round((time.perf_counter() - started) * 1000.0, 2),
                "tactics_detected": sorted(tactics_set),
                "techniques_detected": sorted(techniques_set),
            },
            "flows": analyzed_flows[:100],
            "matrix": dict(matrix),
            "llm_enabled": cfg.enabled,
            "max_ai_flows": cfg.max_flows_per_pcap,
        }
    finally:
        if cleanup:
            safe_unlink_temp_pcap(path_obj)


def _clamp_risk_score(val: Any) -> int:
    try:
        return max(0, min(100, int(float(val or 0))))
    except (TypeError, ValueError):
        return 0


def run_on_demand_ai_analysis(flows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """
    On-demand LLM triage over at most LLM_MAX_FLOWS_PER_PCAP highest-risk flows,
    bounded by LLM_MAX_TOKENS with graceful degradation when disabled/unavailable.
    """
    cfg = LLMConfig.from_env()
    ranked = sorted(
        [dict(f) for f in flows if str(f.get("decision") or "").upper() != "BENIGN"],
        key=lambda x: _clamp_risk_score(x.get("risk_score")),
        reverse=True,
    )
    selected = ranked[: cfg.max_flows_per_pcap] or [dict(f) for f in flows[: cfg.max_flows_per_pcap]]

    compact_flows = []
    for f in selected:
        http_ev = f.get("http_evidence") if isinstance(f.get("http_evidence"), Mapping) else {}
        dns_ev = f.get("dns_evidence") if isinstance(f.get("dns_evidence"), Mapping) else {}
        mitre_ev = f.get("mitre") if isinstance(f.get("mitre"), Mapping) else {}
        beh_raw = f.get("behavioral_findings") if isinstance(f.get("behavioral_findings"), list) else []
        compact_flows.append({
            "flow_id": str(f.get("flow_id") or "")[:32],
            "src": f"{str(f.get('src_ip') or '')[:45]}:{str(f.get('src_port') or '')[:8]}",
            "dst": f"{str(f.get('dst_ip') or '')[:45]}:{str(f.get('dst_port') or '')[:8]}",
            "proto": str(f.get("protocol") or "")[:12],
            "label": str(f.get("label") or "")[:64],
            "risk_score": _clamp_risk_score(f.get("risk_score")),
            "mitre": str(mitre_ev.get("id") or "")[:24],
            "http": str(http_ev.get("uri") or "")[:160] if http_ev else None,
            "dns": str(dns_ev.get("query") or "")[:120] if dns_ev else None,
            "behaviors": [
                str(b.get("behavior") or "")[:48]
                for b in beh_raw[:5]
                if isinstance(b, Mapping) and b.get("behavior")
            ],
        })

    pi_hits = detect_prompt_injection(compact_flows)
    pi_detected = bool(pi_hits)
    pi_warning = (
        ["GÜVENLİK UYARISI: PCAP akış kanıtı içinde prompt-injection girişimi tespit edildi; yüksek öncelikli saldırı göstergesi olarak değerlendirin."]
        if pi_detected
        else []
    )

    if not cfg.enabled:
        return {
            "status": "disabled",
            "analyzed_flow_count": len(selected),
            "prompt_injection_detected": pi_detected,
            "executive_summary": "LLM katmanı kapalı (LLM_ENABLED=false); yalnızca deterministik ML + MITRE sonuçları gösteriliyor.",
            "flow_assessments": [],
            "recommended_actions": (pi_warning + ["Şüpheli kaynak IP'leri inceleyin ve ilgili MITRE tekniklerine göre WAF/firewall kuralları uygulayın."])[:5],
            "model": cfg.model,
            "provider": cfg.provider,
        }

    messages = [
        {
            "role": "system",
            "content": (
                "You are a Tier-2 SOC analyst triaging top PCAP findings concisely in Turkish.\n"
                + UNTRUSTED_NOTICE
                + '\nReturn ONLY JSON: {"executive_summary":"...","flow_assessments":[{"flow_id":"...","verdict":"Malicious|Suspicious|Benign","summary":"..."}],"recommended_actions":["..."]}'
            ),
        },
        {
            "role": "user",
            "content": "Analyze these top PCAP flows:\n" + wrap_untrusted({"flows": compact_flows}),
        },
    ]

    res = chat_completion(messages, max_tokens=cfg.max_tokens, json_mode=True, config=cfg)
    if res.get("status") != "ok":
        return {
            "status": "degraded",
            "reason": res.get("reason") or "llm_unavailable",
            "analyzed_flow_count": len(selected),
            "prompt_injection_detected": pi_detected,
            "executive_summary": f"AI analizi geçici olarak kullanılamıyor ({res.get('reason')}); ML + MITRE bulguları tam olarak geçerlidir.",
            "flow_assessments": [],
            "recommended_actions": (pi_warning + ["Yüksek risk skorlu akışlar için MITRE ATT&CK matrisindeki teknikleri önceliklendirin."])[:5],
            "model": cfg.model,
            "provider": cfg.provider,
        }

    raw_text = str(res.get("content") or "").strip()
    raw_text = re.sub(r"<think>.*?</think>", "", raw_text, flags=re.S | re.I).strip()
    parsed: dict[str, Any] = {}
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError:
        first, last = raw_text.find("{"), raw_text.rfind("}")
        if first != -1 and last > first:
            try:
                parsed = json.loads(raw_text[first : last + 1])
            except json.JSONDecodeError:
                parsed = {}

    model_actions = [str(a) for a in (parsed.get("recommended_actions") or [])[:5]]
    return {
        "status": "completed",
        "analyzed_flow_count": len(selected),
        "prompt_injection_detected": pi_detected,
        "executive_summary": str(parsed.get("executive_summary") or raw_text[:350] or "AI analizi tamamlandı."),
        "flow_assessments": list(parsed.get("flow_assessments") or [])[: cfg.max_flows_per_pcap],
        "recommended_actions": (pi_warning + model_actions)[:5],
        "model": res.get("model") or cfg.model,
        "provider": cfg.provider,
    }
