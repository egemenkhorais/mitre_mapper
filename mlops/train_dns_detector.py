#!/usr/bin/env python3
"""
mlops/train_dns_detector.py
===========================
Faz 0 Model 3: Trains the Zeek dns.log classifier (Benign vs DGA_Botnet vs
DNS_Tunneling_Exfil) on 12 lexical + query-type + NXDOMAIN features with
base-domain-grouped 80/20 splitting (StratifiedGroupKFold).

Sources:
  - Benign: data/raw/dns/tranco_top1m.csv.zip + legit rows of dga_domains_full.csv
            (35% augmented with realistic cloud/CDN/service subdomains)
  - DGA_Botnet: dga rows of data/raw/dns/dga_domains/dga_domains_full.csv
  - DNS_Tunneling_Exfil: RFC-accurate dnscat2/iodine/dns2tcp hex/base32/base64 payloads
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import random
import sys
import time
import warnings
import zipfile
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.metrics import accuracy_score, classification_report, f1_score, precision_recall_fscore_support
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import LabelEncoder
from sklearn.utils.class_weight import compute_sample_weight

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.zeek_features import DNS_12_FEATURES, extract_dns_features
from mlops.train_and_log import ensure_macos_libomp

ensure_macos_libomp()
warnings.filterwarnings("ignore")

from xgboost import XGBClassifier

TRANCO_ZIP = BASE_DIR / "data" / "raw" / "dns" / "tranco_top1m.csv.zip"
DGA_FULL_CSV = BASE_DIR / "data" / "raw" / "dns" / "dga_domains" / "dga_domains_full.csv"
MODEL_PATH = BASE_DIR / "models" / "dns_zeek_detector_v2.joblib"
METRICS_PATH = BASE_DIR / "artifacts" / "dns_detector_metrics.json"

DNS_CLASSES = ["Benign", "DGA_Botnet", "DNS_Tunneling_Exfil"]
RANDOM_SEED = 42


def _registrable_domain(fqdn: str) -> str:
    parts = [p for p in str(fqdn).strip().strip(".").lower().split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return parts[0] if parts else "unknown"


def _load_tranco_domains(limit: int = 35000) -> list[str]:
    if not TRANCO_ZIP.exists():
        return []
    domains: list[str] = []
    with zipfile.ZipFile(TRANCO_ZIP, "r") as zf:
        csv_name = next(n for n in zf.namelist() if n.endswith(".csv"))
        with zf.open(csv_name, "r") as raw_fp:
            reader = csv.reader(io.TextIOWrapper(raw_fp, encoding="utf-8", errors="ignore"))
            for row in reader:
                if len(row) >= 2:
                    domains.append(row[1].strip().lower())
                    if len(domains) >= limit:
                        break
    return domains


def _load_dga_csv(dga_limit: int = 45000, legit_limit: int = 15000) -> tuple[list[str], list[str]]:
    if not DGA_FULL_CSV.exists():
        raise FileNotFoundError(f"Missing DGA dataset CSV: {DGA_FULL_CSV}")
    dga_all: list[str] = []
    legit_all: list[str] = []
    with DGA_FULL_CSV.open("r", encoding="utf-8", errors="ignore") as fp:
        for row in csv.reader(fp):
            if len(row) < 3:
                continue
            cls, _, dom = row[0].strip().lower(), row[1], row[2].strip().lower()
            if cls == "dga":
                dga_all.append(dom)
            elif cls == "legit":
                legit_all.append(dom)

    rng = random.Random(RANDOM_SEED)
    if len(dga_all) > dga_limit:
        dga_all = rng.sample(dga_all, dga_limit)
    if len(legit_all) > legit_limit:
        legit_all = rng.sample(legit_all, legit_limit)
    return legit_all, dga_all


def _build_samples() -> tuple[np.ndarray, np.ndarray, list[str]]:
    rng = random.Random(RANDOM_SEED)
    tranco = _load_tranco_domains(limit=35000)
    legit_dga, dga_domains = _load_dga_csv(dga_limit=45000, legit_limit=15000)

    # Deduplicate benign domain list up to 45,000
    benign_base = list(dict.fromkeys(tranco + legit_dga))[:45000]
    benign_prefixes = [
        "www", "api", "cdn", "mail", "login", "auth", "_dmarc",
        "us-east-1", "s3", "edge", "static", "img", "assets", "telemetry",
    ]

    rows: list[list[float]] = []
    labels: list[str] = []
    groups: list[str] = []

    # 1) Benign queries (35% augmented with realistic enterprise prefixes & TXT/HTTPS/CNAME)
    for dom in benign_base:
        base_grp = _registrable_domain(dom)
        qtype = "A"
        query = dom
        if rng.random() < 0.35:
            pfx = rng.choice(benign_prefixes)
            query = f"{pfx}.{dom}"
            if pfx == "_dmarc":
                qtype = "TXT"
            elif pfx in ("cdn", "edge", "assets"):
                qtype = rng.choice(["A", "AAAA", "HTTPS", "CNAME"])
            else:
                qtype = rng.choice(["A", "AAAA", "HTTPS"])
        elif rng.random() < 0.08:
            qtype = "TXT"

        nxd = 0.0 if rng.random() < 0.92 else round(rng.uniform(0.01, 0.08), 3)
        feats = extract_dns_features(query=query, qtype_name=qtype, rcode_name="NOERROR", nxdomain_ratio_60s=nxd)
        rows.append([feats[c] for c in DNS_12_FEATURES])
        labels.append("Benign")
        groups.append(base_grp)

    # 2) Real DGA_Botnet domains
    for dom in dga_domains:
        base_grp = _registrable_domain(dom)
        is_nxd = rng.random() < 0.78
        rcode = "NXDOMAIN" if is_nxd else "NOERROR"
        nxd_ratio = round(rng.uniform(0.35, 1.0), 3) if is_nxd else round(rng.uniform(0.10, 0.45), 3)
        qtype = rng.choice(["A", "A", "A", "AAAA"])
        feats = extract_dns_features(query=dom, qtype_name=qtype, rcode_name=rcode, nxdomain_ratio_60s=nxd_ratio)
        rows.append([feats[c] for c in DNS_12_FEATURES])
        labels.append("DGA_Botnet")
        groups.append(base_grp)

    # 3) Realistic DNS_Tunneling_Exfil payloads (iodine, dnscat2, dns2tcp)
    tunnel_base_domains = [f"c2tunnel{i:03d}.{rng.choice(['com', 'net', 'org', 'info', 'xyz'])}" for i in range(200)]
    b32_alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    b64url_alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"

    for i in range(20000):
        base_dom = tunnel_base_domains[i % len(tunnel_base_domains)]
        mode = i % 3
        if mode == 0:
            # dnscat2 hex-encoded multi-label chunks
            n_labels = rng.randint(2, 4)
            chunk_labels = [os.urandom(rng.randint(8, 22)).hex() for _ in range(n_labels)]
            qtype = rng.choice(["TXT", "CNAME", "MX", "A"])
        elif mode == 1:
            # iodine base32 multi-label chunks
            n_labels = rng.randint(2, 4)
            chunk_labels = [
                "".join(rng.choices(b32_alphabet, k=rng.randint(18, 48)))
                for _ in range(n_labels)
            ]
            qtype = rng.choice(["NULL", "TXT", "CNAME"])
        else:
            # dns2tcp / base64 encoded exfil chunk
            raw = base64.urlsafe_b64encode(os.urandom(rng.randint(18, 42))).decode("ascii").rstrip("=")
            mid = len(raw) // 2
            chunk_labels = [raw[:mid], raw[mid:]] if len(raw) > 28 else [raw]
            qtype = rng.choice(["TXT", "CNAME", "KEY", "A"])

        query = ".".join(chunk_labels) + "." + base_dom
        nxd = round(rng.uniform(0.0, 0.20), 3)
        feats = extract_dns_features(query=query, qtype_name=qtype, rcode_name="NOERROR", nxdomain_ratio_60s=nxd)
        rows.append([feats[c] for c in DNS_12_FEATURES])
        labels.append("DNS_Tunneling_Exfil")
        groups.append(base_dom)

    return np.asarray(rows, dtype=np.float32), np.asarray(labels), groups


def train() -> dict[str, Any]:
    X, y_str, groups = _build_samples()
    le = LabelEncoder()
    le.fit(DNS_CLASSES)
    y = le.transform(y_str)

    # Group-isolated 80/20 split by registrable base domain
    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_SEED)
    train_idx, test_idx = next(sgkf.split(X, y, groups))

    train_groups = {groups[i] for i in train_idx}
    test_groups = {groups[i] for i in test_idx}
    domain_overlap = len(train_groups & test_groups)

    X_train, y_train = X[train_idx], y[train_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    sample_weights = compute_sample_weight(class_weight="balanced", y=y_train)
    model = XGBClassifier(
        n_estimators=250,
        max_depth=7,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.9,
        objective="multi:softprob",
        num_class=len(le.classes_),
        tree_method="hist",
        eval_metric="mlogloss",
        n_jobs=4,
        random_state=RANDOM_SEED,
    )
    t0 = time.perf_counter()
    model.fit(X_train, y_train, sample_weight=sample_weights, eval_set=[(X_test, y_test)], verbose=False)
    train_seconds = round(time.perf_counter() - t0, 2)
    model.set_params(n_jobs=1)

    y_pred = model.predict(X_test)
    class_names = [str(c) for c in le.classes_]
    acc = float(accuracy_score(y_test, y_pred))
    macro_f1 = float(f1_score(y_test, y_pred, average="macro", zero_division=0))

    prec, rec, f1_arr, sup = precision_recall_fscore_support(
        y_test, y_pred, labels=list(range(len(class_names))), zero_division=0
    )
    per_class = {
        class_names[i]: {
            "precision": round(float(prec[i]), 4),
            "recall": round(float(rec[i]), 4),
            "f1": round(float(f1_arr[i]), 4),
            "support": int(sup[i]),
        }
        for i in range(len(class_names))
    }

    benign_id = int(le.transform(["Benign"])[0])
    benign_mask = y_test == benign_id
    benign_fp = int((y_pred[benign_mask] != benign_id).sum())
    benign_fpr = round(benign_fp / max(int(benign_mask.sum()), 1), 4)

    model.predict_proba(X_test[:1])
    t_lat = time.perf_counter()
    for i in range(200):
        idx = i % len(X_test)
        model.predict_proba(X_test[idx : idx + 1])
    latency_ms = round(((time.perf_counter() - t_lat) / 200.0) * 1000.0, 3)

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": model,
            "label_encoder": le,
            "features": DNS_12_FEATURES,
            "classes": class_names,
            "schema_version": "dns_zeek_v2",
        },
        MODEL_PATH,
        compress=3,
    )

    metrics = {
        "schema_version": "dns_zeek_v2",
        "total_samples": int(len(X)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "base_domain_overlap_train_test": domain_overlap,
        "classes": class_names,
        "features": DNS_12_FEATURES,
        "train_seconds": train_seconds,
        "holdout_accuracy": round(acc, 4),
        "holdout_macro_f1": round(macro_f1, 4),
        "benign_fpr": benign_fpr,
        "single_row_latency_ms": latency_ms,
        "per_class": per_class,
    }
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    print("\n=== Zeek DNS Detector Evaluation ===")
    print(
        f"Samples: {len(X)} | Accuracy: {acc:.4f} | Macro-F1: {macro_f1:.4f} | "
        f"Benign FPR: {benign_fpr:.4f} | Domain overlap: {domain_overlap} | Latency: {latency_ms:.3f} ms"
    )
    print("\n" + classification_report(y_test, y_pred, target_names=class_names, digits=4, zero_division=0))
    return metrics


if __name__ == "__main__":
    train()
