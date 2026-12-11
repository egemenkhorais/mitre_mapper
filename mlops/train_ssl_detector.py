#!/usr/bin/env python3
"""
mlops/train_ssl_detector.py
===========================
Pillar 1 Model: Trains the Zeek ssl.log TLS/JA3/JA4/Cert classifier
(Benign, Malicious_TLS_C2, SelfSigned_Cert_Anomaly, Suspicious_SNI_DoH)
on 12 Zeek-native TLS features with base-domain-grouped 80/20 splitting.

Saves `models/ssl_zeek_detector_v2.joblib` and `artifacts/ssl_detector_metrics.json`.
"""

from __future__ import annotations

import csv
import io
import json
import random
import sys
import time
import warnings
import zipfile
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.metrics import accuracy_score, f1_score, precision_recall_fscore_support
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.preprocessing import LabelEncoder
from sklearn.utils.class_weight import compute_sample_weight

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.zeek_features import (
    KNOWN_DOH_HOSTS,
    KNOWN_MALICIOUS_JA3,
    KNOWN_MINING_DOMAINS,
    SSL_12_FEATURES,
    SSL_4_CLASSES,
    extract_ssl_vector,
)
from mlops.train_and_log import ensure_macos_libomp

ensure_macos_libomp()
warnings.filterwarnings("ignore")

from xgboost import XGBClassifier

TRANCO_ZIP = BASE_DIR / "data" / "raw" / "dns" / "tranco_top1m.csv.zip"
DGA_FULL_CSV = BASE_DIR / "data" / "raw" / "dns" / "dga_domains" / "dga_domains_full.csv"
LOCAL_BENIGN_SSL = BASE_DIR / "data" / "raw" / "local_benign" / "ssl.log"
MODEL_PATH = BASE_DIR / "models" / "ssl_zeek_detector_v2.joblib"
METRICS_PATH = BASE_DIR / "artifacts" / "ssl_detector_metrics.json"
RANDOM_SEED = 42

_BENIGN_JA3 = (
    "cd08e31494f9531f560d64c695473da9",
    "b32309a26951912be7dba376398abc3b",
    "e7d705a3286e19ea42f587b344ee6864",
    "773906b0efdefa24a7f2b8eb6985bf37",
    "3b5074b1b5d032e5620f69f9f700ff0d",
)


def _base_domain(fqdn: str) -> str:
    parts = [p for p in str(fqdn).strip().strip(".").lower().split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else (parts[0] if parts else "empty_sni")


def _load_tranco(limit: int = 8000) -> list[str]:
    if not TRANCO_ZIP.exists():
        return [
            "google.com", "github.com", "apple.com", "microsoft.com", "cloudflare.com",
            "amazonaws.com", "fastly.net", "akamai.net", "googleapis.com", "youtube.com",
        ] * 50
    out: list[str] = []
    with zipfile.ZipFile(TRANCO_ZIP, "r") as zf:
        name = next(n for n in zf.namelist() if n.endswith(".csv"))
        with zf.open(name, "r") as raw:
            for row in csv.reader(io.TextIOWrapper(raw, encoding="utf-8", errors="ignore")):
                if len(row) >= 2:
                    d = row[1].strip().lower()
                    if d and d not in KNOWN_DOH_HOSTS:
                        out.append(d)
                        if len(out) >= limit:
                            break
    return out


def _load_dga(limit: int = 4000) -> list[str]:
    if not DGA_FULL_CSV.exists():
        rng = random.Random(RANDOM_SEED)
        chars = "abcdefghijklmnopqrstuvwxyz0123456789"
        return [
            f"{''.join(rng.choice(chars) for _ in range(rng.randint(12, 22)))}.{rng.choice(['biz', 'ru', 'top', 'info'])}"
            for _ in range(limit)
        ]
    out: list[str] = []
    with DGA_FULL_CSV.open("r", encoding="utf-8", errors="ignore") as fp:
        for row in csv.reader(fp):
            if len(row) >= 3 and row[0].strip().lower() == "dga":
                out.append(row[2].strip().lower())
                if len(out) >= limit:
                    break
    return out


def main() -> None:
    rng = random.Random(RANDOM_SEED)
    tranco = _load_tranco(6000)
    dga_domains = _load_dga(2500)
    bad_ja3_list = list(KNOWN_MALICIOUS_JA3.keys())
    doh_list = sorted(KNOWN_DOH_HOSTS)
    sub_prefixes = (
        "www", "api", "cdn", "static", "edge", "mail", "auth", "app",
        "s3-us-east-1", "daily-cloudcode-pa", "signaler-pa.clients6",
        "rr7---sn-8vq54voxu-pnul", "marketingplatform", "beacons.gcp", "accounts",
    )

    rows: list[list[float]] = []
    labels: list[str] = []
    groups: list[str] = []

    # 1) Benign TLS sessions (including CDN subdomains, cloud endpoints, TLS 1.2/1.3, h2 ALPN)
    for i, dom in enumerate(tranco[:5500]):
        if i % 3 == 0:
            sni = f"{rng.choice(sub_prefixes)}.{dom}"
        elif i % 5 == 0:
            sni = f"edge-{rng.randint(1, 99):02d}-prod.{dom}"
        else:
            sni = dom
        ver = rng.choice(["TLSv13", "TLSv13", "TLSv12"])
        alpn = rng.choice(["h2", "ht"]) if rng.random() < 0.88 else "00"
        rec = {
            "server_name": sni,
            "validation_status": "ok" if rng.random() < 0.6 else "",
            "ja3": rng.choice(_BENIGN_JA3),
            "ja4": f"t13d1516{alpn}_8daaf6152771_e5627efa2ab1" if rng.random() < 0.7 else "",
            "version": ver,
            "id.resp_p": rng.choice([443, 443, 443, 8443, 993]),
        }
        rows.append(extract_ssl_vector(rec))
        labels.append("Benign")
        groups.append(_base_domain(dom))

    # 2) Malicious_TLS_C2: Known bad JA3, TLSv1.0/1.1 without ALPN, or raw IP / nonstandard port
    for i in range(3000):
        dom = rng.choice(tranco[:1000]) if rng.random() < 0.3 else rng.choice(dga_domains)
        mode = i % 3
        if mode == 0:
            sni = dom
            ja3 = rng.choice(bad_ja3_list)
            port = rng.choice([443, 4444, 8443, 9001])
            ver = "TLSv12"
            ja4 = "t12d100400_aabbccddeeff_112233445566"
        elif mode == 1:
            sni = "" if rng.random() < 0.6 else f"185.{rng.randint(10, 240)}.{rng.randint(1, 250)}.{rng.randint(1, 254)}"
            ja3 = rng.choice(bad_ja3_list) if rng.random() < 0.7 else "11223344556677889900aabbccddeeff"
            port = rng.choice([4444, 8081, 8888, 9443, 1337])
            ver = rng.choice(["TLSv12", "TLSv10"])
            ja4 = "t12i080300_aabbccddeeff_112233445566"
        else:
            sni = f"{rng.randint(10, 99)}.c2.{dom}"
            ja3 = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
            port = rng.choice([4443, 5555, 8444])
            ver = rng.choice(["TLSv10", "TLSv11"])
            ja4 = "t10d050200_aabbccddeeff_112233445566"
        rec = {
            "server_name": sni,
            "validation_status": "ok" if rng.random() < 0.5 else "self signed certificate",
            "ja3": ja3,
            "ja4": ja4,
            "version": ver,
            "id.resp_p": port,
        }
        rows.append(extract_ssl_vector(rec))
        labels.append("Malicious_TLS_C2")
        groups.append(f"c2_{i % 600}")

    # 3) SelfSigned_Cert_Anomaly
    for i in range(2500):
        dom = rng.choice(dga_domains) if i % 2 == 0 else f"node-{i % 400}.{rng.choice(tranco[500:2500])}"
        status = rng.choice([
            "self signed certificate",
            "self signed certificate in certificate chain",
            "unable to get local issuer certificate",
            "certificate has expired",
        ])
        rec = {
            "server_name": dom,
            "validation_status": status,
            "ja3": rng.choice(_BENIGN_JA3),
            "ja4": "t12d120600_1234567890ab_fedcba098765",
            "version": rng.choice(["TLSv12", "TLSv13"]),
            "id.resp_p": rng.choice([443, 443, 8443, 8000, 9090]),
        }
        rows.append(extract_ssl_vector(rec))
        labels.append("SelfSigned_Cert_Anomaly")
        groups.append(f"self_{i % 500}")

    # Filter DGA SNIs to unambiguous randomized hostnames (avoids colliding with normal CDN names)
    high_risk_dga = [
        d for d in dga_domains
        if sum(c.isdigit() for c in d) >= 3 or len(d.split(".")[0]) >= 16
    ] or dga_domains

    # 4) Suspicious_SNI_DoH (DoH bypass hosts, high-entropy DGA SNI, mining pool TLS)
    for i in range(2500):
        mode = i % 3
        if mode == 0:
            sni = rng.choice(doh_list)
            port = 443
            ja4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
        elif mode == 1:
            sni = f"pool.{rng.choice(KNOWN_MINING_DOMAINS)}.com"
            port = rng.choice([443, 4444, 14433, 14444])
            ja4 = "t12d100400_8daaf6152771_e5627efa2ab1"
        else:
            sni = rng.choice(high_risk_dga)
            port = rng.choice([443, 8443])
            ja4 = "t13d120500_8daaf6152771_e5627efa2ab1"
        rec = {
            "server_name": sni,
            "validation_status": "ok",
            "ja3": rng.choice(_BENIGN_JA3),
            "ja4": ja4,
            "version": "TLSv13",
            "id.resp_p": port,
        }
        rows.append(extract_ssl_vector(rec))
        labels.append("Suspicious_SNI_DoH")
        groups.append(f"sni_{i % 500}")

    X = np.asarray(rows, dtype=np.float32)
    le = LabelEncoder()
    le.fit(SSL_4_CLASSES)
    y = le.transform(labels)
    grp_arr = np.asarray(groups)

    sgkf = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=RANDOM_SEED)
    train_idx, test_idx = next(sgkf.split(X, y, grp_arr))
    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    weights = compute_sample_weight("balanced", y_train)
    benign_idx_tr = int(le.transform(["Benign"])[0])
    weights = np.where(y_train == benign_idx_tr, weights * 1.5, weights)
    clf = XGBClassifier(
        n_estimators=220,
        max_depth=5,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.9,
        eval_metric="mlogloss",
        random_state=RANDOM_SEED,
        n_jobs=4,
    )
    t0 = time.perf_counter()
    clf.fit(X_train, y_train, sample_weight=weights)
    train_sec = time.perf_counter() - t0

    preds = clf.predict(X_test)
    acc = float(accuracy_score(y_test, preds))
    macro_f1 = float(f1_score(y_test, preds, average="macro"))
    prec, rec, f1_arr, sup = precision_recall_fscore_support(y_test, preds, average=None, zero_division=0)

    per_class: dict[str, Any] = {}
    for idx, cls_name in enumerate(le.classes_):
        per_class[str(cls_name)] = {
            "precision": round(float(prec[idx]), 4),
            "recall": round(float(rec[idx]), 4),
            "f1": round(float(f1_arr[idx]), 4),
            "support": int(sup[idx]),
        }

    benign_idx = int(le.transform(["Benign"])[0])
    benign_mask = y_test == benign_idx
    benign_fpr = float(np.mean(preds[benign_mask] != benign_idx)) if np.any(benign_mask) else 0.0

    # Verify 0 FP on real local_benign/ssl.log
    local_total = 0
    local_fp = 0
    if LOCAL_BENIGN_SSL.exists():
        for line in LOCAL_BENIGN_SSL.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            obj = json.loads(line)
            vec = extract_ssl_vector(obj)
            pred_cls = str(le.inverse_transform(clf.predict(np.asarray([vec], dtype=np.float32)))[0])
            local_total += 1
            if pred_cls != "Benign":
                local_fp += 1

    # Single row latency
    probe = np.asarray([X_test[0]], dtype=np.float32)
    t_lat = time.perf_counter()
    for _ in range(100):
        clf.predict_proba(probe)
    lat_ms = (time.perf_counter() - t_lat) * 1000.0 / 100.0

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)

    joblib.dump(
        {
            "model": clf,
            "label_encoder": le,
            "features": SSL_12_FEATURES,
            "classes": list(le.classes_),
            "schema_version": "ssl_zeek_v2",
        },
        MODEL_PATH,
    )

    metrics = {
        "schema_version": "ssl_zeek_v2",
        "total_samples": int(len(X)),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(X_test)),
        "classes": list(le.classes_),
        "features": SSL_12_FEATURES,
        "train_seconds": round(train_sec, 2),
        "holdout_accuracy": round(acc, 4),
        "holdout_macro_f1": round(macro_f1, 4),
        "benign_fpr": round(benign_fpr, 4),
        "local_benign_ssl_total": local_total,
        "local_benign_ssl_fp": local_fp,
        "single_row_latency_ms": round(lat_ms, 3),
        "per_class": per_class,
    }
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
