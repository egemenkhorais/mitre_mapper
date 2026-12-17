#!/usr/bin/env python3
"""
mlops/train_zeek_xgb.py
=======================
Faz 0 Model 1: Trains the 8-class, 24-feature Zeek-native XGBoost classifier
on the group-isolated `data/zeek_v2_dataset.csv`, logs to MLflow, evaluates
quality gates (Holdout Macro-F1 >= 0.90, local_benign FPR < 1.0%, single-row
latency < 5ms), and saves `artifacts/xgb_zeek_v2.joblib`.
"""

from __future__ import annotations

import json
import os
import sys
import time
import warnings
from pathlib import Path
from typing import Any

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
)
from sklearn.preprocessing import LabelEncoder
from sklearn.utils.class_weight import compute_sample_weight

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from core.zeek_features import ZEEK_24_FEATURES, ZEEK_8_CLASSES
from mlops.train_and_log import ensure_macos_libomp

ensure_macos_libomp()
os.environ.setdefault("MLFLOW_DISABLE_AGENT_HINT", "1")
warnings.filterwarnings("ignore")

from xgboost import XGBClassifier

DATASET_CSV = BASE_DIR / "data" / "zeek_v2_dataset.csv"
ARTIFACTS_DIR = BASE_DIR / "artifacts"
MLRUNS_DIR = BASE_DIR / "mlruns"

MODEL_PATH = ARTIFACTS_DIR / "xgb_zeek_v2.joblib"
METRICS_PATH = ARTIFACTS_DIR / "zeek_xgb_metrics.json"
CONFUSION_PNG = ARTIFACTS_DIR / "zeek_confusion_matrix.png"


def _measure_single_row_latency_ms(model: XGBClassifier, X_sample: np.ndarray, n_iters: int = 200) -> float:
    row = X_sample[:1]
    # Warm-up
    model.predict_proba(row)
    t0 = time.perf_counter()
    for i in range(n_iters):
        idx = i % len(X_sample)
        model.predict_proba(X_sample[idx : idx + 1])
    elapsed = (time.perf_counter() - t0) / n_iters
    return round(elapsed * 1000.0, 3)


def _save_confusion_matrix(y_true: np.ndarray, y_pred: np.ndarray, class_names: list[str], out_path: Path) -> None:
    cm = confusion_matrix(y_true, y_pred, labels=list(range(len(class_names))))
    cm_norm = cm.astype(float) / cm.sum(axis=1, keepdims=True).clip(min=1)
    fig, ax = plt.subplots(figsize=(10, 8))
    im = ax.imshow(cm_norm, cmap="Blues", vmin=0.0, vmax=1.0)
    ax.set_xticks(range(len(class_names)))
    ax.set_yticks(range(len(class_names)))
    ax.set_xticklabels(class_names, rotation=40, ha="right")
    ax.set_yticklabels(class_names)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("True")
    ax.set_title("Zeek-Native 8-Class XGBoost Confusion Matrix (Normalized)")
    for i in range(len(class_names)):
        for j in range(len(class_names)):
            ax.text(
                j,
                i,
                f"{cm_norm[i, j]:.2f}",
                ha="center",
                va="center",
                color="white" if cm_norm[i, j] > 0.5 else "black",
                fontsize=8,
            )
    fig.colorbar(im, fraction=0.046, pad=0.04)
    plt.tight_layout()
    plt.savefig(out_path, dpi=130)
    plt.close(fig)


def train() -> dict[str, Any]:
    if not DATASET_CSV.exists():
        raise FileNotFoundError(f"Missing dataset CSV: {DATASET_CSV}")

    df = pd.read_csv(DATASET_CSV)
    train_df = df[df["split"] == "train"].reset_index(drop=True)
    test_df = df[df["split"] == "test"].reset_index(drop=True)

    le = LabelEncoder()
    le.fit(ZEEK_8_CLASSES)

    X_train = train_df[ZEEK_24_FEATURES].to_numpy(dtype=np.float32)
    y_train = le.transform(train_df["label"].astype(str))
    X_test = test_df[ZEEK_24_FEATURES].to_numpy(dtype=np.float32)
    y_test = le.transform(test_df["label"].astype(str))

    raw_weights = compute_sample_weight(class_weight="balanced", y=y_train)
    sample_weights = np.clip(raw_weights, 0.25, 12.0)
    local_mask = train_df["source"].astype(str) == "local_benign"
    if local_mask.any():
        sample_weights[local_mask.to_numpy()] *= 4.0

    params = {
        "n_estimators": 350,
        "max_depth": 8,
        "learning_rate": 0.08,
        "subsample": 0.9,
        "colsample_bytree": 0.9,
        "reg_lambda": 1.0,
        "objective": "multi:softprob",
        "num_class": len(le.classes_),
        "tree_method": "hist",
        "eval_metric": "mlogloss",
        "n_jobs": 4,
        "random_state": 42,
    }
    model = XGBClassifier(**params)
    t_start = time.perf_counter()
    model.fit(X_train, y_train, sample_weight=sample_weights, eval_set=[(X_test, y_test)], verbose=False)
    train_seconds = round(time.perf_counter() - t_start, 2)

    # Eliminate thread-pool overhead during single-event inference
    model.set_params(n_jobs=1)

    y_pred = model.predict(X_test)
    class_names = [str(c) for c in le.classes_]

    acc = float(accuracy_score(y_test, y_pred))
    bacc = float(balanced_accuracy_score(y_test, y_pred))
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

    # Real-only subset (excluding zeek_pcap_* minority supplement)
    real_mask = ~test_df["source"].astype(str).str.startswith("zeek_pcap_")
    real_macro_f1 = None
    if real_mask.sum() > 0:
        real_labels_present = sorted(set(y_test[real_mask]))
        real_macro_f1 = round(
            float(
                f1_score(
                    y_test[real_mask],
                    y_pred[real_mask],
                    labels=real_labels_present,
                    average="macro",
                    zero_division=0,
                )
            ),
            4,
        )

    # Local benign FPR check across ALL captured real en0 flows
    local_mask = df["source"] == "local_benign"
    local_benign_total = int(local_mask.sum())
    local_benign_fp = 0
    if local_benign_total > 0:
        X_local = df.loc[local_mask, ZEEK_24_FEATURES].to_numpy(dtype=np.float32)
        local_preds = le.inverse_transform(model.predict(X_local))
        local_benign_fp = int(sum(1 for p in local_preds if p != "Benign"))
    local_benign_fpr = round(local_benign_fp / local_benign_total, 4) if local_benign_total > 0 else 0.0

    latency_ms = _measure_single_row_latency_ms(model, X_test)

    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    _save_confusion_matrix(y_test, y_pred, class_names, CONFUSION_PNG)

    artifact = {
        "model": model,
        "label_encoder": le,
        "features": ZEEK_24_FEATURES,
        "classes": class_names,
        "schema_version": "zeek_v2",
    }
    joblib.dump(artifact, MODEL_PATH, compress=3)

    metrics: dict[str, Any] = {
        "schema_version": "zeek_v2",
        "train_rows": int(len(train_df)),
        "test_rows": int(len(test_df)),
        "num_features": len(ZEEK_24_FEATURES),
        "num_classes": len(class_names),
        "train_seconds": train_seconds,
        "holdout_accuracy": round(acc, 4),
        "holdout_balanced_accuracy": round(bacc, 4),
        "holdout_macro_f1": round(macro_f1, 4),
        "real_only_test_macro_f1": real_macro_f1,
        "local_benign_total": local_benign_total,
        "local_benign_false_positives": local_benign_fp,
        "local_benign_fpr": local_benign_fpr,
        "single_row_latency_ms": latency_ms,
        "per_class": per_class,
        "quality_gates": {
            "macro_f1_ge_0_90": macro_f1 >= 0.90,
            "local_benign_fpr_lt_0_01": local_benign_fpr < 0.01,
            "latency_lt_5ms": latency_ms < 5.0,
        },
    }
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    # Log to MLflow via SQLite backend
    try:
        import mlflow

        MLRUNS_DIR.mkdir(parents=True, exist_ok=True)
        mlflow.set_tracking_uri(f"sqlite:///{MLRUNS_DIR / 'mlflow.db'}")
        mlflow.set_experiment("MITRE_SOC_Zeek_v2")
        with mlflow.start_run(run_name="zeek_xgb_8class_24feat"):
            mlflow.log_params({k: v for k, v in params.items() if k != "eval_metric"})
            mlflow.log_metrics(
                {
                    "holdout_accuracy": metrics["holdout_accuracy"],
                    "holdout_balanced_accuracy": metrics["holdout_balanced_accuracy"],
                    "holdout_macro_f1": metrics["holdout_macro_f1"],
                    "local_benign_fpr": metrics["local_benign_fpr"],
                    "single_row_latency_ms": metrics["single_row_latency_ms"],
                }
            )
            if real_macro_f1 is not None:
                mlflow.log_metric("real_only_test_macro_f1", real_macro_f1)
            mlflow.log_artifact(str(CONFUSION_PNG))
            mlflow.log_artifact(str(METRICS_PATH))
    except Exception as exc:
        print(f"  [MLflow warning] skipped logging: {exc}")

    print("\n=== Zeek-Native 8-Class XGBoost Evaluation ===")
    print(f"Accuracy          : {acc:.4f}")
    print(f"Balanced Accuracy : {bacc:.4f}")
    print(f"Macro-F1          : {macro_f1:.4f} (Real-only subset: {real_macro_f1})")
    print(f"Local Benign FPR  : {local_benign_fpr:.4f} ({local_benign_fp}/{local_benign_total})")
    print(f"Latency (1 row)   : {latency_ms:.3f} ms")
    print("\n" + classification_report(y_test, y_pred, target_names=class_names, digits=4, zero_division=0))
    return metrics


if __name__ == "__main__":
    train()
