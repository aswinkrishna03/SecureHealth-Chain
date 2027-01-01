"""
SecureHealth Chain - Second Disease Pipeline: Diabetes Risk Screening (Framingham Cohort)

Uses the REAL public Framingham cohort already present at `fl_core/dataset/framingham.csv`
(drops incomplete rows — zero fabricated samples, zero imputed fake values!).
Clearly marked `simulation_only=False, federated=False` with verifiable SHA-256 model hash,
honest imbalanced-class metrics (ROC-AUC, Sensitivity, Specificity, Balanced Accuracy, Brier).
Research/decision-support screening only — NOT clinically validated.
"""

import csv
import datetime
import hashlib
import json
import math
import os
from typing import Any, Dict, List, Tuple

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold
from sklearn.preprocessing import StandardScaler

_HERE = os.path.dirname(os.path.abspath(__file__))
FRAMINGHAM_PATH = os.path.join(_HERE, "dataset", "framingham.csv")
DIABETES_MODEL_PATH = os.path.join(_HERE, "diabetes_disease_model.json")

DIABETES_FEATURES = [
    "male",
    "age",
    "currentSmoker",
    "prevalentHyp",
    "totChol",
    "sysBP",
    "BMI",
    "glucose",
]

FEATURE_RANGES = {
    "male": (0.0, 1.0),
    "age": (18.0, 120.0),
    "currentSmoker": (0.0, 1.0),
    "prevalentHyp": (0.0, 1.0),
    "totChol": (80.0, 700.0),
    "sysBP": (60.0, 300.0),
    "BMI": (10.0, 80.0),
    "glucose": (30.0, 600.0),
}


class DiabetesModelUnavailable(Exception):
    """Raised when the diabetes model artifact is missing or fails integrity verification."""


def validate_diabetes_features(raw: Dict[str, Any]) -> List[float]:
    vals: List[float] = []
    for k in DIABETES_FEATURES:
        v = raw.get(k)
        if v is None or str(v).strip() == "":
            raise ValueError(f"Missing required diabetes screening field: '{k}'.")
        try:
            num = float(v)
        except (TypeError, ValueError):
            raise ValueError(f"Invalid numeric value for '{k}'.")
        if not math.isfinite(num):
            raise ValueError(f"Non-finite value for '{k}'.")
        lo, hi = FEATURE_RANGES[k]
        if num < lo or num > hi:
            raise ValueError(f"Field '{k}' value {num} outside valid clinical range [{lo}, {hi}].")
        vals.append(num)
    return vals


def _compute_hash(coefs: List[float], intercept: float, means: List[float], scales: List[float]) -> str:
    arr = np.asarray(coefs + [intercept] + means + scales, dtype=np.float64)
    return "0x" + hashlib.sha256(arr.tobytes()).hexdigest()


def _load_framingham_diabetes(csv_path: str = FRAMINGHAM_PATH) -> Tuple[np.ndarray, np.ndarray, int]:
    X: List[List[float]] = []
    y: List[int] = []
    dropped = 0
    with open(csv_path, "r", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            try:
                target_raw = row.get("diabetes", "").strip()
                if target_raw not in ("0", "1"):
                    dropped += 1
                    continue
                vals = [float(row[k]) for k in DIABETES_FEATURES]
                if not all(math.isfinite(v) for v in vals):
                    dropped += 1
                    continue
                X.append(vals)
                y.append(int(target_raw))
            except (KeyError, TypeError, ValueError):
                dropped += 1
    return np.asarray(X, dtype=np.float64), np.asarray(y, dtype=np.int64), dropped


def train_and_save_diabetes_model(csv_path: str = FRAMINGHAM_PATH, out_path: str = DIABETES_MODEL_PATH) -> Dict[str, Any]:
    X, y, dropped = _load_framingham_diabetes(csv_path)
    if len(y) < 100 or len(set(y.tolist())) < 2:
        raise ValueError("Insufficient complete labeled rows in framingham.csv for diabetes training.")

    skf = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    oof_probs = np.zeros(len(y), dtype=np.float64)
    for tr, va in skf.split(X, y):
        sc = StandardScaler().fit(X[tr])
        clf = LogisticRegression(class_weight="balanced", max_iter=1000, random_state=42)
        clf.fit(sc.transform(X[tr]), y[tr])
        oof_probs[va] = clf.predict_proba(sc.transform(X[va]))[:, 1]

    oof_pred = (oof_probs >= 0.5).astype(int)
    sens = float(recall_score(y, oof_pred, zero_division=0))
    spec = float(recall_score(1 - y, 1 - oof_pred, zero_division=0))
    metrics = {
        "cv_folds": 5,
        "roc_auc": round(float(roc_auc_score(y, oof_probs)), 4),
        "sensitivity": round(sens * 100.0, 2),
        "specificity": round(spec * 100.0, 2),
        "balanced_accuracy": round((sens + spec) * 50.0, 2),
        "precision": round(float(precision_score(y, oof_pred, zero_division=0)) * 100.0, 2),
        "f1_score": round(float(f1_score(y, oof_pred, zero_division=0)) * 100.0, 2),
        "brier_score": round(float(brier_score_loss(y, oof_probs)), 4),
        "positive_count": int(np.sum(y == 1)),
        "negative_count": int(np.sum(y == 0)),
        "prevalence_pct": round(float(np.mean(y) * 100.0), 2),
        "dropped_incomplete_rows": dropped,
    }

    full_sc = StandardScaler().fit(X)
    full_clf = LogisticRegression(class_weight="balanced", max_iter=1000, random_state=42)
    full_clf.fit(full_sc.transform(X), y)

    coefs = [float(c) for c in full_clf.coef_[0]]
    intercept = float(full_clf.intercept_[0])
    means = [float(m) for m in full_sc.mean_]
    scales = [float(s) for s in full_sc.scale_]
    model_hash = _compute_hash(coefs, intercept, means, scales)

    payload = {
        "disease": "diabetes",
        "model_name": "Diabetes Screening Logistic Regression (Balanced)",
        "dataset": "framingham.csv (complete cases only; zero imputed values)",
        "federated": False,
        "simulation_only": False,
        "clinically_validated": False,
        "features": DIABETES_FEATURES,
        "coefficients": coefs,
        "intercept": intercept,
        "scaler_mean": means,
        "scaler_scale": scales,
        "model_hash": model_hash,
        "metrics_5fold_cv": metrics,
        "trained_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "note": "Local research screening baseline only. Class-balanced because Framingham diabetes prevalence is low (~2.7%).",
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    return payload


def load_verified_diabetes_model(model_path: str = DIABETES_MODEL_PATH) -> Dict[str, Any]:
    if not os.path.isfile(model_path):
        raise DiabetesModelUnavailable("Diabetes screening model artifact has not been trained yet.")
    with open(model_path, "r", encoding="utf-8") as f:
        m = json.load(f)
    try:
        recomputed = _compute_hash(m["coefficients"], m["intercept"], m["scaler_mean"], m["scaler_scale"])
    except Exception:
        raise DiabetesModelUnavailable("Diabetes model artifact is malformed.")
    if str(m.get("model_hash") or "").lower() != recomputed.lower():
        raise DiabetesModelUnavailable("Diabetes model SHA-256 integrity verification failed.")
    return m


def predict_diabetes_risk(raw: Dict[str, Any], model_path: str = DIABETES_MODEL_PATH) -> Dict[str, Any]:
    m = load_verified_diabetes_model(model_path)
    vals = np.asarray(validate_diabetes_features(raw), dtype=np.float64)
    means = np.asarray(m["scaler_mean"], dtype=np.float64)
    scales = np.asarray(m["scaler_scale"], dtype=np.float64)
    coefs = np.asarray(m["coefficients"], dtype=np.float64)
    z = (vals - means) / scales
    logit = float(np.dot(z, coefs) + float(m["intercept"]))
    prob = float(1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, logit)))))
    pct = round(prob * 100.0, 2)
    return {
        "disease": "diabetes",
        "risk_probability": pct,
        "risk_level": "High Risk" if pct >= 70 else ("Moderate Risk" if pct >= 40 else "Low Risk"),
        "model_source": "Framingham Balanced Logistic Baseline (Non-Federated, Research Only)",
        "federated": False,
        "clinically_validated": False,
        "model_hash": m["model_hash"],
        "cv_metrics": m["metrics_5fold_cv"],
        "clinical_notes": [
            "Decision-support research screening only — confirm with lab HbA1c / fasting plasma glucose.",
            f"Model trained on {m['metrics_5fold_cv']['positive_count'] + m['metrics_5fold_cv']['negative_count']} real Framingham complete cases (5-fold CV AUC={m['metrics_5fold_cv']['roc_auc']}).",
        ],
    }


if __name__ == "__main__":
    res = train_and_save_diabetes_model()
    print(json.dumps({"model_hash": res["model_hash"], "metrics_5fold_cv": res["metrics_5fold_cv"]}, indent=2))
