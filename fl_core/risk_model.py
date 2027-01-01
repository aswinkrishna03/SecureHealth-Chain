"""Real-world inference engine backed by the saved Federated Global Model.

Executes real logistic-regression inference against `global_disease_model.json`
(trained via DP-SGD + TenSEAL CKKS FedAvg across 4 independent UCI hospitals).
Falls back to the local 5-vital baseline model only when the global model file
is missing or uses a different cohort feature schema.

Decision-support demonstration only — not clinically validated for diagnosis.
"""

import csv
import json
import math
import os
from functools import lru_cache
from typing import Any, Dict, List, Optional

import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score
from sklearn.model_selection import train_test_split

DATASET_PATH = os.path.join(os.path.dirname(__file__), "dataset", "heart_disease.csv")
GLOBAL_MODEL_PATH = os.path.join(os.path.dirname(__file__), "global_disease_model.json")

UCI_13_FEATURES = [
    "age_z", "sex", "cp_typical", "cp_atypical", "cp_nonanginal", "cp_asymptomatic",
    "trestbps_z", "chol_z", "fbs", "restecg", "thalach_z", "exang", "oldpeak_z",
]
# Fixed public clinical priors for optional unentered specialist fields
CLINICAL_PRIORS = {
    "sex": 1,         # 0=Female, 1=Male
    "cp": 2,          # 0=typical, 1=atypical, 2=non-anginal, 3=asymptomatic
    "restecg": 0,     # 0=normal, 1=ST-T abnormality, 2=LV hypertrophy
    "oldpeak": 0.5,   # ST depression induced by exercise relative to rest
}
FEATURE_LABELS = {
    "age_z": "Age",
    "sex": "Sex",
    "cp_typical": "Typical angina",
    "cp_atypical": "Atypical angina",
    "cp_nonanginal": "Non-anginal pain",
    "cp_asymptomatic": "Asymptomatic chest pain",
    "trestbps_z": "Resting blood pressure",
    "chol_z": "Cholesterol",
    "fbs": "Fasting blood sugar >120",
    "restecg": "Resting ECG",
    "thalach_z": "Max heart rate",
    "exang": "Exercise-induced angina",
    "oldpeak_z": "ST depression (oldpeak)",
}


def _scaled(age, resting_bp, cholesterol, max_hr, angina):
    return [age / 100.0, resting_bp / 200.0, cholesterol / 400.0, max_hr / 220.0, angina]


@lru_cache(maxsize=1)
def _load_model():
    priors = {"age": 54.0, "trestbps": 130.0, "chol": 230.0, "thalach": 140.0, "exang": 0.0}
    features, labels = [], []
    with open(DATASET_PATH, newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            raw_target = (row.get("target") or "").strip()
            if raw_target not in ("0", "1"):
                continue
            vals = {}
            for k, default_v in priors.items():
                raw = (row.get(k) or "").strip()
                if raw in ("", "?"):
                    vals[k] = default_v
                else:
                    fv = float(raw)
                    vals[k] = default_v if (k in ("chol", "trestbps") and fv == 0) else fv
            features.append(_scaled(vals["age"], vals["trestbps"], vals["chol"], vals["thalach"], vals["exang"]))
            labels.append(int(raw_target))
    if len(set(labels)) < 2:
        raise ValueError("The bundled heart disease dataset must contain both target classes")

    x = np.asarray(features, dtype=float)
    y = np.asarray(labels, dtype=int)
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=0.2, random_state=42, stratify=y
    )
    evaluation_model = LogisticRegression(max_iter=500, random_state=42)
    evaluation_model.fit(x_train, y_train)
    held_out_accuracy = round(float(accuracy_score(y_test, evaluation_model.predict(x_test))) * 100, 1)

    final_model = LogisticRegression(max_iter=500, random_state=42)
    final_model.fit(x, y)
    return final_model, held_out_accuracy


def _load_global_model() -> Optional[Dict[str, Any]]:
    if not os.path.isfile(GLOBAL_MODEL_PATH):
        return None
    try:
        with open(GLOBAL_MODEL_PATH, "r", encoding="utf-8") as f:
            model = json.load(f)
        if (
            model.get("features") == UCI_13_FEATURES
            and isinstance(model.get("coefficients"), list)
            and len(model["coefficients"]) == len(UCI_13_FEATURES)
        ):
            return model
    except Exception:
        return None
    return None


def _build_clinical_notes(age, bp, chol, max_hr, fbs, angina, oldpeak, risk_pct, defaults_used) -> List[str]:
    notes = []
    if bp >= 140:
        notes.append(f"Elevated resting blood pressure ({int(bp)} mm Hg).")
    if chol >= 240:
        notes.append(f"Elevated total cholesterol ({int(chol)} mg/dL).")
    if max_hr < 130:
        notes.append(f"Reduced peak heart rate achieved ({int(max_hr)} bpm).")
    if fbs == 1:
        notes.append("Fasting blood sugar > 120 mg/dL noted.")
    if angina == 1:
        notes.append("Exercise-induced angina reported.")
    if oldpeak >= 1.5:
        notes.append(f"Notable ST depression (oldpeak {oldpeak:.1f}).")
    if defaults_used:
        notes.append(f"Unentered optional fields used clinical defaults: {', '.join(defaults_used)}.")
    if risk_pct >= 65:
        notes.append("High estimated screening score — correlate clinically with a cardiologist.")
    elif risk_pct >= 40:
        notes.append("Moderate screening score — consider confirmatory evaluation and lipid/BP review.")
    else:
        notes.append("Lower screening score — continue routine preventive care.")
    return notes


class ModelUnavailable(Exception):
    """The requested global model cannot be used for research screening."""


def model_issue(model):
    """Local consistency check only. Does not authenticate the publisher."""
    import hashlib
    if not isinstance(model, dict) or not model:
        return "missing"
    if "simulation_only" not in model:
        return "missing_mode"
    if model["simulation_only"] is not False:
        return "simulation"
    weights = model.get("coefficients")
    if (model.get("features") != UCI_13_FEATURES or not isinstance(weights, list)
            or len(weights) != len(UCI_13_FEATURES)):
        return "schema"
    values = weights + [model.get("intercept")]
    try:
        if not all(type(v) in (float, int) and math.isfinite(v) for v in values):
            return "parameters"
        digest = "0x" + hashlib.sha256(np.asarray(values, dtype=np.float64).tobytes()).hexdigest()
    except (ValueError, OverflowError, TypeError):
        return "parameters"
    if not model.get("global_model_hash"):
        return "missing_hash"
    if str(model["global_model_hash"]).lower() != digest:
        return "hash_mismatch"
    return None


def predict_with_global_model(
    age,
    resting_bp,
    cholesterol,
    max_hr,
    angina,
    fbs=0,
    sex=None,
    cp=None,
    restecg=None,
    oldpeak=None,
    *, require_checked_model=False,
) -> Dict[str, Any]:
    """Runs live inference using the saved CKKS + DP-SGD Federated Global Model."""
    try:
        age_v = float(age)
        bp_v = float(resting_bp)
        chol_v = float(cholesterol)
        hr_v = float(max_hr)
        angina_v = int(float(angina))
        fbs_v = int(float(fbs if fbs not in (None, "") else 0))
    except (TypeError, ValueError) as exc:
        raise ValueError("Enter valid numeric clinical values.") from exc

    if not (18 <= age_v <= 120):
        raise ValueError("Age must be between 18 and 120.")
    if not (60 <= bp_v <= 260):
        raise ValueError("Resting blood pressure must be between 60 and 260 mm Hg.")
    if not (50 <= chol_v <= 700):
        raise ValueError("Cholesterol must be between 50 and 700 mg/dL.")
    if not (30 <= hr_v <= 250):
        raise ValueError("Max heart rate must be between 30 and 250 bpm.")
    if angina_v not in (0, 1):
        raise ValueError("Exercise-induced angina must be 0 or 1.")
    if fbs_v not in (0, 1):
        raise ValueError("Fasting blood sugar flag must be 0 or 1.")

    defaults_used: List[str] = []
    if sex in (None, ""):
        sex_v = CLINICAL_PRIORS["sex"]
        defaults_used.append("sex")
    else:
        sex_v = int(float(sex))
        if sex_v not in (0, 1):
            raise ValueError("Sex must be 0 (Female) or 1 (Male).")

    if cp in (None, ""):
        cp_v = CLINICAL_PRIORS["cp"]
        defaults_used.append("chest pain type")
    else:
        cp_v = int(float(cp))
        if cp_v not in (0, 1, 2, 3):
            raise ValueError("Chest pain type must be between 0 and 3.")

    if restecg in (None, ""):
        ecg_v = CLINICAL_PRIORS["restecg"]
        defaults_used.append("ECG")
    else:
        ecg_v = int(float(restecg))
        if ecg_v not in (0, 1, 2):
            raise ValueError("Resting ECG must be 0, 1, or 2.")

    if oldpeak in (None, ""):
        oldpeak_v = CLINICAL_PRIORS["oldpeak"]
        defaults_used.append("ST depression")
    else:
        oldpeak_v = float(oldpeak)
        if not (-3.0 <= oldpeak_v <= 10.0):
            raise ValueError("ST depression (oldpeak) must be between -3 and 10.")

    global_model = _load_global_model()
    if require_checked_model and model_issue(global_model):
        raise ModelUnavailable("Research screening is unavailable. Ask the administrator to check the global model.")
    if global_model is None:
        return predict_risk(age_v, bp_v, chol_v, hr_v, angina_v)

    x_vec = [
        (age_v - 54.0) / 10.0,
        float(sex_v),
        1.0 if cp_v == 0 else 0.0,
        1.0 if cp_v == 1 else 0.0,
        1.0 if cp_v == 2 else 0.0,
        1.0 if cp_v == 3 else 0.0,
        (bp_v - 130.0) / 18.0,
        (chol_v - 230.0) / 55.0,
        float(fbs_v),
        float(ecg_v) / 2.0,
        (hr_v - 140.0) / 25.0,
        float(angina_v),
        (oldpeak_v - 0.8) / 1.0,
    ]
    coeffs = global_model["coefficients"]
    intercept = float(global_model.get("intercept", 0.0))

    contributions = []
    logit = intercept
    for fname, coef, xval in zip(UCI_13_FEATURES, coeffs, x_vec):
        contrib = float(coef) * float(xval)
        logit += contrib
        if abs(contrib) >= 0.03:
            contributions.append({
                "feature": FEATURE_LABELS.get(fname, fname),
                "impact": round(contrib, 3),
                "direction": "increases" if contrib > 0 else "decreases",
            })
    contributions.sort(key=lambda item: abs(item["impact"]), reverse=True)

    clamped = max(-30.0, min(30.0, logit))
    prob = 1.0 / (1.0 + math.exp(-clamped))
    risk_pct = round(prob * 100.0, 1)
    level = "High Risk" if risk_pct >= 65 else "Moderate Risk" if risk_pct >= 40 else "Low Risk"
    pa = global_model.get("privacy_accounting") or {}

    # Recompute SHA-256 integrity hash over loaded weights to verify file wasn't tampered on disk
    import hashlib as _hashlib
    _vec = np.asarray(list(coeffs) + [intercept], dtype=np.float64)
    recomputed_model_hash = "0x" + _hashlib.sha256(_vec.tobytes()).hexdigest()
    recorded_model_hash = global_model.get("global_model_hash")
    hash_verified = bool(recorded_model_hash and recomputed_model_hash.lower() == str(recorded_model_hash).lower())

    held_out_acc = global_model.get("held_out_accuracy")
    roc_auc = global_model.get("roc_auc")
    f1_val = global_model.get("f1_score")
    # Never relabel held-out accuracy as cross-validation accuracy!
    cv_acc = global_model.get("cv_accuracy")
    cv_auc = global_model.get("cv_roc_auc")
    is_sim = bool(global_model.get("simulation_only", False))
    target_eps = pa.get("target_epsilon")
    achieved_eps = pa.get("achieved_epsilon_bound")

    raw_label = global_model.get("model", "Federated Global Model")
    if is_sim:
        display_label = f"Single-Process Simulation Model (NOT Federated): {raw_label}"
    else:
        display_label = raw_label

    return {
        "risk_probability": risk_pct,
        "risk_level": level,
        "model": display_label,
        "model_source": "global_disease_model.json",
        "model_round": global_model.get("round"),
        "dataset": global_model.get("dataset", "Federated Hospital Cohort"),
        "participating_hospitals": global_model.get("participating_hospitals", []),
        "held_out_accuracy": round(float(held_out_acc), 2) if held_out_acc is not None else None,
        "cv_accuracy": round(float(cv_acc), 2) if cv_acc is not None else None,
        "roc_auc": round(float(roc_auc), 4) if roc_auc is not None else None,
        "cv_roc_auc": round(float(cv_auc), 4) if cv_auc is not None else None,
        "f1_score": round(float(f1_val), 2) if f1_val is not None else None,
        "global_model_hash": recorded_model_hash,
        "recomputed_model_hash": recomputed_model_hash,
        "model_hash_verified": hash_verified,
        "blockchain_block": global_model.get("blockchain_block"),
        "blockchain_tx_hash": global_model.get("blockchain_tx_hash"),
        "on_chain": bool(global_model.get("on_chain", False)),
        "homomorphic_encryption": global_model.get("homomorphic_encryption"),
        "transport_security": global_model.get("transport_security"),
        "target_epsilon": round(float(target_eps), 4) if target_eps is not None else None,
        "privacy_epsilon": round(float(achieved_eps), 4) if achieved_eps is not None else None,
        "privacy_delta": pa.get("delta", 1e-5),
        "simulation_only": is_sim,
        "is_global_federated": (not is_sim),
        "defaults_used": defaults_used,
        "top_factors": contributions[:5],
        "warning": "Decision-support screening score only; not clinically validated for standalone diagnosis.",
        "recommendations": _build_clinical_notes(age_v, bp_v, chol_v, hr_v, fbs_v, angina_v, oldpeak_v, risk_pct, defaults_used),
    }


def predict_risk(age, resting_bp, cholesterol, max_hr, angina):
    values = [float(age), float(resting_bp), float(cholesterol), float(max_hr), int(float(angina))]
    age, bp, chol, max_hr, angina = values
    bounds = ((18, 120), (60, 260), (50, 700), (30, 250), (0, 1))
    if any(value < low or value > high for value, (low, high) in zip(values, bounds)):
        raise ValueError("One or more clinical values are outside the supported range")
    if angina not in (0, 1):
        raise ValueError("angina must be 0 or 1")

    model, held_out_accuracy = _load_model()
    probability = float(model.predict_proba([_scaled(age, bp, chol, max_hr, angina)])[0][1])
    risk_pct = round(probability * 100, 1)
    level = "High Risk" if risk_pct >= 65 else "Moderate Risk" if risk_pct >= 40 else "Low Risk"
    return {
        "risk_probability": risk_pct,
        "risk_level": level,
        "model": "Local 5-Vital Logistic Baseline",
        "model_source": "local_5vital_baseline",
        "dataset": "UCI 4-Hospital Heart Disease Cohort (5 core vitals)",
        "held_out_accuracy": held_out_accuracy,
        "is_global_federated": False,
        "defaults_used": [],
        "top_factors": [],
        "warning": "Decision-support demonstration only; not clinically validated for standalone diagnosis.",
        "recommendations": ["Discuss health concerns and measurements with a qualified clinician."],
    }
