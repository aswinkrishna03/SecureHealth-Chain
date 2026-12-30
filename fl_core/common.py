"""
SecureHealth Chain - Shared Federated Learning Core
Single canonical model architecture, zero-leakage preprocessing, DP-SGD trainer,
and RDP privacy accountant used identically by EVERY hospital node, Flower client,
and central FedAvg server.

Zero fabricated training data: uses strictly real hospital patient records.
"""

import csv
import hashlib
import json
import os
import random
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from sklearn.metrics import accuracy_score, f1_score, log_loss, precision_score, recall_score, roc_auc_score

DATASET_PATH = os.path.join(os.path.dirname(__file__), "dataset", "heart_disease.csv")
GLOBAL_MODEL_PATH = os.path.join(os.path.dirname(__file__), "global_disease_model.json")

# Canonical 13-feature encoded schema (must match every hospital node & global_disease_model.json)
HEART_FEATURES = [
    "age_z", "sex", "cp_typical", "cp_atypical", "cp_nonanginal", "cp_asymptomatic",
    "trestbps_z", "chol_z", "fbs", "restecg", "thalach_z", "exang", "oldpeak_z",
]
NUM_FEATURES = len(HEART_FEATURES)
NUM_PARAMS = NUM_FEATURES + 1  # coefficients + intercept

# Fixed public clinical normalization priors (prevents cross-hospital data leakage)
CLINICAL_PRIOR_MEDIANS = {
    "age": 54.0, "sex": 1.0, "cp": 2.0, "trestbps": 130.0, "chol": 230.0,
    "fbs": 0.0, "restecg": 0.0, "thalach": 140.0, "exang": 0.0, "oldpeak": 0.5,
}
RAW_RANGES = {
    "age": (18, 120), "sex": (0, 1), "cp": (0, 3), "trestbps": (50, 260),
    "chol": (50, 700), "fbs": (0, 1), "restecg": (0, 2), "thalach": (30, 250),
    "exang": (0, 1), "oldpeak": (-3, 10),
}

# Mapping between registered hospital IDs and real independent UCI Heart Disease cohorts
HOSPITAL_TO_UCI_COHORT = {
    "HOSP-METRO-01": "Cleveland-Clinic",
    "HOSP-APOLLO-02": "Hungarian-Institute",
    "HOSP-ASTER-03": "Zurich-Switzerland",
    "HOSP-CITY-04": "VA-Long-Beach",
}

DP_DELTA = 1e-5
DP_CLIP_NORM = 1.0
DP_LEARNING_RATE = 0.35
DEFAULT_LOCAL_STEPS = 2
RDP_ORDERS = np.unique(
    np.concatenate((np.arange(1.25, 10.0, 0.25), np.arange(10.0, 257.0), [384.0, 512.0, 768.0, 1024.0]))
)


def encode_clinical_record(raw: Dict[str, Any]) -> Optional[List[float]]:
    """Encodes one raw clinical record dict using the canonical 13-feature preprocessing."""
    vals: Dict[str, float] = {}
    aliases = {
        "age": ("age",),
        "sex": ("sex",),
        "cp": ("cp", "chest_pain_type"),
        "trestbps": ("trestbps", "resting_bp"),
        "chol": ("chol", "cholesterol"),
        "fbs": ("fbs", "fasting_blood_sugar"),
        "restecg": ("restecg", "resting_ecg"),
        "thalach": ("thalach", "max_hr", "heart_rate"),
        "exang": ("exang", "angina"),
        "oldpeak": ("oldpeak", "st_depression"),
    }
    for key, (low, high) in RAW_RANGES.items():
        found = None
        for alias in aliases[key]:
            if alias in raw and raw[alias] not in (None, "", "?"):
                found = raw[alias]
                break
        if found is None:
            vals[key] = CLINICAL_PRIOR_MEDIANS[key]
            continue
        try:
            fv = float(found)
        except (TypeError, ValueError):
            return None
        if not np.isfinite(fv):
            return None
        if key in ("chol", "trestbps") and fv == 0:
            vals[key] = CLINICAL_PRIOR_MEDIANS[key]
            continue
        if not (low <= fv <= high):
            return None
        vals[key] = fv

    cp_int = int(round(vals["cp"]))
    return [
        (vals["age"] - 54.0) / 10.0,
        float(1 if vals["sex"] >= 0.5 else 0),
        1.0 if cp_int == 0 else 0.0,
        1.0 if cp_int == 1 else 0.0,
        1.0 if cp_int == 2 else 0.0,
        1.0 if cp_int == 3 else 0.0,
        (vals["trestbps"] - 130.0) / 18.0,
        (vals["chol"] - 230.0) / 55.0,
        float(1 if vals["fbs"] >= 0.5 else 0),
        vals["restecg"] / 2.0,
        (vals["thalach"] - 140.0) / 25.0,
        float(1 if vals["exang"] >= 0.5 else 0),
        (vals["oldpeak"] - 0.8) / 1.0,
    ]


def load_real_cohort_for_hospital(hospital_id: str) -> List[Dict[str, Any]]:
    """Loads strictly real patient records for the given hospital from the UCI 4-hospital dataset."""
    cohort = HOSPITAL_TO_UCI_COHORT.get(hospital_id)
    if not cohort or not os.path.isfile(DATASET_PATH):
        return []
    rows: List[Dict[str, Any]] = []
    with open(DATASET_PATH, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            if (row.get("hospital_id") or "").strip() != cohort:
                continue
            raw_target = (row.get("target") or "").strip()
            if raw_target not in ("0", "1"):
                continue
            rec: Dict[str, Any] = {"target": int(raw_target), "source": cohort}
            for col in RAW_RANGES:
                v = (row.get(col) or "").strip()
                if v not in ("", "?"):
                    try:
                        rec[col] = float(v)
                    except ValueError:
                        pass
            rows.append(rec)
    return rows


def epsilon_from_rdp_vector(rdp_vec: np.ndarray, delta: float = DP_DELTA) -> float:
    """Converts a summed RDP vector across RDP_ORDERS into (epsilon, delta)-DP."""
    if not 0 < delta < 1:
        raise ValueError("delta must be in (0, 1)")
    rdp = np.asarray(rdp_vec, dtype=np.float64)
    if rdp.shape != RDP_ORDERS.shape:
        raise ValueError(f"RDP vector shape mismatch: expected {RDP_ORDERS.shape}, got {rdp.shape}")
    epsilon_values = rdp + np.log(1.0 / delta) / (RDP_ORDERS - 1.0)
    return float(np.min(epsilon_values))


def compute_step_rdp_vector(noise_multiplier: float, steps: int) -> np.ndarray:
    if noise_multiplier <= 0 or steps <= 0:
        raise ValueError("Invalid RDP parameters")
    return steps * RDP_ORDERS / (2.0 * noise_multiplier ** 2)


def epsilon_from_gaussian_rdp(noise_multiplier: float, steps: int, delta: float = DP_DELTA) -> float:
    return epsilon_from_rdp_vector(compute_step_rdp_vector(noise_multiplier, steps), delta)


def calibrate_noise_multiplier(target_epsilon: float, steps: int, delta: float = DP_DELTA) -> float:
    low, high = 1e-4, 1.0
    while epsilon_from_gaussian_rdp(high, steps, delta) > target_epsilon:
        high *= 2.0
        if high > 1e6:
            raise ValueError("Could not calibrate Gaussian noise for this privacy budget")
    for _ in range(80):
        middle = (low + high) / 2.0
        if epsilon_from_gaussian_rdp(middle, steps, delta) > target_epsilon:
            low = middle
        else:
            high = middle
    return high


def clip_and_average_gradients(x: np.ndarray, y: np.ndarray, parameters: np.ndarray, clip_norm: float = DP_CLIP_NORM) -> np.ndarray:
    coef, intercept = parameters[:-1], parameters[-1]
    probs = 1.0 / (1.0 + np.exp(-np.clip(x @ coef + intercept, -30, 30)))
    errors = probs - y
    per_example = np.column_stack((errors[:, None] * x, errors))
    norms = np.linalg.norm(per_example, axis=1)
    clip_scales = np.minimum(1.0, clip_norm / np.maximum(norms, 1e-12))
    clipped_mean = np.sum(per_example * clip_scales[:, None], axis=0) / len(y)
    clipped_mean[:-1] += 0.001 * coef
    return clipped_mean


def hash_parameters(parameters: np.ndarray) -> str:
    arr = np.asarray(parameters, dtype=np.float64)
    return "0x" + hashlib.sha256(arr.tobytes()).hexdigest()


def evaluate_parameters(x: np.ndarray, y: np.ndarray, parameters: np.ndarray) -> Dict[str, Any]:
    coef, intercept = parameters[:-1], float(parameters[-1])
    probs = 1.0 / (1.0 + np.exp(-np.clip(x @ coef + intercept, -30, 30)))
    preds = (probs >= 0.5).astype(int)
    y_int = np.asarray(y, dtype=int)
    eps = 1e-7
    loss = float(log_loss(y_int, np.clip(probs, eps, 1 - eps), labels=[0, 1]))
    auc = round(float(roc_auc_score(y_int, probs)), 4) if len(np.unique(y_int)) == 2 else None
    tp = int(np.sum((preds == 1) & (y_int == 1)))
    tn = int(np.sum((preds == 0) & (y_int == 0)))
    fp = int(np.sum((preds == 1) & (y_int == 0)))
    fn = int(np.sum((preds == 0) & (y_int == 1)))
    sensitivity = round(100.0 * tp / max(1, tp + fn), 2)
    specificity = round(100.0 * tn / max(1, tn + fp), 2)
    brier = round(float(np.mean((probs - y_int) ** 2)), 4)
    return {
        "loss": round(loss, 4),
        "accuracy": round(float(accuracy_score(y_int, preds)) * 100, 2),
        "precision": round(float(precision_score(y_int, preds, zero_division=0)) * 100, 2),
        "recall": sensitivity,
        "sensitivity": sensitivity,
        "specificity": specificity,
        "f1_score": round(float(f1_score(y_int, preds, zero_division=0)) * 100, 2),
        "roc_auc": auc,
        "brier_score": brier,
        "confusion_matrix": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "samples": int(len(y_int)),
    }


def compute_subgroup_fairness(x: np.ndarray, y: np.ndarray, parameters: np.ndarray,
                              group_feature_idx: int = 1, group_labels: Optional[Dict[int, str]] = None) -> Dict[str, Any]:
    """Computes subgroup accuracy, sensitivity, and specificity (default index 1 = sex)."""
    labels = group_labels or {0: "group_0_female", 1: "group_1_male"}
    groups = {}
    for g_val, g_name in labels.items():
        mask = np.isclose(x[:, group_feature_idx], float(g_val))
        if int(np.sum(mask)) >= 5:
            groups[g_name] = evaluate_parameters(x[mask], y[mask], parameters)
    acc_vals = [g["accuracy"] for g in groups.values()]
    gap = round(max(acc_vals) - min(acc_vals), 2) if len(acc_vals) >= 2 else None
    return {"subgroups": groups, "accuracy_parity_gap_pct": gap}


MODELS_ARCHIVE_DIR = os.path.join(os.path.dirname(__file__), "models")


def archive_global_model(payload: Dict[str, Any], archive_dir: str = MODELS_ARCHIVE_DIR) -> str:
    os.makedirs(archive_dir, exist_ok=True)
    rnd = int(payload.get("round") or 0)
    out_path = os.path.join(archive_dir, f"global_round_{rnd}.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    return out_path


def list_archived_models(archive_dir: str = MODELS_ARCHIVE_DIR) -> List[Dict[str, Any]]:
    if not os.path.isdir(archive_dir):
        return []
    out = []
    for fn in sorted(os.listdir(archive_dir)):
        if not (fn.startswith("global_round_") and fn.endswith(".json")):
            continue
        p = os.path.join(archive_dir, fn)
        try:
            with open(p, "r", encoding="utf-8") as f:
                m = json.load(f)
            out.append({
                "file": fn,
                "round": m.get("round"),
                "held_out_accuracy": m.get("held_out_accuracy"),
                "roc_auc": m.get("roc_auc"),
                "f1_score": m.get("f1_score"),
                "global_model_hash": m.get("global_model_hash"),
                "blockchain_block": m.get("blockchain_block"),
                "on_chain": bool(m.get("on_chain", False)),
                "participating_hospitals": m.get("participating_hospitals", []),
                "updated_at": m.get("updated_at"),
            })
        except Exception:
            pass
    return out


def rollback_global_model(round_num: int, archive_dir: str = MODELS_ARCHIVE_DIR, target_path: str = GLOBAL_MODEL_PATH) -> Dict[str, Any]:
    snap_path = os.path.join(archive_dir, f"global_round_{int(round_num)}.json")
    if not os.path.isfile(snap_path):
        raise FileNotFoundError(f"Archived global model for Round #{round_num} not found.")
    with open(snap_path, "r", encoding="utf-8") as f:
        payload = json.load(f)
    vec = np.asarray(payload["coefficients"] + [payload.get("intercept", 0.0)], dtype=np.float64)
    recomputed = hash_parameters(vec)
    recorded = str(payload.get("global_model_hash") or "")
    if not recorded or recomputed.lower() != recorded.lower():
        raise ValueError("Archived model SHA-256 verification failed — rollback aborted.")
    with open(target_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    return {"round": int(round_num), "global_model_hash": recomputed, "verified": True}


def train_local_dp_logistic(
    x_train: np.ndarray,
    y_train: np.ndarray,
    initial_parameters: Optional[np.ndarray] = None,
    steps: int = DEFAULT_LOCAL_STEPS,
    epsilon: float = 1.0,
    learning_rate: float = DP_LEARNING_RATE,
    clip_norm: float = DP_CLIP_NORM,
    delta: float = DP_DELTA,
    total_dp_steps: Optional[int] = None,
) -> Dict[str, Any]:
    """Trains the canonical logistic regression locally using DP-SGD."""
    if len(y_train) < 2:
        raise ValueError("Hospital has insufficient local training data (minimum 2 labeled records).")
    params = np.zeros(NUM_PARAMS, dtype=np.float64) if initial_parameters is None else np.asarray(initial_parameters, dtype=np.float64).copy()
    if params.shape != (NUM_PARAMS,):
        raise ValueError(f"Expected parameter shape ({NUM_PARAMS},), got {params.shape}")

    composed_steps = total_dp_steps if total_dp_steps else steps
    noise_multiplier = calibrate_noise_multiplier(float(epsilon), composed_steps, delta)
    achieved_epsilon = epsilon_from_gaussian_rdp(noise_multiplier, composed_steps, delta)
    rng = random.SystemRandom()

    for _ in range(steps):
        grad = clip_and_average_gradients(x_train, y_train, params, clip_norm)
        noise_std = learning_rate * noise_multiplier * (2.0 * clip_norm / len(y_train))
        noise = np.asarray([rng.gauss(0.0, noise_std) for _ in params], dtype=np.float64)
        params = params - learning_rate * grad + noise

    update_hash = hash_parameters(params)
    metrics = evaluate_parameters(x_train, y_train, params)
    step_rdp = compute_step_rdp_vector(noise_multiplier, steps)
    return {
        "parameters": params,
        "update_hash": update_hash,
        "noise_multiplier": round(noise_multiplier, 4),
        "noise_scale_sigma": round(learning_rate * noise_multiplier * (2.0 * clip_norm / len(y_train)), 5),
        "target_epsilon": float(epsilon),
        "epsilon": float(epsilon),
        "achieved_epsilon": round(achieved_epsilon, 4),
        "step_achieved_epsilon": round(epsilon_from_rdp_vector(step_rdp, delta), 4),
        "rdp_vector": step_rdp.tolist(),
        "delta": delta,
        "steps": steps,
        "metrics": metrics,
    }


def fedavg_weighted(updates: List[Tuple[int, np.ndarray]]) -> np.ndarray:
    """Computes sample-count weighted Federated Averaging across verified hospital updates."""
    if not updates:
        raise ValueError("No verified hospital updates to aggregate.")
    total_samples = sum(n for n, _ in updates)
    if total_samples <= 0:
        raise ValueError("Total sample count must be positive.")
    agg = np.zeros(NUM_PARAMS, dtype=np.float64)
    for n, params in updates:
        arr = np.asarray(params, dtype=np.float64)
        if arr.shape != (NUM_PARAMS,):
            raise ValueError(f"Mismatched hospital update shape: {arr.shape}")
        agg += (n / total_samples) * arr
    return agg


# ==========================================
# TLS CERTIFICATE GENERATION (FOR FLOWER gRPC)
# ==========================================
CERTS_DIR = os.path.join(os.path.dirname(__file__), "certs")
CKKS_POLY_MODULUS_DEGREE = 8192
CKKS_COEFF_MOD_BIT_SIZES = [60, 40, 40, 60]
CKKS_GLOBAL_SCALE = 2 ** 40


def ensure_fl_tls_certs(certs_dir: str = CERTS_DIR) -> Dict[str, str]:
    """
    Generates a local Root CA + TLS server certificate (SAN: localhost, 127.0.0.1)
    if not already present. Used to enforce real certificate-verified TLS on Flower gRPC.
    """
    import datetime as _dt
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    os.makedirs(certs_dir, exist_ok=True)
    ca_cert_p = os.path.join(certs_dir, "ca.crt")
    ca_key_p = os.path.join(certs_dir, "ca.key")
    srv_cert_p = os.path.join(certs_dir, "server.crt")
    srv_key_p = os.path.join(certs_dir, "server.key")

    if all(os.path.isfile(p) for p in (ca_cert_p, ca_key_p, srv_cert_p, srv_key_p)):
        return {"ca_cert": ca_cert_p, "server_cert": srv_cert_p, "server_key": srv_key_p}

    now = _dt.datetime.now(_dt.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureHealth-FL-Local-CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    san = x509.SubjectAlternativeName([
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
    ])
    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=365))
        .add_extension(san, critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    with open(ca_key_p, "wb") as f:
        f.write(ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    with open(ca_cert_p, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    with open(srv_key_p, "wb") as f:
        f.write(srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    with open(srv_cert_p, "wb") as f:
        f.write(srv_cert.public_bytes(serialization.Encoding.PEM))

    return {"ca_cert": ca_cert_p, "server_cert": srv_cert_p, "server_key": srv_key_p}


# ==========================================
# CKKS KEY CUSTODY SEPARATION (TENSEAL)
# ==========================================
def ensure_ckks_contexts(certs_dir: str = CERTS_DIR) -> Dict[str, str]:
    """
    Creates separated CKKS contexts:
    - ckks_public.ctx: safe to distribute to hospital Flower clients (NO secret key)
    - ckks_secret.ctx: held ONLY by the key custodian for aggregate-only decryption
    """
    import tenseal as ts

    os.makedirs(certs_dir, exist_ok=True)
    pub_path = os.path.join(certs_dir, "ckks_public.ctx")
    sec_path = os.path.join(certs_dir, "ckks_secret.ctx")
    if os.path.isfile(pub_path) and os.path.isfile(sec_path):
        return {"public_ctx": pub_path, "secret_ctx": sec_path}

    sec_ctx = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=CKKS_POLY_MODULUS_DEGREE,
        coeff_mod_bit_sizes=CKKS_COEFF_MOD_BIT_SIZES,
    )
    sec_ctx.global_scale = CKKS_GLOBAL_SCALE
    sec_ctx.generate_galois_keys()

    pub_ctx = sec_ctx.copy()
    pub_ctx.make_context_public()

    with open(sec_path, "wb") as f:
        f.write(sec_ctx.serialize(save_secret_key=True))
    with open(pub_path, "wb") as f:
        f.write(pub_ctx.serialize(save_secret_key=False))

    return {"public_ctx": pub_path, "secret_ctx": sec_path}


def load_ckks_public_context(certs_dir: str = CERTS_DIR):
    import tenseal as ts
    paths = ensure_ckks_contexts(certs_dir)
    with open(paths["public_ctx"], "rb") as f:
        return ts.context_from(f.read())


def load_ckks_secret_context(certs_dir: str = CERTS_DIR):
    import tenseal as ts
    paths = ensure_ckks_contexts(certs_dir)
    with open(paths["secret_ctx"], "rb") as f:
        return ts.context_from(f.read())


def ckks_encrypt_vector(pub_ctx, vector: np.ndarray) -> bytes:
    import tenseal as ts
    vec = np.asarray(vector, dtype=np.float64).tolist()
    return ts.ckks_vector(pub_ctx, vec).serialize()


def ckks_hash_ciphertext(ct_bytes: bytes) -> str:
    return "0x" + hashlib.sha256(ct_bytes).hexdigest()


def ckks_homomorphic_fedavg(pub_ctx, secret_ctx, items: List[Tuple[int, bytes]]) -> np.ndarray:
    """
    Computes weighted FedAvg directly over serialized CKKS ciphertexts.
    Individual client vectors are NEVER decrypted — only the final aggregate sum is decrypted.
    Trust assumption: local demo stores the custodian secret key on the same host; production
    requires external HSM/KMS or threshold multi-party decryption.
    """
    import tenseal as ts
    if not items:
        raise ValueError("No CKKS ciphertexts to aggregate.")
    total = sum(int(n) for n, _ in items)
    if total <= 0:
        raise ValueError("Total sample count must be positive.")
    agg_ct = None
    MAX_CKKS_CT_BYTES = 10 * 1024 * 1024  # 10 MB per client ciphertext DoS guard
    MAX_PARAM_ABS = 1e4
    for n, ct_bytes in items:
        if not ct_bytes or len(ct_bytes) < 64 or len(ct_bytes) > MAX_CKKS_CT_BYTES:
            raise ValueError("Invalid or oversized CKKS ciphertext.")
        enc_vec = ts.ckks_vector_from(pub_ctx, ct_bytes)
        weighted = enc_vec * float(n / total)
        agg_ct = weighted if agg_ct is None else (agg_ct + weighted)
    decrypted = np.asarray(agg_ct.decrypt(secret_ctx.secret_key()), dtype=np.float64)
    if decrypted.shape[0] < NUM_PARAMS:
        raise ValueError(f"Unexpected decrypted CKKS vector length: {decrypted.shape[0]}")
    out = decrypted[:NUM_PARAMS]
    if not np.all(np.isfinite(out)):
        raise ValueError("Poisoned/corrupt CKKS aggregate rejected (contains NaN or Inf).")
    if float(np.max(np.abs(out))) > MAX_PARAM_ABS:
        raise ValueError(f"Anomalous CKKS aggregate magnitude rejected (max |w| > {MAX_PARAM_ABS}).")
    return out


# ==========================================
# PER-HOSPITAL UNIQUE ETHEREUM IDENTITIES & ECDSA SIGNING
# ==========================================
# Maps each hospital to distinct deterministic Ganache HD indices (deployer is ALWAYS index 0).
# Private keys are NEVER printed/logged and are stored only in gitignored fl_core/certs/.
HOSPITAL_NODE_HD_INDEX = {
    "HOSP-METRO-01": 1,
    "HOSP-APOLLO-02": 2,
    "HOSP-ASTER-03": 3,
    "HOSP-CITY-04": 4,
}
HOSPITAL_CMO_HD_INDEX = {
    "HOSP-METRO-01": 5,
    "HOSP-APOLLO-02": 6,
    "HOSP-ASTER-03": 7,
    "HOSP-CITY-04": 8,
}
DEFAULT_GANACHE_MNEMONIC = "myth like bonus scare over problem client lizard pioneer submit female collect"


def get_shc_env() -> str:
    return (os.environ.get("SHC_ENV") or os.environ.get("APP_ENV") or os.environ.get("FLASK_ENV") or "production").strip().lower()


def ensure_hospital_eth_keys(certs_dir: str = CERTS_DIR) -> Dict[str, Dict[str, Dict[str, str]]]:
    """
    Loads explicitly provisioned hospital Ethereum keys from `hospital_eth_keys.json` (never overwrites).
    In production/staging (or when `ALLOW_DEV_MNEMONIC=1` is NOT explicitly set in development),
    missing keys FAIL CLOSED instead of deriving predictable keys from the public Ganache mnemonic.
    Private keys and mnemonics are NEVER logged.
    """
    from eth_account import Account

    os.makedirs(certs_dir, exist_ok=True)
    key_file = os.path.join(certs_dir, "hospital_eth_keys.json")
    if os.path.isfile(key_file) and os.path.getsize(key_file) > 0:
        with open(key_file, "r", encoding="utf-8") as f:
            return json.load(f)

    env = get_shc_env()
    allow_dev_mnemonic = (
        env in ("development", "dev", "local")
        and os.environ.get("ALLOW_DEV_MNEMONIC", "0") == "1"
    )
    if not allow_dev_mnemonic:
        raise RuntimeError(
            f"Hospital Ethereum keys missing at '{key_file}' and predictable dev mnemonic fallback is "
            f"DISABLED (SHC_ENV={env}). Provision explicit institutional keys or set "
            "SHC_ENV=development and ALLOW_DEV_MNEMONIC=1 strictly for local development."
        )

    Account.enable_unaudited_hdwallet_features()
    mnemonic = os.environ.get("GANACHE_MNEMONIC", DEFAULT_GANACHE_MNEMONIC).strip()
    nodes: Dict[str, Dict[str, str]] = {}
    cmos: Dict[str, Dict[str, str]] = {}
    for hid, idx in HOSPITAL_NODE_HD_INDEX.items():
        acct = Account.from_mnemonic(mnemonic, account_path=f"m/44'/60'/0'/0/{idx}")
        nodes[hid] = {"address": acct.address, "private_key": "0x" + acct.key.hex().replace("0x", "")}
    for hid, idx in HOSPITAL_CMO_HD_INDEX.items():
        acct = Account.from_mnemonic(mnemonic, account_path=f"m/44'/60'/0'/0/{idx}")
        cmos[hid] = {"address": acct.address, "private_key": "0x" + acct.key.hex().replace("0x", "")}

    data = {"nodes": nodes, "cmos": cmos}
    with open(key_file, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return data


def get_public_hospital_identities(certs_dir: str = CERTS_DIR) -> Dict[str, Dict[str, Dict[str, str]]]:
    """Returns ONLY public Ethereum addresses (safe to log or store in deployed_contract.json)."""
    keys = ensure_hospital_eth_keys(certs_dir)
    return {
        "nodes": {hid: v["address"] for hid, v in keys["nodes"].items()},
        "cmos": {hid: v["address"] for hid, v in keys["cmos"].items()},
    }


def _to_b32(hex_str: str) -> bytes:
    clean = str(hex_str or "").replace("0x", "").strip()
    return bytes.fromhex(clean.rjust(64, "0")[:64])


def compute_cmo_approval_digest(chain_id: int, contract_address: str, round_num: int,
                                hospital_id: str, doctor_id: str, head_doctor_id: str,
                                model_hash: str) -> bytes:
    """Matches SecureHealthRegistry.computeApprovalDigest(...) bit-for-bit."""
    from web3 import Web3
    return Web3.solidity_keccak(
        ["uint256", "address", "uint256", "string", "string", "string", "bytes32"],
        [int(chain_id), Web3.to_checksum_address(contract_address), int(round_num),
         str(hospital_id), str(doctor_id), str(head_doctor_id), _to_b32(model_hash)],
    )


def sign_cmo_approval(cmo_private_key: str, chain_id: int, contract_address: str,
                      round_num: int, hospital_id: str, doctor_id: str,
                      head_doctor_id: str, model_hash: str) -> bytes:
    """Produces a real 65-byte EIP-191 ECDSA signature verifiable by Solidity ecrecover."""
    from eth_account import Account
    from eth_account.messages import encode_defunct
    digest = compute_cmo_approval_digest(chain_id, contract_address, round_num, hospital_id, doctor_id, head_doctor_id, model_hash)
    signed = Account.sign_message(encode_defunct(primitive=digest), private_key=cmo_private_key)
    return bytes(signed.signature)


def verify_cmo_approval(expected_cmo_address: str, signature: bytes, chain_id: int,
                        contract_address: str, round_num: int, hospital_id: str,
                        doctor_id: str, head_doctor_id: str, model_hash: str) -> bool:
    from eth_account import Account
    from eth_account.messages import encode_defunct
    if not expected_cmo_address or not signature or len(signature) != 65:
        return False
    try:
        digest = compute_cmo_approval_digest(chain_id, contract_address, round_num, hospital_id, doctor_id, head_doctor_id, model_hash)
        recovered = Account.recover_message(encode_defunct(primitive=digest), signature=signature)
        return recovered.lower() == expected_cmo_address.lower()
    except Exception:
        return False


def compute_cmo_extended_digest(chain_id: int, contract_address: str, round_num: int,
                                hospital_id: str, node_address: str, doctor_id: str,
                                head_doctor_id: str, challenge_nonce: str,
                                expires_at: str, model_hash: str) -> bytes:
    """Extended approval digest binding node address, challenge nonce, and expiry to the update."""
    from web3 import Web3
    return Web3.solidity_keccak(
        ["uint256", "address", "uint256", "string", "address", "string", "string", "string", "string", "bytes32"],
        [
            int(chain_id), Web3.to_checksum_address(contract_address), int(round_num),
            str(hospital_id), Web3.to_checksum_address(node_address), str(doctor_id),
            str(head_doctor_id), str(challenge_nonce), str(expires_at), _to_b32(model_hash),
        ],
    )


def sign_cmo_extended_approval(cmo_private_key: str, chain_id: int, contract_address: str,
                               round_num: int, hospital_id: str, node_address: str,
                               doctor_id: str, head_doctor_id: str, challenge_nonce: str,
                               expires_at: str, model_hash: str) -> bytes:
    from eth_account import Account
    from eth_account.messages import encode_defunct
    digest = compute_cmo_extended_digest(
        chain_id, contract_address, round_num, hospital_id, node_address,
        doctor_id, head_doctor_id, challenge_nonce, expires_at, model_hash,
    )
    return bytes(Account.sign_message(encode_defunct(primitive=digest), private_key=cmo_private_key).signature)


def verify_cmo_extended_approval(expected_cmo_address: str, signature: bytes, chain_id: int,
                                 contract_address: str, round_num: int, hospital_id: str,
                                 node_address: str, doctor_id: str, head_doctor_id: str,
                                 challenge_nonce: str, expires_at: str, model_hash: str) -> bool:
    from eth_account import Account
    from eth_account.messages import encode_defunct
    if not expected_cmo_address or not signature or len(signature) != 65:
        return False
    try:
        digest = compute_cmo_extended_digest(
            chain_id, contract_address, round_num, hospital_id, node_address,
            doctor_id, head_doctor_id, challenge_nonce, expires_at, model_hash,
        )
        recovered = Account.recover_message(encode_defunct(primitive=digest), signature=signature)
        return recovered.lower() == expected_cmo_address.lower()
    except Exception:
        return False


def sign_client_challenge(node_private_key: str, nonce: str, round_num: int,
                          hospital_id: str, doctor_id: str, ciphertext_hash: str) -> bytes:
    """Hospital client authenticates itself on Flower gRPC by signing the server's fresh challenge nonce."""
    from eth_account import Account
    from eth_account.messages import encode_defunct
    from web3 import Web3
    digest = Web3.solidity_keccak(
        ["string", "uint256", "string", "string", "bytes32"],
        [str(nonce), int(round_num), str(hospital_id), str(doctor_id), _to_b32(ciphertext_hash)],
    )
    return bytes(Account.sign_message(encode_defunct(primitive=digest), private_key=node_private_key).signature)


def verify_client_challenge(expected_node_address: str, signature: bytes, nonce: str,
                            round_num: int, hospital_id: str, doctor_id: str,
                            ciphertext_hash: str) -> bool:
    from eth_account import Account
    from eth_account.messages import encode_defunct
    from web3 import Web3
    if not expected_node_address or not nonce or not signature or len(signature) != 65:
        return False
    try:
        digest = Web3.solidity_keccak(
            ["string", "uint256", "string", "string", "bytes32"],
            [str(nonce), int(round_num), str(hospital_id), str(doctor_id), _to_b32(ciphertext_hash)],
        )
        recovered = Account.recover_message(encode_defunct(primitive=digest), signature=signature)
        return recovered.lower() == expected_node_address.lower()
    except Exception:
        return False

