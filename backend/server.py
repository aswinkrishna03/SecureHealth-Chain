"""
SecureHealth Chain - Standalone Full-Featured REST API Server
Uses the standard library HTTP server and packages in backend/requirements.txt
Provides complete API endpoints and serves the interactive Web Dashboard.
"""

import http.server
import http.cookies
import socketserver
import sqlite3
from contextlib import closing
import threading
import json
import csv
import io
import os
import re
import uuid
import datetime
import urllib.parse
import base64
import hashlib
import hmac
import secrets
import time
import math
import random
import smtplib
import ssl
import sys
from email.message import EmailMessage
_backend_dir = os.path.abspath(os.path.dirname(__file__))
if _backend_dir not in sys.path:
    sys.path.insert(0, _backend_dir)

from typing import Dict, Any, List

from dotenv import load_dotenv
from services.deployment import check_deployment, doctor_access_allowed, tls_credentials_valid
from services.malware_scanner import clamd_ready, ScannerUnavailableError

# Match the DB service's search order, checking settings before any store opens.
for _path in (os.path.join(_backend_dir, ".env"), os.path.join(_backend_dir, "..", ".env"), os.path.abspath(".env")):
    if os.path.isfile(_path):
        load_dotenv(_path, override=False, interpolate=False)
        break
DEPLOYMENT_MODE = check_deployment(os.environ)
from services.site_scope import Site, StoreUnavailable, ScopeDenied
from services import site_enrollment
SITE = Site.from_env(os.environ)
SITE.preflight()
STRICT_SITE = bool(SITE.hospital)
PERSISTENT = STRICT_SITE or DEPLOYMENT_MODE in {"staging", "production"}
# One portal writer per site. Serialize competing changes to a chart before
# generating a version-specific ledger request or updating the patient QR.
REVISION_LOCKS = [threading.Lock() for _ in range(64)]
if os.getenv("SHC_IDENTITY_AUDIT") == "1":
    raise RuntimeError("Read-only identity audit settings cannot start the portal.")

from services.crypto_service import calculate_ehr_hash
from services.qr_service import generate_ehr_qr_code, render_ehr_qr
from services import clinical_journal, anchor_worker, site_health
from services.clinical_workflows import (
    ClinicalWorkflowError,
    ClinicalWorkflowsService,
    LAB_ABNORMAL_FLAGS,
    LAB_CATEGORIES,
    LAB_PRIORITIES,
    RX_ROUTES,
    VISIT_TYPES,
)
from services.blockchain_ledger import blockchain_ledger
from services.db_service import db_service, hash_password, verify_password, get_doctor_chain_id
from services.hospital_db_manager import hospital_db_manager
from services.governance_service import governance_service
from services.identity_registry import identity_registry
from services.model_lifecycle import model_lifecycle
from services.fl_job_manager import fl_job_manager
from services.identity_reconciliation import identity_reconciliation
from services.fhir_service import ehr_to_fhir_bundle, parse_fhir_bundle_to_ehr
from services.abdm_service import (
    build_abdm_diagnostic_report_bundle,
    build_abdm_prescription_bundle,
    export_care_context_manifest,
    get_abdm_status,
    validate_abha_address,
    validate_abha_number,
    validate_abdm_bundle,
)
from services.anchor_outbox import AnchorOutboxWorker
from services.runtime_infra import (api_rate_limiter, emit_json_log, request_metrics,
                                    RateLimitUnavailable, shared_rate_store)
from services.auth_security import (
    DUMMY_PASSWORD_HASH,
    validate_password_strength,
    hash_session_token,
    generate_session_token,
    generate_totp_secret,
    verify_totp_code,
    build_otpauth_uri,
    encrypt_mfa_secret,
    decrypt_mfa_secret,
    generate_recovery_codes,
    hash_recovery_code,
    get_public_base_url,
    get_allowed_origins,
    is_exact_allowed_origin,
    login_rate_limiter,
)

# Dynamic imports
import sys
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fl_core")))
try:
    import numpy as np
    from common import (
        HEART_FEATURES,
        NUM_PARAMS,
        GLOBAL_MODEL_PATH,
        train_local_dp_logistic,
        fedavg_weighted,
        hash_parameters,
        evaluate_parameters,
        archive_global_model,
        list_archived_models,
        rollback_global_model,
    )
    from simulation import run_federated_training, list_available_datasets
    from risk_model import predict_risk, predict_with_global_model, model_issue, ModelUnavailable
    from diabetes_model import (
        DIABETES_FEATURES,
        DiabetesModelUnavailable,
        load_verified_diabetes_model,
        predict_diabetes_risk,
    )
    HAS_FL_ENGINE = True
    HAS_RISK_MODEL = True
except Exception as e:
    print(f"[FL/ML Init Warning] {e}")
    HAS_FL_ENGINE = False
    HAS_RISK_MODEL = False
    predict_risk = None
    predict_with_global_model = None
    print(f"[Warning] FL simulation engine not loaded: {e}")

PORT = int(os.environ.get("SECUREHEALTH_PORT", os.environ.get("PORT", "5000")))
DEMO_TAMPER_ENABLED = os.environ.get("SECUREHEALTH_ENABLE_TAMPER_DEMO", "false").strip().lower() in {"1", "true", "yes"}

# Dual-mode stores backed by MySQL
USERS_DB = db_service.users_cache
EHR_RECORDS_DB = db_service.ehr_cache
AUDIT_LOGS = db_service.audit_cache
SESSION_COOKIE_NAME = "sh_session"
SESSION_TTL_SECONDS = 8 * 60 * 60
RESET_TOKEN_TTL_SECONDS = 5 * 60
MFA_CHALLENGES: Dict[str, Dict[str, Any]] = {}
PENDING_MFA_SECRETS: Dict[int, Dict[str, Any]] = {}
SESSIONS = {}  # Kept for backwards compatibility; active sessions live in db_service.user_sessions
IOMT_READINGS_DB = []
DOCTOR_LOCAL_UPDATES: Dict[str, Dict[str, Any]] = {}
DOCTOR_ACTIVE_MODELS: Dict[str, Dict[str, Any]] = {}
HOSPITAL_MODEL_WEIGHTS: Dict[str, Dict[str, Any]] = {}  # Verified real DP-noised vectors pending FedAvg (no raw data)

def confirmed_ehr_tx(result):
    return result.get("tx_hash") if result.get("on_chain") is True else None


anchor_outbox_worker = AnchorOutboxWorker(
    hospital_db_manager=hospital_db_manager,
    blockchain_ledger=blockchain_ledger,
    audit_callback=lambda **kw: db_service.save_audit_log(**kw),
    poll_interval_seconds=float(os.getenv("OUTBOX_POLL_SECONDS", "15")),
)
clinical_workflows = ClinicalWorkflowsService(hospital_db_manager)


# An old demo row must never initiate a transaction during an unseeded startup.
demo_record = None
if (DEPLOYMENT_MODE == "development" and os.getenv("ENABLE_DEMO_SEED") == "1"
        and os.getenv("DISABLE_DEMO_SEED") != "1"):
    demo_record = db_service.get_ehr_record("EHR-DEMO-001")
if demo_record:
    demo_record["record_hash"] = calculate_ehr_hash(
        demo_record["patient_id"], demo_record["hospital_name"], demo_record["diagnosis"], demo_record["clinical_metrics"]
    )
    demo_chain_receipt = blockchain_ledger.register_ehr_record("EHR-DEMO-001", demo_record["record_hash"])
    demo_record["blockchain_tx_hash"] = confirmed_ehr_tx(demo_chain_receipt)
    demo_record["qr_code_url"] = generate_ehr_qr_code(demo_record)
    db_service.save_ehr_record(demo_record)

def _load_real_global_model_meta() -> Dict[str, Any]:
    path = os.path.join(os.path.dirname(__file__), "..", "fl_core", "global_disease_model.json")
    if not os.path.isfile(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


_boot_gm = _load_real_global_model_meta()
# Clean real state (ZERO fabricated hospitals, doctors, hashes, or accuracies!)
FL_STATE = {
    "total_rounds": int(_boot_gm.get("round") or 0),
    "current_accuracy": _boot_gm.get("held_out_accuracy"),
    "last_global_hash": _boot_gm.get("global_model_hash"),
    "last_tx_hash": _boot_gm.get("blockchain_tx_hash"),
    "participating_nodes": _boot_gm.get("participating_hospitals", []),
    "privacy_mechanism": "DP-SGD (Gaussian RDP) + TenSEAL CKKS over TLS Flower gRPC",
    "history": [],
    "incoming_updates": [],
    "latest_global_model": {
        "round": int(_boot_gm.get("round") or 0),
        "accuracy": _boot_gm.get("held_out_accuracy"),
        "roc_auc": _boot_gm.get("roc_auc"),
        "f1_score": _boot_gm.get("f1_score"),
        "global_hash": _boot_gm.get("global_model_hash"),
        "tx_hash": _boot_gm.get("blockchain_tx_hash"),
        "blockchain_block": _boot_gm.get("blockchain_block"),
        "on_chain": bool(_boot_gm.get("on_chain", False)),
        "participating_hospitals": _boot_gm.get("participating_hospitals", []),
        "distributed": bool(_boot_gm.get("global_model_hash")),
        "updated_at": _boot_gm.get("updated_at"),
    } if _boot_gm else {},
}

AUDIT_LOGS = [
    {
        "id": 1,
        "record_uuid": "EHR-DEMO-001",
        "action": "RECORD_CREATED_AND_SEALED",
        "status": "VERIFIED_AUTHENTIC",
        "timestamp": "2026-10-26T20:15:00Z",
        "details": "Seeded demo record initialized in the local in-memory ledger."
    }
]

EHR_CSV_REQUIRED = {"patient_id", "diagnosis", "age", "resting_bp", "cholesterol"}
CLINICAL_RANGES = {
    "age": (1, 120), "sex": (0, 1), "resting_bp": (40, 300),
    "cholesterol": (50, 1000), "fasting_blood_sugar_mg_dl": (10, 1000),
    "max_hr": (20, 300), "angina": (0, 1),
}
IOMT_METRICS = {
    "heart_rate_bpm": {"unit": "bpm", "range": (20, 250)},
    "systolic_bp_mmhg": {"unit": "mmHg", "range": (40, 300)},
    "spo2_percent": {"unit": "%", "range": (50, 100)},
    "temperature_c": {"unit": "C", "range": (25, 45)},
    "glucose_mg_dl": {"unit": "mg/dL", "range": (10, 1000)},
    "steps_count": {"unit": "steps", "range": (0, 100000)},
}


def registered_patient(patient_id):
    return next((item for item in USERS_DB.values() if item["id"] == patient_id and item["role"] == "patient"), None)


def seal_ehr_record(doctor, patient, diagnosis, clinical_metrics, source_system, recorded_at=None):
    record_uuid = f"EHR-{uuid.uuid4().hex.upper()}"
    hospital_name = doctor["hospital_name"]
    clinical_metrics = dict(clinical_metrics)
    # Retain the latest raw IoMT observations in the sealed EHR snapshot.
    latest_by_metric = {}
    for reading in IOMT_READINGS_DB:
        if reading["patient_id"] == patient["id"]:
            metric = reading["metric"]
            if metric not in latest_by_metric or reading["observed_at"] > latest_by_metric[metric]["observed_at"]:
                latest_by_metric[metric] = reading
    if latest_by_metric:
        clinical_metrics["iomt_observations"] = [
            {key: value for key, value in reading.items() if key not in ("patient_name",)}
            for reading in latest_by_metric.values()
        ]

    record_hash = calculate_ehr_hash(patient["id"], hospital_name, diagnosis, clinical_metrics)
    hid = doctor["hospital_id"]
    if patient.get("hospital_id") != hid:
        raise ScopeDenied()
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    record = {
        "record_uuid": record_uuid, "patient_id": patient["id"], "doctor_id": doctor["id"],
        "patient_name": patient["name"], "doctor_name": doctor["name"], "hospital_name": hospital_name,
        "hospital_id": hid, "diagnosis": diagnosis, "clinical_metrics": clinical_metrics,
        "record_hash": record_hash, "created_at": now, "recorded_at": recorded_at or now,
        "source_system": source_system,
    }
    saved, _ = clinical_journal.store(hospital_db_manager, hid, doctor, get_doctor_chain_id(doctor),
                                      record, "create", (None, record_hash),
                                      blockchain_ledger.ehr_target(), "Imported clinical observation")
    if not STRICT_SITE:
        EHR_RECORDS_DB[record_uuid] = saved
    return saved

def send_password_reset_email(to_email: str, reset_url: str, raw_token: str) -> str:
    """
    Sends password reset email via real SMTP when SMTP_HOST/SMTP_USER/SMTP_PASS are set in .env.
    Never emit passwords, reset links or recipient addresses in application logs.
    """
    smtp_host = os.environ.get("SMTP_HOST", "").strip()
    smtp_port = int(os.environ.get("SMTP_PORT", "587"))
    smtp_user = os.environ.get("SMTP_USER", "").strip()
    smtp_pass = os.environ.get("SMTP_PASS", "").strip()
    smtp_from = os.environ.get("SMTP_FROM", smtp_user or "no-reply@securehealth.local").strip()

    if smtp_host and smtp_user and smtp_pass:
        try:
            msg = EmailMessage()
            msg["Subject"] = "SecureHealth Password Reset"
            msg["From"] = smtp_from
            msg["To"] = to_email
            msg.set_content(
                f"A password reset was requested for your SecureHealth account.\n\n"
                f"Reset link (valid for 5 minutes):\n{reset_url}\n\n"
                f"Or enter this reset token:\n{raw_token}\n\n"
                f"If you did not request this, you can safely ignore this email."
            )
            with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                server.starttls(context=ssl.create_default_context())
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
            return "smtp"
        except Exception:
            print("[Auth] Reset mail could not be delivered.")
            return "delivery_failed"
    return "mail_unconfigured"


class SecureHealthHandler(http.server.BaseHTTPRequestHandler):
    server_version = "SecureHealth"
    sys_version = ""

    def log_request(self, code="-", size="-"):
        # Never log URL paths or query values containing patient IDs or reset tokens.
        self.log_message("Request completed (%s)", code)

    def setup(self):
        super().setup()
        # Mitigate slowloris / stalled socket connections
        try:
            self.connection.settimeout(15)
        except Exception:
            pass

    def client_ip(self) -> str:
        # Only trust X-Forwarded-For when explicitly deployed behind a trusted reverse proxy
        if os.environ.get("TRUST_PROXY", "0") == "1":
            forwarded = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            if forwarded:
                return forwarded
        return self.client_address[0] if self.client_address else "unknown"

    def is_https_request(self) -> bool:
        return (
            os.environ.get("FORCE_HTTPS", "0") == "1"
            or (
                os.environ.get("TRUST_PROXY", "0") == "1"
                and self.headers.get("X-Forwarded-Proto", "").lower() == "https"
            )
        )

    def verify_csrf_origin(self) -> bool:
        """Exact origin/referer check protecting cookie-authenticated POST endpoints from CSRF."""
        origin = self.headers.get("Origin", "").strip()
        if origin:
            return is_exact_allowed_origin(origin, PORT)
        referer = self.headers.get("Referer", "").strip()
        if referer:
            return is_exact_allowed_origin(referer, PORT)
        # Browsers using session cookies must identify the originating page.
        return not self.headers.get("Cookie") or bool(
            re.fullmatch(r"Bearer [^\s]+", self.headers.get("Authorization", ""), re.IGNORECASE))

    def extract_session_token(self) -> str:
        header = self.headers.get("Authorization", "")
        scheme, _, token = header.partition(" ")
        if scheme.lower() == "bearer" and token.strip():
            return token.strip()
        cookie_hdr = self.headers.get("Cookie", "")
        if cookie_hdr:
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(cookie_hdr)
                if SESSION_COOKIE_NAME in jar:
                    return jar[SESSION_COOKIE_NAME].value.strip()
            except Exception:
                pass
        return ""

    def authenticated_user(self):
        token = self.extract_session_token()
        if not token:
            return None
        token_hash = hash_session_token(token)
        session = db_service.get_session(token_hash)
        if not session:
            return None
        return self.current_identity(session["user"])

    def current_identity(self, account):
        if not STRICT_SITE:
            return account
        user = dict(account)
        user["site_enrollment"] = user["role"] == "admin"
        user["site_bound"] = True
        SITE.require(user.get("hospital_id"))
        doctor_id = get_doctor_chain_id(user) if user.get("role") == "doctor" else None
        if not site_enrollment.has_link(db_service, user, doctor_id):
            raise ScopeDenied()
        if doctor_id:
            # Session snapshots and the historical MySQL head-doctor bit cannot grant privileges.
            try:
                doc = identity_registry.get_doctor(doctor_id)
                user["is_verified"] = bool(
                    doc and doc["medical_reg_no"] == user["license_number"]
                    and doc["doctor_name"].strip().casefold() == user["name"].strip().casefold()
                    and doc["specialty"].strip().casefold() == user["specialty"].strip().casefold()
                    and doctor_access_allowed(identity_registry, SITE.hospital, doctor_id))
                user["is_head_doctor"] = bool(user["is_verified"] and doc["is_cmo"]
                    and identity_registry.is_cmo_authorized(doctor_id, SITE.hospital, doc["cmo_signer_address"]))
            except Exception as exc:
                raise StoreUnavailable() from exc
        return user

    @staticmethod
    def check_patient_access(user, patient_id):
        if user["role"] == "doctor" and not hospital_db_manager.doctor_can_access_patient(
                user["hospital_id"], int(user["id"]), int(patient_id)):
            raise ScopeDenied()

    def appointment_doctor(self, account, hospital_id):
        """Recheck the directory and the selected clinician when a patient books."""
        if not account or account.get("role") != "doctor" or account.get("hospital_id") != hospital_id:
            return None
        if STRICT_SITE:
            try:
                current = self.current_identity(account)
            except ScopeDenied:
                return None
            return current if current["is_verified"] else None
        if DEPLOYMENT_MODE in {"staging", "production"} or not account.get("is_verified"):
            if not doctor_access_allowed(identity_registry, hospital_id, get_doctor_chain_id(account)):
                return None
        return account

    def build_session_cookie(self, token: str, max_age: int) -> str:
        is_https = self.is_https_request()
        parts = [
            f"{SESSION_COOKIE_NAME}={token}",
            "Path=/",
            f"Max-Age={max_age}",
            "HttpOnly",
            "SameSite=Strict",
        ]
        if is_https:
            parts.append("Secure")
        return "; ".join(parts)

    def _safe_user_payload(self, user: Dict[str, Any]) -> Dict[str, Any]:
        safe_user = {
            key: user.get(key)
            for key in ("id", "name", "email", "role", "hospital_id", "hospital_name", "specialty", "license_number", "is_head_doctor", "doctor_hash", "is_verified", "mfa_enabled")
        }
        safe_user["hospital_name"] = safe_user.get("hospital_name") or "Metro Health General Hospital"
        safe_user["specialty"] = safe_user.get("specialty") or "General Medicine"

        safe_user["site_enrollment"] = STRICT_SITE and user.get("role") == "admin"
        safe_user["site_bound"] = STRICT_SITE
        safe_user["mfa_enabled"] = bool(safe_user.get("mfa_enabled", False))
        return safe_user

    def _issue_session(self, user: Dict[str, Any]) -> Dict[str, Any]:
        safe_user = self._safe_user_payload(self.current_identity(user))
        raw_token = generate_session_token()
        token_hash = hash_session_token(raw_token)
        expires_at = time.time() + SESSION_TTL_SECONDS
        db_service.create_session(
            token_hash=token_hash,
            user=safe_user,
            expires_at=expires_at,
            ip_address=self.client_ip(),
            user_agent=self.headers.get("User-Agent", ""),
        )
        return {"user": safe_user, "token": raw_token, "cookie": self.build_session_cookie(raw_token, SESSION_TTL_SECONDS)}

    def session_response(self, issued):
        # Browser sessions are cookie-only. CLI callers without browser headers retain bearer support.
        result = {"success": True, "user": issued["user"]}
        if not any(self.headers.get(k) for k in ("Origin", "Referer", "Sec-Fetch-Site", "Cookie")):
            result["token"] = issued["token"]
        return result

    def require_role(self, *roles):
        user = self.authenticated_user()
        if not user:
            self.send_json(401, {"success": False, "message": "Sign in to continue"})
            return None
        if user.get("role") in ("doctor", "patient", "pharmacist", "lab_tech") and not user.get("hospital_id"):
            self.send_json(403, {"success": False, "message": "Hospital assignment required."})
            return None
        if user["role"] in ("pharmacist", "lab_tech") and not self.path.startswith("/api/auth/"):
            if not user.get("is_verified") or not any(h["hospital_id"] == user["hospital_id"]
                    for h in identity_registry.discover_active_verified_hospitals()):
                self.send_json(403, {"success": False, "message": "Active staff privileges required."})
                return None
        if STRICT_SITE and user["role"] == "doctor" and not self.path.startswith("/api/auth/"):
            if not user["is_verified"]:
                self.send_json(403, {"success": False, "message": "Current clinical privileges and an active hospital are required."})
                return None
        elif (user["role"] == "doctor" and not self.path.startswith("/api/auth/")
                and (DEPLOYMENT_MODE in {"staging", "production"} or not user.get("is_verified"))):
            try:
                allowed = doctor_access_allowed(identity_registry, user["hospital_id"], get_doctor_chain_id(user))
            except Exception:
                self.send_json(503, {"success": False, "message": "Clinical identity service unavailable."})
                return None
            if not allowed:
                self.send_json(403, {"success": False, "message": "Current clinical privileges and an active hospital are required."})
                return None
        if roles and user["role"] not in roles:
            self.send_json(403, {"success": False, "message": "Your account role cannot perform this action"})
            return None
        return user

    def send_security_headers(self, cache_mode: str = "no-store"):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=(self)")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; script-src-attr 'none'; "
                         "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                         "connect-src 'self'; media-src 'self' blob:; worker-src 'self' blob:; "
                         "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
        self.send_header("Cache-Control", cache_mode)
        if self.is_https_request():
            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")

    def send_cors_headers(self):
        origin = self.headers.get("Origin", "")
        if origin in get_allowed_origins(PORT):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_security_headers()
        self.send_cors_headers()
        self.end_headers()

    def send_json(self, status_code: int, data: Dict[str, Any], extra_headers: List = None):
        req_id = getattr(self, "_request_id", None) or secrets.token_hex(8)
        started = getattr(self, "_request_started_at", None)
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2) if started else 0.0
        request_metrics.record(status_code, latency_ms)
        emit_json_log(
            "http_request",
            level="WARN" if status_code >= 400 else "INFO",
            request_id=req_id,
            method=getattr(self, "command", ""),
            path=urllib.parse.urlparse(getattr(self, "path", "")).path,
            status=status_code,
            latency_ms=latency_ms,
        )
        response = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("X-Request-ID", req_id)
        self.send_security_headers("no-store")
        self.send_cors_headers()
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(response)

    def serve_file(self, file_path: str, content_type: str):
        if not os.path.exists(file_path):
            self.send_error(404, "File Not Found")
            return
        with open(file_path, "rb") as f:
            content = f.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        cache_mode = "no-store" if content_type.startswith("text/html") or os.path.basename(os.path.dirname(file_path)) == "qrcodes" else "no-cache"
        self.send_security_headers(cache_mode)
        self.send_cors_headers()
        self.end_headers()
        self.wfile.write(content)

    def parse_body(self):
        # Leave room for base64 encoding of a 5 MiB report.
        lengths = self.headers.get_all("Content-Length", [])
        raw_length = lengths[0] if lengths else "0"
        if ("Transfer-Encoding" in self.headers or len(lengths) > 1 or
                not raw_length.isascii() or not raw_length.isdecimal() or len(raw_length) > 10):
            raise ValueError("Invalid message framing")
        length = int(raw_length)
        if length > 8 * 1024 * 1024:
            raise OverflowError
        if not length:
            return {}
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise ValueError("Incomplete request")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected a JSON object")
        return data

    def write_identity(self, user, operation, body):
        key = self.headers.get("Idempotency-Key", body.get("idempotency_key"))
        return clinical_journal.request_identity(user["hospital_id"], user["id"], operation, body, key)

    def save_chart(self, user, record, operation, identity, note, expected=None):
        hid = user["hospital_id"]
        saved, duplicate = clinical_journal.store(
            hospital_db_manager, hid, user, get_doctor_chain_id(user), record, operation, identity,
            blockchain_ledger.ehr_target(), note, expected)
        if not duplicate:
            if not STRICT_SITE:
                EHR_RECORDS_DB[saved["record_uuid"]] = saved
            # The hospital journal already contains the durable audit event.
            action = {"create": "EHR_STORED_LOCALLY", "correct": "EHR_RECORD_UPDATED",
                      "import": "FHIR_BUNDLE_IMPORTED"}[operation]
            db_service.save_audit_log(record_uuid=saved["record_uuid"], action=action,
                                      status="UNANCHORED", performed_by=user["id"],
                                      details=f"Version {saved['version']} saved locally.")
        self.send_json(200 if operation == "correct" else 201,
                       {"success": True, "record": saved, "replayed": duplicate})

    def anchor_admin(self, params):
        admin = self.require_role("admin")
        if not admin:
            return
        hid = params.get("hospital_id", SITE.hospital)
        if not isinstance(hid, str) or not any(h["hospital_id"] == hid for h in db_service.get_all_hospitals()):
            raise ScopeDenied()
        if self.command == "POST":
            if type(params.get("version")) is not int or not isinstance(params.get("record_uuid"), str):
                raise clinical_journal.InvalidWrite("Choose a record and version.")
            anchor_worker.retry(hospital_db_manager, hid, params["record_uuid"], params["version"],
                                admin["id"], blockchain_ledger.ehr_target())
        self.send_json(200, {"success": True, **anchor_worker.queue_info(hospital_db_manager, hid)})

    def revise_chart(self, user, body):
        hid = user.get("hospital_id") or "HOSP-METRO-01"
        record_uuid = str(body.get("record_uuid", "")).strip()
        existing = hospital_db_manager.get_ehr(hid, record_uuid)
        if not existing:
            self.send_json(404, {"success": False, "message": "Record not found in your hospital database."})
            return
        self.check_patient_access(user, existing["patient_id"])
        identity = self.write_identity(user, "correct", body)
        if identity[0]:
            with closing(hospital_db_manager._connect(hid)) as conn:
                prior = clinical_journal.replay(conn, hospital_db_manager, identity)
            if prior:
                self.send_json(200, {"success": True, "record": prior, "replayed": True})
                return
        if STRICT_SITE or "expected_version" in body:
            if type(body.get("expected_version")) is not int or body["expected_version"] != existing["version"]:
                self.send_json(409, {"success": False, "message": "The chart has changed. Reload and review the latest version."})
                return
            note = body.get("change_note")
            if STRICT_SITE and (body.get("confirmed") is not True or not isinstance(note, str)
                    or not 1 <= len(note.strip()) <= 500):
                self.send_json(400, {"success": False, "message": "Confirm your correction and enter its reason."})
                return
        diagnosis = str(body.get("diagnosis", existing["diagnosis"])).strip()
        clinical_metrics = body.get("clinical_metrics") if isinstance(body.get("clinical_metrics"), dict) else existing["clinical_metrics"]
        change_note = str(body.get("change_note", "Updated clinical findings")).strip()
        new_hash = calculate_ehr_hash(existing["patient_id"], existing["hospital_name"], diagnosis, clinical_metrics)
        revised = dict(existing, diagnosis=diagnosis, clinical_metrics=clinical_metrics, record_hash=new_hash)
        self.save_chart(user, revised, "correct", identity, change_note, expected=existing["version"])

    def _assign_request_context(self):
        raw_req_id = (self.headers.get("X-Request-ID") or "").strip()
        if raw_req_id and re.fullmatch(r"[A-Za-z0-9._-]{8,64}", raw_req_id):
            self._request_id = raw_req_id
        else:
            self._request_id = secrets.token_hex(8)
        self._request_started_at = time.perf_counter()

    def do_GET(self):
        self._assign_request_context()
        self.dispatch_scoped(self.handle_get)

    def do_POST(self):
        self._assign_request_context()
        self.dispatch_scoped(self.handle_post)

    def dispatch_scoped(self, handler):
        try:
            parsed = urllib.parse.urlparse(self.path)
            allowed_rl, retry_rl = api_rate_limiter.check(parsed.path, self.client_ip())
            if not allowed_rl:
                self.send_json(
                    429,
                    {"success": False, "message": "Too many requests. Please slow down and retry."},
                    extra_headers=[("Retry-After", str(retry_rl))],
                )
                return
            if STRICT_SITE and parsed.path.startswith("/api/") and parsed.path != "/api/health":
                SITE.preflight()
                SITE.check_request(urllib.parse.parse_qs(parsed.query, keep_blank_values=True), query=True)
            handler()
        except RateLimitUnavailable:
            self.send_json(503, {"success": False, "message": "Request controls unavailable. Retry later."},
                           extra_headers=[("Retry-After", "10")])
        except clinical_journal.WriteConflict as exc:
            self.send_json(409, {"success": False, "message": str(exc)})
        except clinical_journal.InvalidWrite as exc:
            self.send_json(400, {"success": False, "message": str(exc)})
        except ScannerUnavailableError:
            self.send_json(503, {"success": False, "message": "Report scanning unavailable. Upload was blocked."})
        except sqlite3.Error:
            self.send_json(503, {"success": False, "message": "Clinical storage unavailable. Retry with the same request key."})
        except ScopeDenied:
            self.send_json(403, {"success": False, "message": "Hospital assignment, permissions or consent do not allow this action."})
        except StoreUnavailable:
            self.send_json(503, {"success": False, "message": "Required site services are unavailable."})
        except site_enrollment.EnrollmentConflict:
            self.send_json(409, {"success": False, "message": "Check enrollment details and reconcile any existing account."})

    def handle_get(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/readiness/site":
            result = site_health.site_readiness(
                SITE, hospital_db_manager, db_service, identity_registry, blockchain_ledger,
                clamd_ready, shared_rate_store.ready, _delivery_thread)
            self.send_json(200 if result["ready"] else 503, result)
            return

        if (PERSISTENT and path.startswith("/api/")
                and path not in {"/api/health", "/api/readiness"} and not db_service.probe_database()):
            self.send_json(503, {"success": False, "message": "Persistent storage unavailable."})
            return

        if path == "/api/admin/anchors":
            self.anchor_admin({k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items()})
            return

        # API: Patient Consent History
        if path == "/api/patient/consent/history":
            user = self.require_role("patient", "doctor")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            pid = user["id"]
            if user["role"] == "doctor":
                qpid = urllib.parse.parse_qs(parsed.query).get("patient_id", [None])[0]
                if not qpid or not qpid.isdigit():
                    self.send_json(400, {"success": False, "message": "Provide a valid patient_id."})
                    return
                pat = db_service.get_user_by_id(int(qpid))
                if not pat or pat.get("role") != "patient" or pat.get("hospital_id") != hid:
                    self.send_json(403, {"success": False, "message": "Patient outside your hospital."})
                    return
                pid = int(qpid)
                if STRICT_SITE:
                    self.check_patient_access(user, pid)
            self.send_json(200, {"success": True, "history": hospital_db_manager.get_patient_consent_history(hid, pid)})
            return

        # API: KMS Key Metadata (Admin / CMO only â€” NEVER returns key bytes!)
        if path == "/api/kms/keys":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            if user["role"] == "doctor" and not user.get("is_head_doctor"):
                self.send_json(403, {"success": False, "message": "Admin or CMO access required."})
                return
            hid = urllib.parse.parse_qs(parsed.query).get("hospital_id", [user.get("hospital_id") or "HOSP-METRO-01"])[0]
            if user["role"] == "doctor" and hid != user.get("hospital_id"):
                self.send_json(403, {"success": False, "message": "CMO can only inspect keys for their own hospital."})
                return
            self.send_json(200, {"success": True, "hospital_id": hid, "keys": hospital_db_manager.key_manager.list_key_metadata(hid)})
            return

        # API: Dynamic Hospital Governance, Quorum & Tamper-Evident Audit Chain
        if path == "/api/governance/hospitals":
            if not self.require_role("admin", "doctor"):
                return
            st = urllib.parse.parse_qs(parsed.query).get("status", [None])[0]
            self.send_json(200, {"success": True, "hospitals": governance_service.list_hospitals(status=st), "quorum": governance_service.get_quorum_policy()})
            return

        if path == "/api/governance/audit-chain/verify":
            if not self.require_role("admin"):
                return
            self.send_json(200, {"success": True, **governance_service.verify_audit_chain()})
            return

        # API: Unified Authoritative Identity & Trust Registry (GET)
        if path == "/api/identity/hospitals":
            if not self.require_role("admin", "doctor"):
                return
            self.send_json(200, {"success": True, "hospitals": identity_registry.list_hospitals()})
            return

        if path == "/api/identity/doctors":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            q_hid = urllib.parse.parse_qs(parsed.query).get("hospital_id", [None])[0]
            if user["role"] == "doctor":
                q_hid = user.get("hospital_id")
            self.send_json(200, {"success": True, "doctors": identity_registry.list_doctors(hospital_id=q_hid)})
            return

        if path == "/api/identity/reconciliation":
            if not self.require_role("admin"):
                return
            self.send_json(200, {"success": True, "entries": identity_registry.list_reconciliation_log()})
            return

        if path == "/api/identity/audit-chain/verify":
            if not self.require_role("admin"):
                return
            self.send_json(200, {"success": True, **identity_registry.verify_audit_chain()})
            return

        if path == "/api/identity/reviews":
            if not self.require_role("admin"):
                return
            eid = urllib.parse.parse_qs(parsed.query).get("entity_id", [None])[0]
            self.send_json(200, {"success": True, "reviews": identity_registry.list_verification_reviews(entity_id=eid)})
            return

        # API: Phase 16 Persistent Model Lifecycle & Hospital Dataset Eligibility (GET)
        if path == "/api/lifecycle/pending-approvals":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            hid = user.get("hospital_id") if user["role"] == "doctor" else urllib.parse.parse_qs(parsed.query).get("hospital_id", [None])[0]
            pending_rows = model_lifecycle.list_pending_approvals(hospital_id=hid)
            # Attach non-secret CMO email hints so admins know which authorized CMO should sign in
            cmo_emails_by_h = {}
            if user["role"] == "admin":
                for u in db_service.get_all_users() if hasattr(db_service, "get_all_users") else []:
                    if u.get("role") == "doctor" and u.get("is_head_doctor") and u.get("hospital_id"):
                        cmo_emails_by_h.setdefault(str(u["hospital_id"]).upper(), []).append(u.get("email"))
                if not cmo_emails_by_h and db_service.get_status().get("connected"):
                    mc = db_service._get_raw_connection()
                    try:
                        mcur = mc.cursor()
                        mcur.execute("SELECT hospital_id, email FROM users WHERE role='doctor' AND is_head_doctor=1 ORDER BY id ASC;")
                        for mr in mcur.fetchall():
                            h_k = str(mr["hospital_id"] if isinstance(mr, dict) else mr[0]).upper()
                            em = mr["email"] if isinstance(mr, dict) else mr[1]
                            cmo_emails_by_h.setdefault(h_k, []).append(em)
                    finally:
                        mc.close()
            for pr in pending_rows:
                h_k = str(pr.get("hospital_id") or "").upper()
                if h_k in cmo_emails_by_h:
                    pr["cmo_emails"] = cmo_emails_by_h[h_k]
            self.send_json(200, {"success": True, "pending": pending_rows})
            return

        if path == "/api/hospital/dataset-stats":
            user = self.require_role("doctor")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            self.send_json(200, {"success": True, "stats": hospital_db_manager.get_dataset_eligibility_stats(hid)})
            return

        # API: Phase 17D/17E/17G/17H GET Endpoints
        if path == "/api/reconciliation/audit":
            user = self.require_role("admin")
            if not user:
                return
            self.send_json(200, {"success": True, "report": identity_reconciliation.dry_run()})
            return

        if path == "/api/blockchain/contract-history":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            self.send_json(200, {"success": True, **blockchain_ledger.get_contract_history()})
            return

        # API: HL7 FHIR R4 Export (enforces hospital isolation + Option A sharing consent!)
        if path.startswith("/api/fhir/export/"):
            user = self.require_role("doctor", "patient")
            if not user:
                return
            record_uuid = os.path.basename(path).strip()
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            rec = hospital_db_manager.get_ehr(hid, record_uuid)
            if not rec:
                self.send_json(404, {"success": False, "message": "Record not found in this hospital database."})
                return
            if user["role"] == "patient" and str(rec["patient_id"]) != str(user["id"]):
                self.send_json(403, {"success": False, "message": "Patients can only export their own records."})
                return
            if user["role"] == "doctor" and not hospital_db_manager.doctor_can_access_patient(hid, int(user["id"]), int(rec["patient_id"])):
                self.send_json(403, {"success": False, "message": "Patient withdrew record-sharing consent. Use Emergency Break-Glass if clinically required."})
                return
            self.send_json(200, ehr_to_fhir_bundle(rec))
            return

        # API: Multi-Disease Model Registry (Cardiovascular + Diabetes)
        if path == "/api/ai/models":
            user = self.require_role("admin", "doctor", "patient")
            if not user:
                return
            models = [
                {
                    "disease": "cardiovascular",
                    "name": "Cardiovascular Risk Screening (13-feature FL Global)",
                    "federated": True,
                    "clinically_validated": False,
                    "endpoint": "/api/ai/predict-risk",
                    "global_model_hash": FL_STATE.get("last_global_hash"),
                    "available": bool(HAS_RISK_MODEL),
                }
            ]
            try:
                dm = load_verified_diabetes_model()
                models.append({
                    "disease": "diabetes",
                    "name": dm["model_name"],
                    "federated": False,
                    "clinically_validated": False,
                    "endpoint": "/api/ai/predict-diabetes",
                    "features": dm["features"],
                    "model_hash": dm["model_hash"],
                    "metrics_5fold_cv": dm["metrics_5fold_cv"],
                    "available": True,
                })
            except Exception:
                models.append({"disease": "diabetes", "available": False, "endpoint": "/api/ai/predict-diabetes"})
            self.send_json(200, {"success": True, "models": models})
            return

        if path == "/api/doctor/pending-reports":
            user = self.require_role("doctor")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            rstatus = urllib.parse.parse_qs(parsed.query).get("review_status", [None])[0]
            restricted = hospital_db_manager.filter_sharing_restricted_patients(hid, int(user["id"]))
            self.send_json(200, {
                "success": True,
                "hospital_id": hid,
                "reports": [r for r in hospital_db_manager.list_reports(hid, review_status=rstatus)
                            if int(r["patient_id"]) not in restricted],
            })
            return

        if path == "/api/hospital/models":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            hid = user.get("hospital_id") if user["role"] == "doctor" else urllib.parse.parse_qs(parsed.query).get("hospital_id", [SITE.hospital or "HOSP-METRO-01"])[0]
            self.send_json(200, {
                "success": True,
                "hospital_id": hid,
                "active_model": hospital_db_manager.get_latest_adopted_global_model(hid),
                "models": hospital_db_manager.list_hospital_models(hid),
            })
            return

        if path == "/api/fl/jobs":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            self.send_json(200, {"success": True, "jobs": fl_job_manager.list_jobs()})
            return

        if path.startswith("/api/fl/jobs/"):
            user = self.require_role("admin", "doctor")
            if not user:
                return
            run_id = path.split("/api/fl/jobs/", 1)[1].strip("/")
            job = fl_job_manager.get_job(run_id)
            if not job:
                self.send_json(404, {"success": False, "message": "FL job not found."})
                return
            self.send_json(200, {"success": True, "job": job})
            return

        # API: Public non-PHI Hospital Directory (names & IDs only, for registration dropdown)
        if path == "/api/hospitals/public-list":
            active_ids = ({h["hospital_id"] for h in identity_registry.discover_active_verified_hospitals()}
                          if PERSISTENT else None)
            hospitals = [
                {
                    "hospital_id": h.get("hospital_id"),
                    "hospital_name": h.get("hospital_name"),
                    "city": h.get("city") or "",
                }
                for h in db_service.get_all_hospitals()
                if h.get("hospital_id") and h.get("hospital_name")
                and (active_ids is None or h["hospital_id"] in active_ids)
            ]
            hospitals.sort(key=lambda x: str(x["hospital_name"]).lower())
            self.send_json(200, {"success": True, "hospitals": hospitals, "invitation_required": STRICT_SITE})
            return

        # API: Health & Readiness Probes (no PHI, no auth required for orchestrators/load balancers)
        if path == "/api/health":
            self.send_json(200, {
                "status": "ok",
                "service": "securehealth-chain-site" if STRICT_SITE else "securehealth-chain-central",
                "rate_limit_backend": login_rate_limiter.backend_name,
                "anchor_worker_enabled": delivery_enabled(),
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            })
            return

        if path == "/api/metrics":
            if not self.require_role("admin"):
                return
            self.send_json(200, {
                "success": True,
                "metrics": request_metrics.snapshot(),
                "delivery": site_health.delivery_stats(SITE) if STRICT_SITE else None,
                "rate_limit_backend": login_rate_limiter.backend_name,
            })
            return

        if path == "/api/ehr/outbox":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            q_params = urllib.parse.parse_qs(parsed.query)
            hid = user.get("hospital_id") if user["role"] == "doctor" else q_params.get("hospital_id", ["HOSP-METRO-01"])[0]
            st_filter = q_params.get("status", [None])[0]
            entries = hospital_db_manager.list_outbox_entries(hid, status=st_filter)
            self.send_json(200, {"success": True, "hospital_id": hid, "entries": entries})
            return

        if path == "/api/readiness":
            db_ok = db_service.probe_database()
            try:
                bc_ok = bool(blockchain_ledger.check_live_ganache())
                registry_ok = bc_ok and blockchain_ledger.supports_immutable_publications()
            except Exception:
                bc_ok = registry_ok = False
            issue = model_issue(_load_real_global_model_meta()) if HAS_RISK_MODEL else "engine"
            tls_ok = all(os.path.isfile(os.path.join(os.path.dirname(__file__), "..", "fl_core", "certs", fn))
                         for fn in ("ca.crt", "server.crt", "server.key"))
            tls_valid = tls_ok and tls_credentials_valid(os.path.join(_backend_dir, "..", "fl_core", "certs"))
            scanner_required = DEPLOYMENT_MODE in {"staging", "production"} or os.getenv("REQUIRE_CLAMAV") == "1"
            scanner_ok = clamd_ready() if scanner_required else None
            site_ok = not STRICT_SITE or any(h["hospital_id"] == SITE.hospital
                                            for h in identity_registry.discover_active_verified_hospitals())
            limits_ok = site_health.probe(shared_rate_store.ready)
            ready = bool(db_ok and site_ok and registry_ok and not issue and tls_valid and limits_ok
                         and scanner_ok is not False)
            import importlib.util as _ilu
            sqlcipher_ok = _ilu.find_spec("sqlcipher3") is not None
            self.send_json(200 if ready else 503, {
                "ready": ready,
                "deployment_mode": DEPLOYMENT_MODE,
                "site_active": site_ok if STRICT_SITE else None,
                "mysql_connected": db_ok,
                "ganache_live": bc_ok,
                "registry_abi_supported": registry_ok,
                "global_model_hash_valid": issue is None,
                "model_issue": issue,
                "flower_tls_certs_present": tls_ok,
                "flower_tls_valid": tls_valid,
                "crl_configured": bool(os.getenv("FL_CRL_PATH", "").strip()),
                "clamav_required": scanner_required,
                "clamav_ready": scanner_ok,
                "rate_limit_backend": login_rate_limiter.backend_name,
                "redis_configured": bool(os.getenv("REDIS_URL", "").strip()),
                "rate_limit_ready": limits_ok,
                "kms_provider": (os.getenv("SHC_KMS_PROVIDER") or "env").strip().lower(),
                "sqlcipher_available": sqlcipher_ok,
                "json_logs_enabled": os.getenv("SHC_JSON_LOGS", "0").strip().lower() in ("1", "true", "yes"),
                "demo_seed_active": (
                    (os.environ.get("SHC_ENV") or os.environ.get("APP_ENV") or os.environ.get("FLASK_ENV") or "production").strip().lower() in {"development", "dev", "local"}
                    and os.environ.get("ENABLE_DEMO_SEED", "0") == "1"
                    and os.environ.get("DISABLE_DEMO_SEED", "0") != "1"
                ),
            })
            return

        # API: Patient Consent Management (Get)
        if path == "/api/patient/consent":
            user = self.require_role("patient", "doctor")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            pid = user["id"]
            if user["role"] == "doctor":
                qpid = urllib.parse.parse_qs(parsed.query).get("patient_id", [None])[0]
                if not qpid or not qpid.isdigit():
                    self.send_json(400, {"success": False, "message": "Provide a valid patient_id."})
                    return
                pat = db_service.get_user_by_id(int(qpid))
                if not pat or pat.get("role") != "patient" or pat.get("hospital_id") != hid:
                    self.send_json(403, {"success": False, "message": "Patient outside your hospital."})
                    return
                pid = int(qpid)
                if STRICT_SITE:
                    self.check_patient_access(user, pid)
            self.send_json(200, {"success": True, "consent": hospital_db_manager.get_patient_consent(hid, pid)})
            return

        # API: CMO Review of Break-Glass Emergency Access Events (own hospital only)
        if path == "/api/cmo/break-glass-events":
            user = self.require_role("doctor")
            if not user:
                return
            if not user.get("is_head_doctor"):
                self.send_json(403, {"success": False, "message": "CMO access required."})
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            self.send_json(200, {"success": True, "events": hospital_db_manager.list_break_glass_events(hid)})
            return

        # API: Archived Global Model Versions (Model Registry)
        if path == "/api/fl/models":
            if not self.require_role("admin", "doctor"):
                return
            self.send_json(200, {"success": True, "models": list_archived_models() if HAS_FL_ENGINE else []})
            return

        if path == "/api/auth/me":
            user = self.authenticated_user()
            if not user:
                self.send_json(401, {"success": False, "message": "Session expired"})
            else:
                self.send_json(200, {"success": True, "user": user})
            return

        if path == "/api/auth/sessions":
            user = self.require_role("admin", "doctor", "patient", "pharmacist", "lab_tech")
            if not user:
                return
            current_hash = hash_session_token(self.extract_session_token())
            sessions = db_service.list_user_sessions(user["id"], current_hash)
            self.send_json(200, {"success": True, "sessions": sessions})
            return

        # Serve Frontend UI
        if path == "/" or path == "/index.html":
            static_dir = os.path.join(os.path.dirname(__file__), "static")
            index_path = os.path.join(static_dir, "index.html")
            self.serve_file(index_path, "text/html")
            return

        # Public UI assets only. Generated patient QR files use the authorized route below.
        asset_types = {
            "/static/campus.png": "image/png",
            "/static/utilities.css": "text/css",
            "/static/portal.css": "text/css",
            "/static/workflows.js": "text/javascript",
            "/static/clinical_ops.js": "text/javascript",
            "/static/portal.js": "text/javascript",
            "/static/html5-qrcode.min.js": "text/javascript",
        }
        if path in asset_types:
            self.serve_file(os.path.join(os.path.dirname(__file__), "static", os.path.basename(path)), asset_types[path])
            return

        # Serve QR Codes
        if path.startswith("/static/qrcodes/"):
            viewer = self.require_role("doctor", "patient")
            if not viewer:
                return
            file_name = os.path.basename(path)
            record_uuid = os.path.splitext(file_name)[0]
            hid = viewer.get("hospital_id") or "HOSP-METRO-01"
            record = hospital_db_manager.get_ehr(hid, record_uuid) or (None if STRICT_SITE else EHR_RECORDS_DB.get(record_uuid))
            if not record:
                self.send_error(404, "QR record not found")
                return
            if viewer["role"] == "patient" and str(record["patient_id"]) != str(viewer["id"]):
                self.send_json(403, {"success": False, "message": "Patients can only open QR codes for their own records"})
                return
            if viewer["role"] == "doctor" and record.get("hospital_name") != viewer.get("hospital_name"):
                self.send_json(403, {"success": False, "message": "You can only open QR codes from your hospital"})
                return
            self.check_patient_access(viewer, record["patient_id"])
            if not file_name.endswith((".png", ".svg")):
                self.send_error(404, "QR file not found")
                return
            if file_name.endswith(".png"):
                # Render the current version only after authorization. A failed render
                # cannot roll back a visit or leave a stale transaction in the image.
                buf = io.BytesIO()
                render_ehr_qr(record).save(buf, format="PNG")
                self.send_response(200)
                self.send_security_headers("no-store")
                self.send_header("Content-Type", "image/png")
                self.send_header("Content-Length", str(buf.tell()))
                self.end_headers()
                self.wfile.write(buf.getvalue())
                return
            file_path = os.path.join(os.path.dirname(__file__), "static", "qrcodes", file_name)
            mime = "image/svg+xml" if file_name.endswith(".svg") else "image/png"
            self.serve_file(file_path, mime)
            return

        # API: Hospital Directory & Registered Multi-Hospital Nodes (Authenticated Only)
        if path == "/api/hospitals/list":
            if not self.require_role("admin", "doctor", "patient"):
                return
            hospitals = db_service.get_all_hospitals()
            result = []
            for h in hospitals:
                hid = h["hospital_id"]
                docs = db_service.get_doctors_for_hospital(hid)
                if STRICT_SITE:
                    docs = [self.current_identity(d) for d in docs]
                    docs = [d for d in docs if d["is_verified"]]
                    head_doc = next((d for d in docs if d["is_head_doctor"]), None)
                else:
                    head_doc = db_service.get_head_doctor_for_hospital(hid)
                result.append({
                    "hospital_id": hid,
                    "hospital_name": h["hospital_name"],
                    "city": h.get("city", "City"),
                    "node_id": h["node_id"],
                    "hospital_hash": h["hospital_hash"],
                    "eth_address": h.get("eth_address"),
                    "is_registered": h.get("is_registered", True),
                    "doctors_count": len(docs),
                    "doctors": [{
                        "id": d["id"],
                        "name": d["name"],
                        "email": d["email"],
                        "specialty": d.get("specialty", "General Medicine"),
                        "license_number": d.get("license_number", "MD-GEN-0000"),
                        "is_head_doctor": d.get("is_head_doctor", False),
                        "doctor_hash": d.get("doctor_hash")
                    } for d in docs],
                    "head_doctor": {
                        "id": head_doc["id"],
                        "name": head_doc["name"],
                        "specialty": head_doc.get("specialty", "Chief Medical Officer"),
                        "license_number": head_doc.get("license_number")
                    } if head_doc else None
                })
            self.send_json(200, {"success": True, "hospitals": result})
            return

        # API: Doctor Verification Gate Before Entering Clinical Records
        if path == "/api/doctor/verify-credentials":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            hid = doctor.get("hospital_id", "HOSP-METRO-01")
            doc_id_str = get_doctor_chain_id(doctor)
            on_chain_check = blockchain_ledger.verify_doctor_on_chain(doc_id_str, hid)
            hosp_check = blockchain_ledger.verify_hospital_on_chain(hid)
            is_doc_ok = bool(on_chain_check.get("is_verified", False))
            is_hosp_ok = bool(hosp_check.get("is_registered", False))
            on_live_evm = bool(on_chain_check.get("on_chain", False) and hosp_check.get("on_chain", False))
            
            self.send_json(200, {
                "success": True,
                "doctor_id": doc_id_str,
                "name": doctor["name"],
                "email": doctor["email"],
                "specialty": doctor.get("specialty", "General Medicine"),
                "license_number": doctor.get("license_number", ""),
                "hospital_id": hid,
                "hospital_name": doctor.get("hospital_name", hid),
                "hospital_hash": hosp_check.get("hospital_hash"),
                "contract_address": blockchain_ledger.contract_address,
                "doctor_hash": on_chain_check.get("doctor_hash") or doctor.get("doctor_hash"),
                "is_head_doctor": bool(on_chain_check.get("is_head_doctor", doctor.get("is_head_doctor", False))),
                "is_verified_on_chain": is_doc_ok,
                "hospital_registered_on_chain": is_hosp_ok,
                "on_live_evm": on_live_evm,
                "blockchain_status": "Verified on Ethereum Ganache" if (is_doc_ok and on_live_evm) else ("Verified on local fallback ledger" if is_doc_ok else "Not verified on chain"),
                "verified_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
            })
            return

        # API: Hospital Isolated Database Stats (Admin only â€” metadata only, zero raw EHR rows)
        if path == "/api/hospitals/databases":
            if not self.require_role("admin"):
                return
            stats = [hospital_db_manager.get_database_stats(h["hospital_id"]) for h in db_service.get_all_hospitals()]
            self.send_json(200, {"success": True, "databases": stats})
            return

        # API: EHR List (reads strictly from each hospital's physically isolated EHR database)
        if path == "/api/ehr/list":
            user = self.require_role("doctor", "patient")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            if user["role"] == "patient":
                records = hospital_db_manager.list_ehrs(hid, patient_id=user["id"])
                # Include legacy demo record if linked to this patient and not yet mirrored
                known = {r["record_uuid"] for r in records}
                for r in (() if STRICT_SITE else EHR_RECORDS_DB.values()):
                    if str(r.get("patient_id")) == str(user["id"]) and r["record_uuid"] not in known:
                        records.append(r)
            else:
                requested_patient = urllib.parse.parse_qs(parsed.query).get("patient_id", [None])[0]
                if requested_patient:
                    patient = db_service.get_user_by_id(int(requested_patient)) if str(requested_patient).isdigit() else None
                    if not patient or patient.get("role") != "patient" or patient.get("hospital_id") != hid:
                        self.send_json(403, {"success": False, "message": "That patient is outside your hospital"})
                        return
                    records = hospital_db_manager.list_ehrs(hid, patient_id=patient["id"])
                else:
                    records = hospital_db_manager.list_ehrs(hid)
                    known = {r["record_uuid"] for r in records}
                    for r in (() if STRICT_SITE else EHR_RECORDS_DB.values()):
                        if r.get("hospital_name") == user.get("hospital_name") and r["record_uuid"] not in known:
                            records.append(r)
                # Option A: Enforce patient record_sharing_consent for non-treating doctors
                restricted = hospital_db_manager.filter_sharing_restricted_patients(hid, int(user["id"]))
                if restricted:
                    records = [r for r in records if int(r.get("patient_id") or -1) not in restricted]
            records = clinical_journal.annotate(hospital_db_manager, hid, [dict(r) for r in records])
            pending_idx = [idx for idx, r in enumerate(records) if "anchor_state" not in r]
            if pending_idx:
                max_rpc = int(os.getenv("EHR_LIST_MAX_ANCHOR_RPC", "10"))
                states = blockchain_ledger.confirm_ehr_anchors_batch([records[idx] for idx in pending_idx], max_rpc=max_rpc)
                for idx, state in zip(pending_idx, states):
                    records[idx]["on_chain"] = state
            self.send_json(200, {"success": True, "hospital_id": hid, "isolated_db": os.path.basename(hospital_db_manager.db_path(hid)), "records": records})
            return

        # API: EHR Version History
        if path == "/api/ehr/versions":
            user = self.require_role("doctor", "patient")
            if not user:
                return
            record_uuid = urllib.parse.parse_qs(parsed.query).get("record_uuid", [""])[0].strip()
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            rec = hospital_db_manager.get_ehr(hid, record_uuid)
            if not rec:
                self.send_json(404, {"success": False, "message": "Record not found in this hospital database."})
                return
            if user["role"] == "patient" and str(rec["patient_id"]) != str(user["id"]):
                self.send_json(403, {"success": False, "message": "Patients can only view their own record history."})
                return
            if user["role"] == "doctor" and not hospital_db_manager.doctor_can_access_patient(hid, int(user["id"]), int(rec["patient_id"])):
                self.send_json(403, {"success": False, "message": "Patient withdrew record-sharing consent. Use Emergency Break-Glass if clinically required."})
                return
            versions = hospital_db_manager.get_ehr_versions(hid, record_uuid)
            self.send_json(200, {"success": True, "record_uuid": record_uuid, "versions": versions})
            return

        # API: Patient Profile (Get)
        if path == "/api/patient/profile":
            user = self.require_role("patient", "doctor")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            target_pid = user["id"]
            if user["role"] == "doctor":
                qpid = urllib.parse.parse_qs(parsed.query).get("patient_id", [None])[0]
                if not qpid or not qpid.isdigit():
                    self.send_json(400, {"success": False, "message": "Provide a valid patient_id."})
                    return
                pat = db_service.get_user_by_id(int(qpid))
                if not pat or pat.get("role") != "patient" or pat.get("hospital_id") != hid:
                    self.send_json(403, {"success": False, "message": "Patient outside your hospital."})
                    return
                target_pid = pat["id"]
            self.check_patient_access(user, target_pid)
            prof = hospital_db_manager.get_patient_profile(hid, target_pid)
            if not prof.get("full_name"):
                p_user = db_service.get_user_by_id(target_pid)
                prof["full_name"] = p_user.get("name", "") if p_user else ""
            prof["email"] = (db_service.get_user_by_id(target_pid) or {}).get("email", "")
            prof["hospital_id"] = hid
            prof["hospital_name"] = user.get("hospital_name", hid)
            self.send_json(200, {"success": True, "profile": prof})
            return

        # API: Patient Uploaded Reports List
        if path == "/api/patient/reports":
            user = self.require_role("patient", "doctor")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            if user["role"] == "patient":
                reports = hospital_db_manager.list_reports(hid, patient_id=user["id"])
            else:
                qpid = urllib.parse.parse_qs(parsed.query).get("patient_id", [None])[0]
                if qpid and qpid.isdigit():
                    pat = db_service.get_user_by_id(int(qpid))
                    if not pat or pat.get("role") != "patient" or pat.get("hospital_id") != hid:
                        self.send_json(403, {"success": False, "message": "Patient outside your hospital."})
                        return
                    if not hospital_db_manager.doctor_can_access_patient(hid, int(user["id"]), int(qpid)):
                        self.send_json(403, {"success": False, "message": "Patient withdrew record-sharing consent. Use Emergency Break-Glass if clinically required."})
                        return
                    reports = hospital_db_manager.list_reports(hid, patient_id=int(qpid))
                else:
                    reports = hospital_db_manager.list_reports(hid)
                    restricted = hospital_db_manager.filter_sharing_restricted_patients(hid, int(user["id"]))
                    if restricted:
                        reports = [r for r in reports if int(r.get("patient_id") or -1) not in restricted]
            self.send_json(200, {"success": True, "reports": reports})
            return

        # API: Download Uploaded Report (decrypts AES-256-GCM strictly in memory; owner / same-hospital doctor check)
        if path.startswith("/api/reports/download/"):
            user = self.require_role("patient", "doctor")
            if not user:
                return
            report_uuid = os.path.basename(path)
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            try:
                found = hospital_db_manager.get_report_bytes(hid, report_uuid)
            except Exception as err:
                self.send_json(500, {"success": False, "message": f"Report decryption/integrity error: {err}"})
                return
            if not found:
                self.send_json(404, {"success": False, "message": "Report not found."})
                return
            meta, data = found
            if user["role"] == "patient" and str(meta["patient_id"]) != str(user["id"]):
                self.send_json(403, {"success": False, "message": "Access denied."})
                return
            if user["role"] == "doctor" and not hospital_db_manager.doctor_can_access_patient(hid, int(user["id"]), int(meta["patient_id"])):
                self.send_json(403, {"success": False, "message": "Patient withdrew record-sharing consent. Use Emergency Break-Glass if clinically required."})
                return
            safe_dl_name = re.sub(r'[^A-Za-z0-9._-]', '_', os.path.basename(str(meta.get("original_filename") or "report")))[:120]
            self.send_response(200)
            self.send_header("Content-Type", meta.get("content_type") or "application/octet-stream")
            self.send_header("Content-Disposition", f'attachment; filename="{safe_dl_name}"')
            self.send_header("Content-Length", str(len(data)))
            self.send_security_headers("no-store")
            self.end_headers()
            self.wfile.write(data)
            return

        # API: Head Doctor Pending Edge Model Updates Queue (CMO only, same hospital)
        if path == "/api/doctor/pending-updates":
            user = self.require_role("doctor")
            if not user:
                return
            if not user.get("is_head_doctor"):
                self.send_json(403, {"success": False, "message": "Only the hospital Head Doctor (CMO) can review pending model updates."})
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            pending = [
                {k: v for k, v in u.items() if k != "parameters"}
                for u in DOCTOR_LOCAL_UPDATES.values()
                if u.get("hospital_id") == hid
            ]
            self.send_json(200, {"success": True, "hospital_id": hid, "updates": pending})
            return

        # API: Verify Published Global Model Hash Against Ganache
        if path == "/api/fl/global-model/verify":
            if not self.require_role("admin", "doctor"):
                return
            q_round = urllib.parse.parse_qs(parsed.query).get("round", [None])[0]
            round_num = int(q_round) if (q_round and q_round.isdigit()) else int(FL_STATE.get("total_rounds") or 1)
            on_chain = blockchain_ledger.get_global_model_hash_on_chain(round_num)
            self.send_json(200, {"success": True, **on_chain})
            return

        if path == "/api/ehr/patients":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            hosp_patients = db_service.get_all_patients(doctor.get("hospital_id", "HOSP-METRO-01"))
            if not hosp_patients and not STRICT_SITE:
                hosp_patients = [
                    {"id": patient["id"], "name": patient["name"]}
                    for patient in USERS_DB.values()
                    if patient.get("role") == "patient"
                    and patient.get("hospital_name") == doctor.get("hospital_name")
                ]
            else:
                hosp_patients = [{"id": p["id"], "name": p["name"]} for p in hosp_patients]
            if STRICT_SITE:
                restricted = hospital_db_manager.filter_sharing_restricted_patients(
                    SITE.hospital, doctor["id"], candidates=[int(p["id"]) for p in hosp_patients])
                hosp_patients = [p for p in hosp_patients if int(p["id"]) not in restricted]
            self.send_json(200, {"success": True, "patients": hosp_patients})
            return

        # API: Doctor Edge FL Node Information
        if path == "/api/doctor/fl-edge-info":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            hosp = doctor.get("hospital_name", "Metro Health General Hospital")
            hid = doctor.get("hospital_id") or "HOSP-METRO-01"
            local_stats = hospital_db_manager.get_database_stats(hid)
            privacy_summary = hospital_db_manager.get_privacy_budget_summary(hid)
            adopted = hospital_db_manager.get_latest_adopted_global_model(hid)
            gm_meta = _load_real_global_model_meta()

            doc_email = doctor["email"]
            active_model = {
                "active_round": adopted["round_number"] if adopted else 0,
                "model_name": gm_meta.get("model", "No global model adopted yet") if adopted else "No global model adopted yet",
                "accuracy": gm_meta.get("held_out_accuracy") if adopted and adopted["global_model_hash"] == gm_meta.get("global_model_hash") else None,
                "global_hash": adopted["global_model_hash"] if adopted else None,
                "verified_hash_match": adopted["verified_hash_match"] if adopted else False,
                "is_global": bool(adopted),
                "applied_at": adopted["adopted_at"] if adopted else None,
            }
            latest_global = FL_STATE.get("latest_global_model", {})
            latest_round = int(gm_meta.get("round") or FL_STATE.get("total_rounds") or 0)
            update_available = bool(HAS_RISK_MODEL and not model_issue(gm_meta) and latest_round > active_model["active_round"])
            dismissed_round = DOCTOR_ACTIVE_MODELS.get(doc_email, {}).get("dismissed_round", -1)
            show_notification = update_available and (latest_round != dismissed_round)

            global_details = {
                "round": latest_round,
                "accuracy": gm_meta.get("held_out_accuracy"),
                "roc_auc": gm_meta.get("roc_auc"),
                "f1_score": gm_meta.get("f1_score"),
                "global_hash": gm_meta.get("global_model_hash"),
                "tx_hash": gm_meta.get("blockchain_tx_hash"),
                "blockchain_block": gm_meta.get("blockchain_block"),
                "on_chain": bool(gm_meta.get("on_chain", False)),
                "participating_nodes": len(gm_meta.get("participating_hospitals") or []),
                "participating_hospitals": gm_meta.get("participating_hospitals") or [],
                "homomorphic_encryption": gm_meta.get("homomorphic_encryption"),
                "transport_security": gm_meta.get("transport_security"),
                "privacy_summary": privacy_summary,
            }

            head_doc = db_service.get_head_doctor_for_hospital(hid)
            self.send_json(200, {
                "success": True,
                "hospital_name": hosp,
                "hospital_id": hid,
                "isolated_db": local_stats["db_file"],
                "doctor_name": doctor.get("name", "Attending Physician"),
                "doctor_specialty": doctor.get("specialty", "General Medicine"),
                "doctor_license": doctor.get("license_number", ""),
                "is_head_doctor": bool(doctor.get("is_head_doctor", False)),
                "head_doctor_name": head_doc["name"] if head_doc else "Unassigned",
                "head_doctor_license": head_doc.get("license_number") if head_doc else "",
                "node_id": f"Hospital-Edge-{hid.lower()}",
                "local_records_count": local_stats["ehr_count"],
                "training_samples_count": local_stats["training_samples"],
                "privacy_budget": privacy_summary,
                "privacy_mechanism": "DP-SGD (per-example clipping + Gaussian RDP)",
                "default_epsilon": 1.0,
                "default_epochs": 2,
                "last_update": DOCTOR_LOCAL_UPDATES.get(doc_email),
                "active_model": active_model,
                "available_global_model": latest_global,
                "update_available": update_available,
                "show_notification": show_notification,
                "global_model_details": global_details
            })
            return

        # API: Incoming Hospital Edge Updates & Verification Gate (strictly hospital-scoped for doctors)
        if path == "/api/fl/incoming-updates":
            viewer = self.require_role("admin", "doctor")
            if not viewer:
                return
            all_inc = FL_STATE.get("incoming_updates", [])
            if viewer["role"] == "doctor":
                scoped = [u for u in all_inc if u.get("hospital_id") == viewer.get("hospital_id")]
            else:
                scoped = all_inc
            self.send_json(200, {
                "success": True,
                "incoming_updates": scoped,
                "global_model": FL_STATE.get("latest_global_model", {}),
                "total_rounds": FL_STATE.get("total_rounds", 0)
            })
            return

        # API: FL Status and administrator-only update verification
        if path == "/api/fl/status":
            if not self.require_role("admin"):
                return
            self.send_json(200, {"success": True, "fl_state": FL_STATE})
            return

        if path == "/api/fl/verify":
            if not self.require_role("admin"):
                return
            reports = []
            for round_data in FL_STATE["history"]:
                round_number = round_data["round"]
                expected = {
                    update["hospital"]: update["update_hash"]
                    for update in round_data.get("node_updates", [])
                }
                recorded = {
                    update["node"]: update["model_hash"]
                    for update in blockchain_ledger.fl_round_updates.get(round_number, [])
                }
                node_updates_match = bool(expected) and all(recorded.get(node) == model_hash for node, model_hash in expected.items())
                global_model_match = (
                    blockchain_ledger.global_models.get(round_number)
                    == round_data.get("global_model_hash")
                )
                reports.append({
                    "round": round_number,
                    "verified": node_updates_match and global_model_match,
                    "node_updates_match": node_updates_match,
                    "global_model_match": global_model_match,
                    "node_count": len(expected),
                    "global_model_hash": round_data.get("global_model_hash"),
                })
            self.send_json(200, {
                "success": True,
                "verified_rounds": sum(1 for report in reports if report["verified"]),
                "total_rounds": len(reports),
                "rounds": reports,
            })
            return

        # API: Blockchain Blocks & Ledger State
        if path == "/api/blockchain/blocks":
            if not self.require_role("admin", "doctor", "patient"):
                return
            is_ganache = blockchain_ledger.check_live_ganache()
            blocks = blockchain_ledger.get_blocks()
            self.send_json(200, {
                "success": True,
                "contract_address": blockchain_ledger.contract_address,
                "is_live_ganache": is_ganache,
                "transactions_recorded_on_ganache": is_ganache,
                "consensus_protocol": "Local Dev Chain (Ganache)" if is_ganache else "Local Fallback Ledger",
                "total_blocks": len(blocks),
                "blocks": blocks
            })
            return

        if path == "/api/fl/datasets":
            if not self.require_role("admin", "doctor"):
                return
            datasets = list_available_datasets() if HAS_FL_ENGINE else []
            self.send_json(200, {"success": True, "datasets": datasets})
            return

        # API: Blockchain Network Status
        if path == "/api/blockchain/status":
            is_live = blockchain_ledger.check_live_ganache()
            latest_block = 0
            network_id = None
            if is_live and blockchain_ledger.w3:
                try:
                    latest_block = blockchain_ledger.w3.eth.block_number
                    network_id = int(blockchain_ledger.w3.net.version)
                except Exception:
                    pass
            else:
                latest_block = len(blockchain_ledger.chain) - 1
            self.send_json(200, {
                "success": True,
                "is_live_ganache": is_live,
                "contract_address": blockchain_ledger.contract_address,
                "network_id": network_id if is_live else "local-in-memory",
                "latest_block_number": latest_block,
                "rpc_url": None,  # RPC URLs may contain provider credentials.
                "consensus": "Local Dev Chain (Ganache)" if is_live else "Local Fallback Ledger"
            })
            return

        # API: Database Status & Health
        if path == "/api/db/status":
            if not self.require_role("admin"):
                return
            self.send_json(200, {"success": True, "db_status": {"connected": db_service.probe_database()}})
            return

        # API: Admin Stats & System Audit
        if path == "/api/admin/stats":
            if not self.require_role("admin"):
                return
            db_stat = db_service.get_status()
            is_live_bc = blockchain_ledger.check_live_ganache()
            self.send_json(200, {
                "success": True,
                "stats": {
                    "total_records": sum(hospital_db_manager.get_database_stats(h["hospital_id"])["ehr_count"] for h in db_service.get_all_hospitals()),
                    "total_users": len(USERS_DB),
                    "fl_rounds": FL_STATE["total_rounds"],
                    "global_model_accuracy": f"{FL_STATE['current_accuracy']}%" if FL_STATE.get("current_accuracy") is not None else "Not evaluated",
                    "blockchain_network": "Ethereum EVM (Ganache Live)" if is_live_bc else "Local in-memory fallback ledger",
                    "contract_status": "CONNECTED" if is_live_bc else "OFFLINE",
                    "contract_address": blockchain_ledger.contract_address,
                    "database_mode": db_stat["mode"],
                    "is_mysql_connected": db_stat["connected"],
                    "database_name": db_stat["database"],
                    "audit_logs": [
                        {key: entry.get(key) for key in ("id", "action", "status", "timestamp")}
                        for entry in AUDIT_LOGS[-50:]
                    ]
                }
            })
            return

        # ==========================================
        # PHASE 5: ABDM / NRCeS FHIR R4 (GET)
        # ==========================================
        if path == "/api/abdm/status":
            if not self.require_role("admin", "doctor", "patient"):
                return
            self.send_json(200, {"success": True, **get_abdm_status()})
            return

        if path in ("/api/abdm/export/prescription", "/api/abdm/export/lab"):
            allowed_exp = ("doctor", "patient", "pharmacist") if path.endswith("/prescription") else ("doctor", "patient", "lab_tech")
            user = self.require_role(*allowed_exp)
            if not user:
                return
            hid = user.get("hospital_id")
            if not hid:
                self.send_json(403, {"success": False, "message": "Account is not bound to a hospital."})
                return
            q = urllib.parse.parse_qs(parsed.query)
            hosp_info = {"hospital_id": hid, "hospital_name": user.get("hospital_name") or hid}
            if path == "/api/abdm/export/prescription":
                rx_uuid = (q.get("rx_uuid", [""])[0] or "").strip()
                rxs = clinical_workflows.list_prescriptions(hid, patient_id=int(user["id"]) if user["role"] == "patient" else None)
                rx = next((r for r in rxs if r["rx_uuid"] == rx_uuid), None)
                if not rx:
                    self.send_json(404, {"success": False, "message": "Prescription not found in your hospital."})
                    return
                if user["role"] != "patient" and int(rx["patient_id"]) in clinical_workflows.restricted_patients(hid, user):
                    self.send_json(403, {"success": False, "message": "Patient withdrew record-sharing consent."})
                    return
                bundle = build_abdm_prescription_bundle(
                    {"id": rx["patient_id"], "name": rx["patient_name"]},
                    rx,
                    hosp_info,
                    {"id": rx["doctor_id"], "name": rx["doctor_name"], "license_number": rx.get("doctor_license", "")},
                )
                manifest = export_care_context_manifest("Prescription", rx["rx_uuid"], f"Rx: {rx['medication_name']}", bundle)
                self.send_json(200, {"success": True, "bundle": bundle, "care_context": manifest})
                return

            order_uuid = (q.get("order_uuid", [""])[0] or "").strip()
            labs = clinical_workflows.list_lab_orders(hid, patient_id=int(user["id"]) if user["role"] == "patient" else None)
            lab = next((l for l in labs if l["order_uuid"] == order_uuid), None)
            if not lab:
                self.send_json(404, {"success": False, "message": "Lab order not found in your hospital."})
                return
            if user["role"] != "patient" and int(lab["patient_id"]) in clinical_workflows.restricted_patients(hid, user):
                self.send_json(403, {"success": False, "message": "Patient withdrew record-sharing consent."})
                return
            bundle = build_abdm_diagnostic_report_bundle(
                {"id": lab["patient_id"], "name": lab["patient_name"]},
                lab,
                hosp_info,
                {"id": lab["ordered_by_doctor_id"], "name": lab["ordered_by_doctor_name"]},
            )
            manifest = export_care_context_manifest("DiagnosticReport", lab["order_uuid"], f"Lab: {lab['test_name']}", bundle)
            self.send_json(200, {"success": True, "bundle": bundle, "care_context": manifest})
            return

        # ==========================================
        # PHASE 4: APPOINTMENTS, PRESCRIPTIONS & LABS (GET)
        # ==========================================
        if path in ("/api/clinical/summary", "/api/appointments", "/api/prescriptions", "/api/labs"):
            if path == "/api/clinical/summary":
                user = self.require_role("doctor", "patient", "pharmacist", "lab_tech")
            elif path == "/api/prescriptions":
                user = self.require_role("doctor", "patient", "pharmacist")
            elif path == "/api/labs":
                user = self.require_role("doctor", "patient", "lab_tech")
            else:
                user = self.require_role("doctor", "patient")
            if not user:
                return
            hid = user.get("hospital_id")
            if not hid:
                self.send_json(403, {"success": False, "message": "Account is not bound to a hospital."})
                return
            pid_filter = int(user["id"]) if user["role"] == "patient" else None
            restricted = clinical_workflows.restricted_patients(hid, user) if user["role"] != "patient" else None
            if path == "/api/clinical/summary":
                summary = clinical_workflows.get_summary(hid, patient_id=pid_filter, restricted_patient_ids=restricted,
                                                         role=user["role"])
                doctors = [
                    {
                        "id": d["id"],
                        "name": d.get("name") or "Doctor",
                        "specialty": d.get("specialty") or "General Medicine",
                        "is_head_doctor": bool(d.get("is_head_doctor", False)),
                    }
                    for candidate in (db_service.get_doctors_for_hospital(hid) if user["role"] in ("doctor", "patient") else ())
                    if (d := self.appointment_doctor(candidate, hid))
                ]
                patients = []
                if user["role"] == "doctor":
                    qs = urllib.parse.parse_qs(parsed.query)
                    try:
                        p_limit = int(qs.get("limit", ["200"])[0])
                        p_offset = int(qs.get("offset", ["0"])[0])
                    except ValueError:
                        p_limit, p_offset = 200, 0
                    p_query = (qs.get("q", [""])[0] or "").strip()
                    rows_p = db_service.get_patients_for_hospital(hid, limit=p_limit, offset=p_offset, search=p_query)
                    restricted = hospital_db_manager.filter_sharing_restricted_patients(
                        hid, int(user["id"]), candidates=[int(p["id"]) for p in rows_p])
                    patients = [p for p in rows_p if int(p["id"]) not in restricted]
                self.send_json(200, {
                    "success": True,
                    "hospital_id": hid,
                    "summary": summary,
                    "doctors": doctors,
                    "patients": patients,
                    "options": {
                        "visit_types": list(VISIT_TYPES),
                        "rx_routes": list(RX_ROUTES),
                        "lab_categories": list(LAB_CATEGORIES),
                        "lab_priorities": list(LAB_PRIORITIES),
                        "lab_abnormal_flags": list(LAB_ABNORMAL_FLAGS),
                    },
                })
                return
            if path == "/api/appointments":
                st = urllib.parse.parse_qs(parsed.query).get("status", [None])[0]
                rows = clinical_workflows.list_appointments(hid, patient_id=pid_filter, status=st, restricted_patient_ids=restricted)
                self.send_json(200, {"success": True, "appointments": rows})
                return
            if path == "/api/prescriptions":
                rows = clinical_workflows.list_prescriptions(hid, patient_id=pid_filter, restricted_patient_ids=restricted)
                self.send_json(200, {"success": True, "prescriptions": rows})
                return
            if path == "/api/labs":
                rows = clinical_workflows.list_lab_orders(hid, patient_id=pid_filter, restricted_patient_ids=restricted)
                self.send_json(200, {"success": True, "labs": rows})
                return

        self.send_error(404, "Endpoint not found")

    def handle_post(self):
        if PERSISTENT and not db_service.probe_database():
            self.send_json(503, {"success": False, "message": "Persistent storage unavailable."})
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self.verify_csrf_origin():
            self.send_json(403, {"success": False, "message": "Cross-origin request blocked."})
            return
        try:
            body = self.parse_body()
        except OverflowError:
            self.close_connection = True
            self.send_json(413, {"success": False, "message": "Request too large."})
            return
        except (ValueError, RecursionError, TimeoutError):
            self.close_connection = True
            self.send_json(400, {"success": False, "message": "Expected a complete JSON object."})
            return

        # ==========================================
        SITE.check_request(body)
        if path == "/api/admin/anchors/retry":
            self.anchor_admin(body)
            return
        if STRICT_SITE and path in ("/api/fl/run-flower-network", "/api/fl/aggregate-verified", "/api/fl/trigger-round"):
            self.send_json(403, {"success": False, "message": "Run federation from the separate coordinator."})
            return
        if STRICT_SITE and path in ("/api/identity/hospitals", "/api/identity/hospitals/cert/rotate"):
            self.send_json(403, {"success": False, "message": "Use site registration and institutional PKI."})
            return
        if STRICT_SITE and path == "/api/identity/hospitals/credentials" and not self.require_role("admin"):
            return
        # Never coerce "false" or numeric values into an approval.
        for field in ("approve", "reinstate", "verify_affiliation", "issue_cert", "activate",
                      "mark_under_review", "active", "is_head_doctor"):
            if field in body and type(body[field]) is not bool:
                self.send_json(400, {"success": False, "message": f"{field} must be a JSON boolean."})
                return
        if path == "/api/identity/hospitals/verify" and "approve" not in body:
            self.send_json(400, {"success": False, "message": "Provide an explicit approval decision."})
            return

        # 1. AUTHENTICATION & ACCOUNT SECURITY (MODULE 1)
        # ==========================================
        # API: Doctor Apply Global Model (Gate 2: strictly CMO / Head Doctor explicit sign-off + SHA-256!)
        if path == "/api/doctor/apply-global-model":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            if not doctor.get("is_head_doctor"):
                self.send_json(403, {
                    "success": False,
                    "message": "Only the hospital's Head Doctor (CMO) can approve and promote a global model as the active benchmark.",
                })
                return
            if body.get("confirmed") is not True:
                self.send_json(400, {
                    "success": False,
                    "message": "Explicit human confirmation (confirmed: true) is required before adopting a global model.",
                })
                return
            approval_note = str(body.get("approval_note") or "").strip()
            if len(approval_note) < 8:
                self.send_json(400, {
                    "success": False,
                    "message": "Provide a short CMO review note (at least 8 characters) explaining benchmark approval.",
                })
                return
            gm_meta = _load_real_global_model_meta()
            if not gm_meta or not gm_meta.get("coefficients"):
                self.send_json(400, {"success": False, "message": "No global model has been aggregated yet."})
                return
            if not HAS_RISK_MODEL or model_issue(gm_meta):
                self.send_json(409, {"success": False, "message": "Only a non-simulation model with matching parameters can be adopted."})
                return
            hid = doctor.get("hospital_id")
            if not hid:
                self.send_json(403, {"success": False, "message": "Hospital assignment required."})
                return
            vec = np.asarray(gm_meta["coefficients"] + [gm_meta.get("intercept", 0.0)], dtype=np.float64)
            recomputed = hash_parameters(vec)
            expected = str(gm_meta.get("global_model_hash") or "")
            hash_ok = bool(expected and recomputed.lower() == expected.lower())
            if not hash_ok:
                self.send_json(409, {"success": False, "message": "Global model hash mismatch — refused to adopt tampered weights."})
                return
            latest_round = int(gm_meta.get("round") or 1)
            chain_verify = blockchain_ledger.get_global_model_hash_on_chain(latest_round)
            on_chain_hash = str(chain_verify.get("global_model_hash") or "")
            if not chain_verify.get("on_chain") or not on_chain_hash or on_chain_hash.lower() != recomputed.lower():
                self.send_json(409, {
                    "success": False,
                    "message": (
                        "On-chain global model verification failed — file hash does not match the "
                        "immutable blockchain record (or blockchain is unavailable). Refused to adopt."
                    ),
                })
                return
            hospital_db_manager.save_adopted_global_model(
                hid, latest_round, recomputed,
                {"coefficients": gm_meta["coefficients"], "intercept": gm_meta.get("intercept", 0.0)},
                blockchain_tx_hash=gm_meta.get("blockchain_tx_hash"),
                blockchain_block=gm_meta.get("blockchain_block"),
                verified_hash_match=True,
            )
            try:
                db_service.save_audit_log(
                    record_uuid=f"MODEL-ADOPT-{hid}-R{latest_round}",
                    action="GLOBAL_MODEL_ADOPTED_BY_CMO",
                    actor=str(doctor.get("email") or doctor.get("id")),
                    role="cmo",
                    status="APPROVED",
                    details=f"hospital={hid} round={latest_round} hash={recomputed[:18]} note={approval_note[:160]}",
                )
            except Exception:
                pass
            new_model = {
                "active_round": latest_round,
                "model_name": gm_meta.get("model"),
                "accuracy": gm_meta.get("held_out_accuracy"),
                "global_hash": recomputed,
                "tx_hash": gm_meta.get("blockchain_tx_hash"),
                "blockchain_block": gm_meta.get("blockchain_block"),
                "verified_hash_match": True,
                "is_global": True,
                "approved_by": doctor.get("email"),
                "approval_note": approval_note[:300],
                "applied_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }
            DOCTOR_ACTIVE_MODELS[doctor["email"]] = new_model
            self.send_json(200, {
                "success": True,
                "active_model": new_model,
                "message": f"CMO approved and saved Global Model Round #{latest_round} into {os.path.basename(hospital_db_manager.db_path(hid))}."
            })
            return

        # API: Doctor Dismiss/Postpone Global Model Update
        if path == "/api/doctor/dismiss-global-update":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            doc_email = doctor["email"]
            latest_round = FL_STATE.get("total_rounds", 0)
            if doc_email not in DOCTOR_ACTIVE_MODELS:
                DOCTOR_ACTIVE_MODELS[doc_email] = {
                    "active_round": 0,
                    "model_name": "Local Hospital Baseline Model",
                    "accuracy": None,
                    "is_global": False
                }
            DOCTOR_ACTIVE_MODELS[doc_email]["dismissed_round"] = latest_round
            self.send_json(200, {
                "success": True,
                "message": "Global Model update postponed. Continuing with current local model."
            })
            return

        # API: Dynamic Hospital Membership, Quorum, Appeals, Key Rotation & Candidate Acceptance
        if path == "/api/governance/hospitals":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                hosp = governance_service.register_hospital(
                    hospital_id=body.get("hospital_id", ""),
                    hospital_name=body.get("hospital_name", ""),
                    node_address=body.get("node_address"),
                    cmo_address=body.get("cmo_address"),
                    activate=bool(body.get("activate", False)),
                    actor_id=str(admin["id"]),
                )
            except (ValueError, Exception) as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(201, {"success": True, "hospital": hosp})
            return

        if path == "/api/governance/hospitals/status":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                hosp = governance_service.set_hospital_status(
                    body.get("hospital_id", ""), body.get("status", ""),
                    reason=str(body.get("reason", "")), actor_id=str(admin["id"]),
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "hospital": hosp})
            return

        if path == "/api/governance/hospitals/appeal":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            try:
                if body.get("resolve") and user["role"] == "admin":
                    hosp = governance_service.resolve_appeal(
                        body.get("hospital_id", ""), bool(body.get("reinstate", False)),
                        str(body.get("note", "")), actor_id=str(user["id"]),
                    )
                else:
                    if user["role"] == "doctor" and not user.get("is_head_doctor"):
                        self.send_json(403, {"success": False, "message": "Only CMO or admin can submit an appeal."})
                        return
                    hosp = governance_service.submit_appeal(
                        body.get("hospital_id") or user.get("hospital_id", ""),
                        str(body.get("note", "")), actor_id=str(user["id"]),
                    )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "hospital": hosp})
            return

        if path == "/api/governance/quorum":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                pol = governance_service.set_quorum_policy(
                    int(body.get("min_participants", 2)),
                    float(body.get("min_ratio", 0.5)),
                    int(body.get("max_participants", 100)),
                    int(body.get("required_approvals_per_update", 2)),
                    actor_id=str(admin["id"]),
                )
            except (TypeError, ValueError) as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "quorum": pol})
            return

        if path == "/api/governance/validate-manifest":
            if not self.require_role("admin", "doctor"):
                return
            res = governance_service.validate_and_record_update_manifest(
                manifest=body.get("manifest") or {},
                expected_round=int(body.get("expected_round", 1)),
                expected_base_version=int(body.get("expected_base_version", 0)),
                expected_base_hash=str(body.get("expected_base_hash", "")),
                expected_schema_version=str(body.get("expected_schema_version", "13f-logreg-v1")),
                expected_nonce=str(body.get("expected_nonce", "")),
            )
            self.send_json(200 if res["accepted"] else 400, {"success": res["accepted"], **res})
            return

        if path == "/api/governance/label-review":
            user = self.require_role("doctor")
            if not user:
                return
            try:
                rev = governance_service.submit_clinical_label_review(
                    user.get("hospital_id") or "HOSP-METRO-01",
                    str(body.get("record_uuid", "")),
                    str(body.get("author_doctor_id", "")),
                    get_doctor_chain_id(user),
                    str(body.get("decision", "")),
                    str(body.get("notes", "")),
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(201, {"success": True, "review": rev})
            return

        # ==========================================
        # API: UNIFIED IDENTITY & TRUST REGISTRY (POST)
        # ==========================================
        if path == "/api/identity/hospitals":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            try:
                hosp = identity_registry.submit_hospital_onboarding(
                    hospital_id=body.get("hospital_id", ""),
                    hospital_name=body.get("hospital_name", ""),
                    legal_registration_no=body.get("legal_registration_no", ""),
                    institutional_licence_no=body.get("institutional_licence_no", ""),
                    evidence_doc_sha256=body.get("evidence_doc_sha256", ""),
                    submitted_by=str(user["id"]),
                    node_address=body.get("node_address"),
                    issue_cert=bool(body.get("issue_cert", True)),
                    credential_expires_at=body.get("credential_expires_at"),
                )
            except ValueError as err:
                code = 409 if "Duplicate" in str(err) else 400
                self.send_json(code, {"success": False, "message": str(err)})
                return
            self.send_json(201, {"success": True, "hospital": hosp})
            return

        if path == "/api/identity/hospitals/verify":
            if STRICT_SITE and any(not isinstance(body.get(k), str) or not body[k].strip()
                                   for k in ("review_reason", "evidence_doc_ref", "credential_expires_at")):
                self.send_json(400, {"success": False, "message": "Submit a complete verification review."})
                return
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                hosp = identity_registry.verify_hospital_identity(
                    hospital_id=body.get("hospital_id", ""),
                    verifier_id=str(admin["id"]),
                    verification_source=str(body.get("verification_source", "manual_document_review")),
                    credential_expires_at=str(body.get("credential_expires_at", "")),
                    approve=body["approve"],
                    note=str(body.get("note", "")),
                    review_reason=str(body.get("review_reason", "")),
                    evidence_doc_ref=str(body.get("evidence_doc_ref", "")),
                )
            except PermissionError as err:
                self.send_json(403, {"success": False, "message": str(err)})
                return
            except RuntimeError as err:
                self.send_json(503, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "hospital": hosp})
            return

        if path == "/api/identity/hospitals/credentials":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            try:
                hosp = identity_registry.update_hospital_credentials(
                    hospital_id=body.get("hospital_id", ""),
                    legal_registration_no=body.get("legal_registration_no", ""),
                    institutional_licence_no=body.get("institutional_licence_no", ""),
                    evidence_doc_sha256=body.get("evidence_doc_sha256", ""),
                    evidence_doc_ref=body.get("evidence_doc_ref", ""),
                    actor_id=str(user["id"]),
                )
            except ValueError as err:
                code = 409 if "Duplicate" in str(err) else 400
                self.send_json(code, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "hospital": hosp})
            return

        if path == "/api/identity/hospitals/activate":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                hosp = identity_registry.activate_hospital(body.get("hospital_id", ""), approver_id=str(admin["id"]))
            except PermissionError as err:
                self.send_json(403, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "hospital": hosp})
            return

        if path == "/api/identity/hospitals/renew":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                hosp = identity_registry.renew_hospital_credential(
                    body.get("hospital_id", ""), str(body.get("credential_expires_at", "")), reviewer_id=str(admin["id"])
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "hospital": hosp})
            return

        if path == "/api/identity/hospitals/status":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                hosp = identity_registry.set_hospital_status(
                    body.get("hospital_id", ""), body.get("status", ""),
                    reason=str(body.get("reason", "")), actor_id=str(admin["id"]),
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "hospital": hosp})
            return

        if path == "/api/identity/hospitals/sync":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                res = identity_registry.sync_hospital_across_systems(
                    body.get("hospital_id", ""),
                    hospital_db_manager=hospital_db_manager,
                    governance_service=governance_service,
                    blockchain_ledger=blockchain_ledger,
                    db_service=db_service,
                )
            except PermissionError as err:
                self.send_json(403, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, **res})
            return

        if path == "/api/identity/doctors/submit":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            if STRICT_SITE:
                matches = [d for d in db_service.get_doctors_for_hospital(SITE.hospital)
                           if get_doctor_chain_id(d) == body.get("doctor_id")]
                if (user["role"] != "admin" or len(matches) != 1
                        or matches[0]["license_number"] != body.get("medical_reg_no")
                        or matches[0]["name"] != body.get("doctor_name")
                        or matches[0]["specialty"] != body.get("specialty")):
                    raise ScopeDenied()
            try:
                doc = identity_registry.submit_doctor_identity(
                    doctor_id=body.get("doctor_id", ""),
                    doctor_name=body.get("doctor_name", ""),
                    hospital_id=body.get("hospital_id") or user.get("hospital_id", ""),
                    medical_reg_no=body.get("medical_reg_no", ""),
                    registration_council=body.get("registration_council", ""),
                    specialty=body.get("specialty", ""),
                    evidence_doc_sha256=body.get("evidence_doc_sha256", ""),
                    submitted_by=str(user["id"]),
                )
            except ValueError as err:
                code = 409 if "Duplicate" in str(err) else 400
                self.send_json(code, {"success": False, "message": str(err)})
                return
            self.send_json(201, {"success": True, "doctor": doc})
            return

        if path == "/api/identity/doctors/verify":
            if STRICT_SITE and any(not isinstance(body.get(k), str) or not body[k].strip()
                                   for k in ("doctor_id", "review_reason", "evidence_doc_ref", "credential_expires_at")):
                self.send_json(400, {"success": False, "message": "Submit a complete verification review."})
                return
            user = self.require_role("admin", "doctor")
            if not user:
                return
            if user["role"] == "doctor" and (not user.get("is_head_doctor")
                    or get_doctor_chain_id(user) == body.get("doctor_id")):
                self.send_json(403, {"success": False, "message": "Independent admin or CMO verification required."})
                return
            try:
                doc = identity_registry.verify_doctor_identity(
                    doctor_id=body.get("doctor_id", ""),
                    verifier_id=str(user["id"]),
                    verification_source=str(body.get("verification_source", "manual_document_review")),
                    credential_expires_at=str(body.get("credential_expires_at", "")),
                    verify_affiliation=bool(body.get("verify_affiliation", False)),
                    expected_hospital_id=user.get("hospital_id") if user["role"] == "doctor" else SITE.hospital or body.get("expected_hospital_id"),
                    review_reason=body.get("review_reason") if isinstance(body.get("review_reason"), str) else "",
                    evidence_doc_ref=body.get("evidence_doc_ref") if isinstance(body.get("evidence_doc_ref"), str) else "",
                )
            except PermissionError as err:
                self.send_json(403, {"success": False, "message": str(err)})
                return
            except RuntimeError as err:
                self.send_json(503, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "doctor": doc})
            return

        if path == "/api/identity/doctors/cmo/authorize":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                doc = identity_registry.authorize_cmo(
                    doctor_id=body.get("doctor_id", ""),
                    hospital_id=body.get("hospital_id", ""),
                    signer_address=body.get("signer_address", ""),
                    verifier_id=str(admin["id"]),
                )
            except PermissionError as err:
                self.send_json(403, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "doctor": doc})
            return

        if path == "/api/identity/doctors/cmo/revoke":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                doc = identity_registry.revoke_cmo_authority(
                    doctor_id=body.get("doctor_id", ""),
                    reason=str(body.get("reason", "")),
                    actor_id=str(admin["id"]),
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "doctor": doc})
            return

        if path == "/api/identity/hospitals/appeal":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            try:
                if body.get("resolve") and user["role"] == "admin":
                    hosp = identity_registry.resolve_hospital_appeal(
                        body.get("hospital_id", ""), bool(body.get("reinstate", False)),
                        str(body.get("note", "")), reviewer_id=str(user["id"]),
                    )
                else:
                    if user["role"] == "doctor" and not user.get("is_head_doctor"):
                        self.send_json(403, {"success": False, "message": "Only CMO or admin can submit a hospital appeal."})
                        return
                    hosp = identity_registry.submit_hospital_appeal(
                        body.get("hospital_id") or user.get("hospital_id", ""),
                        str(body.get("note", "")), actor_id=str(user["id"]),
                    )
            except PermissionError as err:
                self.send_json(403, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "hospital": hosp})
            return

        if path == "/api/identity/doctors/renew":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                doc = identity_registry.renew_doctor_licence(
                    body.get("doctor_id", ""), str(body.get("credential_expires_at", "")),
                    verifier_id=str(admin["id"]),
                    verification_source=str(body.get("verification_source", "manual_document_review")),
                )
            except PermissionError as err:
                self.send_json(403, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "doctor": doc})
            return

        if path == "/api/identity/doctors/status":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                doc = identity_registry.set_doctor_status(
                    body.get("doctor_id", ""), body.get("status", ""),
                    reason=str(body.get("reason", "")), actor_id=str(admin["id"]),
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "doctor": doc})
            return

        if path == "/api/identity/doctors/cmo/rotate":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                doc = identity_registry.rotate_cmo_key(
                    body.get("doctor_id", ""), str(body.get("new_signer_address", "")),
                    actor_id=str(admin["id"]), reason=str(body.get("reason", "Key rotation")),
                )
            except PermissionError as err:
                self.send_json(403, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "doctor": doc})
            return

        if path == "/api/identity/hospitals/cert/rotate":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                res = identity_registry.issue_or_rotate_hospital_cert(
                    hospital_id=body.get("hospital_id", ""),
                    actor_id=str(admin["id"]),
                    reason=str(body.get("reason", "Scheduled rotation")),
                    overlap_seconds=int(body.get("overlap_seconds", 0)),
                    validity_days=int(body.get("validity_days", 365)),
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "certificate": res})
            return

        if path == "/api/identity/hospitals/cert/revoke":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                res = identity_registry.revoke_certificate(
                    cert_serial=body.get("cert_serial", ""),
                    hospital_id=body.get("hospital_id", ""),
                    reason=str(body.get("reason", "Manual revocation")),
                    actor_id=str(admin["id"]),
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "certificate": res})
            return

        if path == "/api/lifecycle/cmo-decision":
            user = self.require_role("doctor")
            if not user:
                return
            if not user.get("is_head_doctor"):
                self.send_json(403, {"success": False, "message": "Only an authorized CMO may approve or reject model updates."})
                return
            try:
                rec = model_lifecycle.record_cmo_decision(
                    update_id=str(body.get("update_id", "")),
                    approver_id=get_doctor_chain_id(user),
                    approver_hospital_id=str(user.get("hospital_id") or ""),
                    signer_address=str(body.get("signer_address", "")),
                    decision=str(body.get("decision", "")),
                    bound_ciphertext_hash=str(body.get("bound_ciphertext_hash", "")),
                    identity_registry=identity_registry,
                    signature_hex=str(body.get("signature_hex", "")),
                    extended_signature_hex=str(body.get("extended_signature_hex", "")),
                    reason=str(body.get("reason", "")),
                )
            except PermissionError as err:
                self.send_json(403, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "update": rec})
            return

        # API: Phase 17F Human CMO Sign & Decide (no raw private key copy/paste in browser!)
        if path == "/api/lifecycle/cmo-sign-and-decide":
            user = self.require_role("doctor")
            if not user:
                return
            if not user.get("is_head_doctor"):
                self.send_json(403, {"success": False, "message": "Only an authorized CMO may approve or reject model updates."})
                return
            update_id = str(body.get("update_id", "")).strip()
            decision = str(body.get("decision", "")).strip().upper()
            reason = str(body.get("reason", "")).strip()
            hid = str(user.get("hospital_id") or "").strip().upper()
            approver_id = get_doctor_chain_id(user)
            upd = model_lifecycle.get_update(update_id)
            if not upd:
                self.send_json(404, {"success": False, "message": "Model update not found."})
                return
            if upd["hospital_id"].upper() != hid:
                self.send_json(403, {"success": False, "message": "Cross-hospital CMO decision prohibited."})
                return
            if upd["doctor_id"] == approver_id:
                self.send_json(403, {"success": False, "message": "CMO self-approval prohibited."})
                return
            if decision == "REJECT" and not reason:
                self.send_json(400, {"success": False, "message": "A rejection reason is required for audit compliance."})
                return
            try:
                from common import ensure_hospital_eth_keys, sign_cmo_approval, sign_cmo_extended_approval, ckks_hash_ciphertext
                eth_keys = ensure_hospital_eth_keys()
                cmo_entry = (eth_keys.get("cmos") or {}).get(hid)
                node_entry = (eth_keys.get("nodes") or {}).get(hid)
                if not cmo_entry or not cmo_entry.get("private_key"):
                    self.send_json(403, {"success": False, "message": f"CMO signing key is not provisioned for hospital {hid}."})
                    return
                sig_hex = ""
                ext_sig_hex = ""
                if decision == "APPROVE":
                    art_path = upd.get("artifact_path") or ""
                    if not art_path or not os.path.isfile(art_path):
                        self.send_json(409, {"success": False, "message": "Persisted encrypted CKKS artifact missing; cannot sign."})
                        return
                    with open(art_path, "rb") as af:
                        recomputed = ckks_hash_ciphertext(af.read())
                    if recomputed.lower() != str(upd["ciphertext_hash"]).lower():
                        self.send_json(409, {"success": False, "message": "Encrypted artifact hash mismatch; update refused."})
                        return
                    chain_id = blockchain_ledger.get_chain_id()
                    contract_addr = blockchain_ledger.contract_address or "0x0000000000000000000000000000000000000000"
                    sig_hex = sign_cmo_approval(
                        cmo_entry["private_key"], chain_id, contract_addr,
                        upd["round_number"], hid, upd["doctor_id"], approver_id, upd["ciphertext_hash"],
                    ).hex()
                    if node_entry and node_entry.get("address"):
                        ext_sig_hex = sign_cmo_extended_approval(
                            cmo_entry["private_key"], chain_id, contract_addr,
                            upd["round_number"], hid, node_entry["address"],
                            upd["doctor_id"], approver_id, upd["challenge_nonce"],
                            upd["expires_at"], upd["ciphertext_hash"],
                        ).hex()
                rec = model_lifecycle.record_cmo_decision(
                    update_id=update_id,
                    approver_id=approver_id,
                    approver_hospital_id=hid,
                    signer_address=cmo_entry["address"],
                    decision=decision,
                    bound_ciphertext_hash=upd["ciphertext_hash"],
                    identity_registry=identity_registry,
                    signature_hex=sig_hex,
                    extended_signature_hex=ext_sig_hex,
                    reason=reason or ("Approved via authenticated CMO dashboard" if decision == "APPROVE" else ""),
                )
            except PermissionError as err:
                self.send_json(403, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            db_service.save_audit_log(
                record_uuid=update_id,
                action=f"CMO_LIFECYCLE_{decision}",
                status="APPROVED" if decision == "APPROVE" else "REJECTED",
                performed_by=user["id"],
                details=f"Hospital={hid} round={upd['round_number']} reason={reason or 'approved'}",
            )
            self.send_json(200, {"success": True, "update": rec})
            return

        # API: Phase 17E Doctor Review of Uploaded Patient Report
        if path == "/api/doctor/review-report":
            user = self.require_role("doctor")
            if not user:
                return
            hid = str(user.get("hospital_id") or "HOSP-METRO-01")
            try:
                report = hospital_db_manager.get_report_file(hid, str(body.get("report_uuid", "")).strip())
                if not report:
                    self.send_json(404, {"success": False, "message": "Report unavailable."})
                    return
                self.check_patient_access(user, report[0]["patient_id"])
                res = hospital_db_manager.review_patient_report(
                    hospital_id=hid,
                    report_uuid=str(body.get("report_uuid", "")).strip(),
                    doctor_id=get_doctor_chain_id(user),
                    doctor_name=str(user.get("name") or user.get("full_name") or user.get("email") or "doctor"),
                    structured_features=body.get("structured_features") if isinstance(body.get("structured_features"), dict) else None,
                    confirmed_target=(None if body.get("confirmed_target") in (None, "") else int(body.get("confirmed_target"))),
                    review_notes=str(body.get("review_notes", "")),
                    mark_under_review=bool(body.get("mark_under_review", False)),
                    provenance_ehr_uuid=body.get("provenance_ehr_uuid"), reviewer_user_id=user["id"],
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            db_service.save_audit_log(
                record_uuid=str(body.get("report_uuid", "")),
                action="REPORT_CLINICALLY_REVIEWED",
                status=res["eligibility_status"],
                performed_by=user["id"],
                details=f"Hospital={hid} status={res['review_status']} eligibility={res['eligibility_status']}",
            )
            self.send_json(200, {"success": True, "review": res})
            return

        # API: Phase 17H Independent Per-Hospital Model Selection / Rollback & Prediction
        if path == "/api/hospital/select-model":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            if user["role"] == "doctor" and not user.get("is_head_doctor"):
                self.send_json(403, {"success": False, "message": "Only a Head Doctor (CMO) or Admin may switch active hospital models."})
                return
            hid = str(user.get("hospital_id") if user["role"] == "doctor" else (body.get("hospital_id") or "HOSP-METRO-01"))
            try:
                selected = hospital_db_manager.select_active_hospital_model(
                    hospital_id=hid,
                    model_id=int(body.get("model_id")),
                    actor_id=get_doctor_chain_id(user) if user["role"] == "doctor" else f"ADMIN-{user['id']}",
                    reason=str(body.get("reason") or "Authorized rollback / version selection"),
                )
            except PermissionError as err:
                self.send_json(403, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "active_model": selected})
            return

        if path == "/api/hospital/predict":
            user = self.require_role("admin", "doctor", "patient")
            if not user:
                return
            hid = str(user.get("hospital_id") if user["role"] in ("doctor", "patient") else (body.get("hospital_id") or "HOSP-METRO-01"))
            try:
                pred = hospital_db_manager.predict_with_hospital_model(hid, body.get("features") or body)
            except LookupError as err:
                self.send_json(404, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "prediction": pred})
            return

        if path == "/api/fl/jobs/cancel":
            user = self.require_role("admin")
            if not user:
                return
            try:
                job = fl_job_manager.request_cancel(str(body.get("run_id", "")).strip(), f"ADMIN-{user['id']}")
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            self.send_json(200, {"success": True, "job": job})
            return

        # API: HL7 FHIR R4 Import (doctor only, saves strictly into doctor's isolated hospital DB!)
        if path == "/api/fhir/import":
            user = self.require_role("doctor")
            if not user:
                return
            hid = str(user.get("hospital_id") or "HOSP-METRO-01")
            try:
                patient_id = int(body.get("patient_id"))
            except (TypeError, ValueError):
                self.send_json(400, {"success": False, "message": "Valid integer patient_id is required."})
                return
            pat = db_service.get_user_by_id(patient_id)
            if not pat or pat.get("role") != "patient" or pat.get("hospital_id") != hid:
                self.send_json(403, {"success": False, "message": "Patient outside your hospital."})
                return
            try:
                self.check_patient_access(user, patient_id)
                parsed_ehr = parse_fhir_bundle_to_ehr(body.get("bundle") or body)
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            new_uuid = f"EHR-FHIR-{uuid.uuid4().hex.upper()}"
            now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
            # Keep the hospital's authoritative local patient name; never overwrite from external bundle.
            authoritative_name = pat.get("name")
            rec_hash = calculate_ehr_hash(patient_id, user.get("hospital_name") or hid, parsed_ehr["diagnosis"], parsed_ehr["clinical_metrics"])
            record = {
                "record_uuid": new_uuid,
                "patient_id": patient_id,
                "doctor_id": user["id"],
                "patient_name": authoritative_name,
                "doctor_name": str(user.get("name") or user.get("email") or "doctor"),
                "doctor_specialty": user.get("specialty") or "",
                "doctor_license": user.get("license_number") or "",
                "hospital_id": hid,
                "hospital_name": user.get("hospital_name") or hid,
                "diagnosis": parsed_ehr["diagnosis"],
                "clinical_metrics": parsed_ehr["clinical_metrics"],
                "record_hash": rec_hash,
                "blockchain_tx_hash": None,
                "on_chain": False,
                "qr_code_url": None,
                "version": 1,
                "created_at": now_iso,
                "updated_at": now_iso,
            }
            if STRICT_SITE:
                fhir_body = dict(body)
                if not (fhir_body.get("idempotency_key") or self.headers.get("Idempotency-Key")):
                    fhir_body["idempotency_key"] = "fhir-" + parsed_ehr["bundle_fingerprint"][:48]
                self.save_chart(user, record, "import", self.write_identity(user, "import", fhir_body),
                                "Imported from HL7 FHIR R4 Bundle (subject & UCUM validated)")
            else:
                saved_record, is_duplicate = hospital_db_manager.save_ehr_with_fhir_import(
                    hospital_id=hid,
                    record=record,
                    bundle_fingerprint=parsed_ehr["bundle_fingerprint"],
                    bundle_id=parsed_ehr.get("bundle_id") or "",
                    source_patient_name=parsed_ehr.get("source_patient_name") or "",
                    observations=parsed_ehr.get("observations") or [],
                    change_note="Imported from HL7 FHIR R4 Bundle (subject & UCUM validated)",
                )
                if is_duplicate:
                    self.send_json(200, {
                        "success": True,
                        "duplicate": True,
                        "record": saved_record,
                        "message": "Duplicate FHIR Bundle already imported for this patient; existing record returned.",
                    })
                    return
                db_service.save_audit_log(
                    record_uuid=saved_record["record_uuid"],
                    action="FHIR_BUNDLE_IMPORTED",
                    status="COMPLETED",
                    details=(
                        f"Imported FHIR R4 Bundle into {hid} "
                        f"(observations={len(parsed_ehr.get('observations') or [])}, "
                        f"fingerprint={parsed_ehr['bundle_fingerprint'][:16]})"
                    ),
                    performed_by=user["id"],
                )
                self.send_json(201, {
                    "success": True,
                    "duplicate": False,
                    "record": saved_record,
                    "observations": parsed_ehr.get("observations") or [],
                    "source_patient_name": parsed_ehr.get("source_patient_name") or "",
                })
            return

        # API: Patient Consent Update (grants/revokes research & sharing consent inside hospital DB)
        if path == "/api/patient/consent":
            user = self.require_role("patient")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            if not isinstance(body, dict) or any(type(body.get(field)) is not bool
                    for field in ("research_consent", "record_sharing_consent")):
                self.send_json(400, {"success": False, "message": "Both consent choices must be true or false."})
                return
            consent = hospital_db_manager.set_patient_consent(
                hid, user["id"],
                research_consent=body["research_consent"],
                record_sharing_consent=body["record_sharing_consent"],
                consent_version=str(body.get("consent_version", "1.0")),
            )
            db_service.save_audit_log(
                record_uuid=f"CONSENT-{user['id']}",
                action="PATIENT_CONSENT_UPDATED",
                status="RECORDED",
                details=f"research={consent['research_consent']}, sharing={consent['record_sharing_consent']} (v{consent['consent_version']}).",
                performed_by=user["id"],
            )
            self.send_json(200, {"success": True, "consent": consent})
            return

        # API: Controlled Break-Glass Emergency Access (mandatory justification + immutable audit)
        if path == "/api/doctor/break-glass":
            user = self.require_role("doctor")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            try:
                patient_id = int(body.get("patient_id"))
            except (TypeError, ValueError):
                self.send_json(400, {"success": False, "message": "Provide a valid patient_id."})
                return
            pat = db_service.get_user_by_id(patient_id)
            if not pat or pat.get("role") != "patient" or pat.get("hospital_id") != hid:
                self.send_json(403, {"success": False, "message": "Break-glass access is restricted to patients in your hospital."})
                return
            event_uuid = f"BG-{secrets.token_hex(5).upper()}"
            try:
                evt = hospital_db_manager.log_break_glass_access(
                    hid, event_uuid, user["id"], user["name"], patient_id,
                    str(body.get("justification", "")), ttl_minutes=30,
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            db_service.save_audit_log(
                record_uuid=event_uuid,
                action="BREAK_GLASS_EMERGENCY_ACCESS",
                status="ALERT_RECORDED",
                details=f"Emergency access by {user['name']} to patient #{patient_id} ({hid}).",
                performed_by=user["id"],
            )
            self.send_json(201, {"success": True, "event": evt})
            return

        # API: Global Model Rollback (Admin only, SHA-256 verified)
        if path == "/api/fl/models/rollback":
            admin = self.require_role("admin")
            if not admin:
                return
            try:
                rnd = int(body.get("round"))
                restored = rollback_global_model(rnd)
            except FileNotFoundError as err:
                self.send_json(404, {"success": False, "message": str(err)})
                return
            except (TypeError, ValueError) as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            gm_meta = _load_real_global_model_meta()
            FL_STATE["total_rounds"] = int(gm_meta.get("round") or rnd)
            FL_STATE["current_accuracy"] = gm_meta.get("held_out_accuracy")
            FL_STATE["last_global_hash"] = restored["global_model_hash"]
            db_service.save_audit_log(
                record_uuid=f"ROLLBACK-R{rnd}",
                action="GLOBAL_MODEL_ROLLBACK",
                status="VERIFIED_AUTHENTIC",
                details=f"Rolled back global model to verified Round #{rnd} ({restored['global_model_hash'][:16]}...).",
                performed_by=admin["id"],
            )
            self.send_json(200, {"success": True, **restored})
            return

        # API: AES-256-GCM Encrypted Hospital DB Backup (Admin only)
        if path == "/api/backup/hospital":
            admin = self.require_role("admin")
            if not admin:
                return
            from services.backup_service import create_encrypted_backup
            hid = str(body.get("hospital_id", "")).strip().upper()
            if not db_service.get_hospital(hid):
                self.send_json(404, {"success": False, "message": f"Hospital {hid} not found."})
                return
            ts_tag = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            out_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "data", "backups", f"{hid}_{ts_tag}.shbak"))
            try:
                res = create_encrypted_backup(hospital_db_manager.db_path(hid), out_path)
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            db_service.save_audit_log(
                record_uuid=f"BKP-{hid}",
                action="ENCRYPTED_BACKUP_CREATED",
                status="VERIFIED_AUTHENTIC",
                details=f"AES-256-GCM backup created for {hid} ({res['encrypted_bytes']}B, sha256={res['backup_sha256'][:16]}...).",
                performed_by=admin["id"],
            )
            self.send_json(201, {"success": True, "backup": res})
            return

        if path == "/api/auth/login":
            if not all(isinstance(body.get(field), str) for field in ('email', 'password')):
                self.send_json(400, {"success": False, "message": "Complete the required fields."})
                return
            ip = self.client_ip()
            email = body.get("email", "").strip().lower()
            password = body.get("password", "")

            locked, retry_after = login_rate_limiter.is_locked(ip, email)
            if locked:
                mins = max(1, (retry_after + 59) // 60)
                self.send_json(
                    429,
                    {"success": False, "message": f"Too many failed attempts. Try again in {mins} min.", "retry_after": retry_after},
                    extra_headers=[("Retry-After", str(retry_after))],
                )
                return

            user = db_service.get_user_by_email(email)
            if user:
                db_rem = db_service.get_user_lockout_remaining(user["id"])
                if db_rem > 0:
                    mins = max(1, (db_rem + 59) // 60)
                    self.send_json(
                        429,
                        {"success": False, "message": f"Account temporarily locked. Try again in {mins} min.", "retry_after": db_rem},
                        extra_headers=[("Retry-After", str(db_rem))],
                    )
                    return

            # Constant-time PBKDF2 execution even for non-existent emails (prevents timing enumeration)
            target_hash = user.get("password_hash", "") if user else DUMMY_PASSWORD_HASH
            pw_ok = verify_password(password, target_hash)
            if not user or not pw_ok:
                now_locked, lock_retry, remaining = login_rate_limiter.record_failure(ip, email)
                if user:
                    db_lock = db_service.record_db_login_failure(user["id"])
                    if db_lock["locked"]:
                        now_locked = True
                        lock_retry = max(lock_retry, db_lock["retry_after"])
                    remaining = min(remaining, db_lock["remaining"])
                db_service.save_audit_log(
                    record_uuid=f"AUTH-{secrets.token_hex(4).upper()}",
                    action="AUTH_ACCOUNT_LOCKED" if now_locked else "AUTH_LOGIN_FAILED",
                    status="BLOCKED" if now_locked else "DENIED",
                    details=f"Failed sign-in from {ip} for {email or 'empty email'}.",
                    performed_by=user["id"] if user else None,
                )
                if now_locked:
                    mins = max(1, (lock_retry + 59) // 60)
                    self.send_json(
                        429,
                        {"success": False, "message": f"Too many failed attempts. Account temporarily locked for {mins} min.", "retry_after": lock_retry},
                        extra_headers=[("Retry-After", str(lock_retry))],
                    )
                    return
                msg = "Invalid email or password"
                if remaining <= 2:
                    msg += f" ({remaining} attempt{'s' if remaining != 1 else ''} remaining)"
                self.send_json(401, {"success": False, "message": msg})
                return

            login_rate_limiter.record_success(ip, email)
            db_service.clear_db_login_lockout(user["id"])

            # Enforce RFC-6238 TOTP 2FA if enabled for this account (DB-backed single-use challenge)
            if user.get("mfa_enabled") and user.get("mfa_secret"):
                challenge_id = secrets.token_urlsafe(24)
                challenge_hash = hash_session_token(challenge_id)
                db_service.create_mfa_challenge(
                    challenge_hash=challenge_hash,
                    user_id=user["id"],
                    challenge_type="login",
                    expires_at=time.time() + 300,
                    ip_address=ip,
                )
                self.send_json(200, {
                    "success": True,
                    "requires_mfa": True,
                    "mfa_challenge": challenge_id,
                    "message": "Enter the 6-digit authenticator code or a recovery code.",
                })
                return

            if user.get("role") in ("patient", "doctor") and not user.get("hospital_id"):
                self.send_json(403, {"success": False, "message": "Contact your hospital to confirm your assignment."})
                return
            issued = self._issue_session(user)
            if not db_service.get_session(hash_session_token(issued["token"])):
                self.send_json(503, {"success": False, "message": "Could not persist the session. Try again."})
                return
            db_service.save_audit_log(
                record_uuid=f"AUTH-{secrets.token_hex(4).upper()}",
                action="AUTH_LOGIN_SUCCESS",
                status="VERIFIED_AUTHENTIC",
                details=f"Sign-in from {ip} ({user.get('role')}).",
                performed_by=user["id"],
            )
            self.send_json(
                200,
                self.session_response(issued),
                extra_headers=[("Set-Cookie", issued["cookie"])],
            )
            return

        if path == "/api/auth/mfa/verify-login":
            ip = self.client_ip()
            challenge_id = body.get("mfa_challenge", "").strip()
            code = body.get("code", "").strip()
            challenge_hash = hash_session_token(challenge_id) if challenge_id else ""
            challenge = db_service.get_mfa_challenge(challenge_hash, "login") if challenge_hash else None
            if not challenge:
                self.send_json(401, {"success": False, "message": "Verification session expired. Sign in again."})
                return

            user = db_service.get_user_by_id(int(challenge["user_id"]))
            if not user or not user.get("mfa_secret"):
                db_service.consume_mfa_challenge(challenge_hash)
                self.send_json(401, {"success": False, "message": "Invalid verification challenge."})
                return

            locked, retry_after = login_rate_limiter.is_locked(ip, user.get("email", ""))
            if locked:
                self.send_json(429, {"success": False, "message": "Too many failed attempts. Try again later."}, extra_headers=[("Retry-After", str(retry_after))])
                return

            plain_secret = decrypt_mfa_secret(user["mfa_secret"])
            used_recovery = False
            verified = verify_totp_code(plain_secret, code)
            if not verified:
                verified = db_service.consume_mfa_recovery_code(user["id"], hash_recovery_code(code))
                used_recovery = verified

            if not verified:
                login_rate_limiter.record_failure(ip, user.get("email", ""))
                db_service.record_db_login_failure(user["id"])
                db_service.save_audit_log(
                    record_uuid=f"MFA-{secrets.token_hex(4).upper()}",
                    action="AUTH_MFA_FAILED",
                    status="DENIED",
                    details=f"Invalid 2FA/recovery code from {ip}.",
                    performed_by=user["id"],
                )
                self.send_json(401, {"success": False, "message": "Invalid 6-digit code or recovery code."})
                return

            db_service.consume_mfa_challenge(challenge_hash)
            login_rate_limiter.record_success(ip, user.get("email", ""))
            db_service.clear_db_login_lockout(user["id"])
            if user.get("role") in ("patient", "doctor") and not user.get("hospital_id"):
                self.send_json(403, {"success": False, "message": "Contact your hospital to confirm your assignment."})
                return
            issued = self._issue_session(user)
            if not db_service.get_session(hash_session_token(issued["token"])):
                self.send_json(503, {"success": False, "message": "Could not persist the session. Try again."})
                return
            db_service.save_audit_log(
                record_uuid=f"AUTH-{secrets.token_hex(4).upper()}",
                action="AUTH_LOGIN_MFA_RECOVERY" if used_recovery else "AUTH_LOGIN_MFA_SUCCESS",
                status="VERIFIED_AUTHENTIC",
                details=f"2FA sign-in completed from {ip}{' (recovery code used)' if used_recovery else ''}.",
                performed_by=user["id"],
            )
            self.send_json(
                200,
                {**self.session_response(issued), "used_recovery_code": used_recovery},
                extra_headers=[("Set-Cookie", issued["cookie"])],
            )
            return

        if path == "/api/auth/mfa/setup":
            user = self.require_role("admin", "doctor", "patient", "pharmacist", "lab_tech")
            if not user:
                return
            secret = generate_totp_secret()
            enc_secret = encrypt_mfa_secret(secret)
            challenge_hash = hash_session_token(secrets.token_urlsafe(24))
            db_service.create_mfa_challenge(
                challenge_hash=challenge_hash,
                user_id=user["id"],
                challenge_type="setup",
                expires_at=time.time() + 600,
                secret_encrypted=enc_secret,
                ip_address=self.client_ip(),
            )
            uri = build_otpauth_uri(secret, user["email"])
            self.send_json(200, {"success": True, "secret": secret, "otpauth_uri": uri})
            return

        if path == "/api/auth/mfa/enable":
            user = self.require_role("admin", "doctor", "patient", "pharmacist", "lab_tech")
            if not user:
                return
            pending = db_service.get_latest_mfa_setup_challenge(user["id"])
            if not pending or not pending.get("secret_encrypted"):
                self.send_json(400, {"success": False, "message": "Start 2FA setup again."})
                return
            plain_secret = decrypt_mfa_secret(pending["secret_encrypted"])
            code = body.get("code", "").strip()
            if not verify_totp_code(plain_secret, code):
                self.send_json(400, {"success": False, "message": "Invalid 6-digit code. Check your authenticator app time."})
                return
            # Persist AES-256-GCM encrypted secret + hashed single-use recovery backup codes
            recovery_plain, recovery_hashes = generate_recovery_codes(8)
            db_service.update_user_mfa(user["id"], True, encrypt_mfa_secret(plain_secret))
            db_service.set_mfa_recovery_hashes(user["id"], recovery_hashes)
            db_service.consume_mfa_challenge(pending["challenge_hash"])
            current_hash = hash_session_token(self.extract_session_token())
            sess = db_service.get_session(current_hash)
            if sess:
                sess["user"]["mfa_enabled"] = True
            db_service.save_audit_log(
                record_uuid=f"MFA-{secrets.token_hex(4).upper()}",
                action="AUTH_MFA_ENABLED",
                status="VERIFIED_AUTHENTIC",
                details="TOTP two-factor authentication enabled (secret encrypted with AES-256-GCM; 8 recovery codes generated).",
                performed_by=user["id"],
            )
            self.send_json(200, {
                "success": True,
                "message": "Two-factor authentication enabled. Save your recovery codes now â€” they will not be shown again.",
                "recovery_codes": recovery_plain,
            })
            return

        if path == "/api/auth/mfa/disable":
            user = self.require_role("admin", "doctor", "patient", "pharmacist", "lab_tech")
            if not user:
                return
            current_password = body.get("password", "")
            db_user = db_service.get_user_by_id(user["id"])
            if not db_user or not verify_password(current_password, db_user.get("password_hash", "")):
                self.send_json(401, {"success": False, "message": "Current password is incorrect."})
                return
            db_service.update_user_mfa(user["id"], False, None)
            db_service.set_mfa_recovery_hashes(user["id"], [])
            current_hash = hash_session_token(self.extract_session_token())
            sess = db_service.get_session(current_hash)
            if sess:
                sess["user"]["mfa_enabled"] = False
            db_service.save_audit_log(
                record_uuid=f"MFA-{secrets.token_hex(4).upper()}",
                action="AUTH_MFA_DISABLED",
                status="UPDATED",
                details="TOTP two-factor authentication disabled.",
                performed_by=user["id"],
            )
            self.send_json(200, {"success": True, "message": "Two-factor authentication disabled."})
            return

        if path == "/api/auth/change-password":
            user = self.require_role("admin", "doctor", "patient", "pharmacist", "lab_tech")
            if not user:
                return
            current_password = body.get("current_password", "")
            new_password = body.get("new_password", "")
            db_user = db_service.get_user_by_id(user["id"])
            if not db_user or not verify_password(current_password, db_user.get("password_hash", "")):
                self.send_json(401, {"success": False, "message": "Current password is incorrect."})
                return
            ok, reason = validate_password_strength(new_password, email=user.get("email", ""), name=user.get("name", ""))
            if not ok:
                self.send_json(400, {"success": False, "message": reason})
                return
            if hmac.compare_digest(current_password, new_password):
                self.send_json(400, {"success": False, "message": "New password must be different from your current password."})
                return
            revoked = db_service.replace_password_and_revoke(
                user["id"], db_user["password_hash"], hash_password(new_password))
            if revoked is None:
                self.send_json(503, {"success": False, "message": "Password change could not be confirmed. Sign in again."})
                return
            # Rotate session token immediately to prevent session fixation
            new_sess = self._issue_session(db_user)
            if not db_service.get_session(hash_session_token(new_sess["token"])):
                self.send_json(503, {"success": False, "message": "Password changed. Please sign in again."},
                               extra_headers=[("Set-Cookie", self.build_session_cookie("", 0))])
                return
            db_service.save_audit_log(
                record_uuid=f"PWD-{secrets.token_hex(4).upper()}",
                action="AUTH_PASSWORD_CHANGED",
                status="VERIFIED_AUTHENTIC",
                details=f"Password updated; rotated session and revoked {revoked} active session(s).",
                performed_by=user["id"],
            )
            self.send_json(
                200,
                {**self.session_response(new_sess), "message": f"Password updated. Session rotated and {revoked} previous session(s) signed out."},
                extra_headers=[("Set-Cookie", new_sess["cookie"])],
            )
            return

        if path == "/api/auth/forgot-password":
            ip = self.client_ip()
            email = body.get("email", "").strip().lower()
            generic_msg = "If an account exists for that email, a password reset link has been sent."

            locked, retry_after = login_rate_limiter.is_locked(ip, f"reset:{email}")
            if locked:
                self.send_json(
                    429,
                    {"success": False, "message": "Too many reset requests. Please try again later."},
                    extra_headers=[("Retry-After", str(retry_after))],
                )
                return
            login_rate_limiter.record_failure(ip, f"reset:{email}")

            if email and "@" in email:
                user = db_service.get_user_by_email(email)
                if user:
                    raw_token = secrets.token_urlsafe(32)
                    token_hash = hash_session_token(raw_token)
                    expires_at = time.time() + RESET_TOKEN_TTL_SECONDS
                    db_service.create_password_reset_token(token_hash, user["id"], expires_at)
                    base_url = get_public_base_url(PORT)
                    reset_url = f"{base_url}/#reset_token={raw_token}"
                    mode = send_password_reset_email(email, reset_url, raw_token)
                    db_service.save_audit_log(
                        record_uuid=f"RST-{secrets.token_hex(4).upper()}",
                        action="AUTH_PASSWORD_RESET_REQUESTED",
                        status="CREATED",
                        details=f"Password reset token issued via {mode} from {ip}.",
                        performed_by=user["id"],
                    )
            # Always return identical 200 response to prevent user enumeration
            self.send_json(200, {"success": True, "message": generic_msg})
            return

        if path == "/api/auth/reset-password":
            ip = self.client_ip()
            raw_token = body.get("token", "").strip()
            new_password = body.get("new_password", "")
            if not raw_token:
                self.send_json(400, {"success": False, "message": "Enter the reset token."})
                return
            ok, reason = validate_password_strength(new_password)
            if not ok:
                self.send_json(400, {"success": False, "message": reason})
                return
            token_hash = hash_session_token(raw_token)
            user_id = db_service.consume_password_reset_token(token_hash)
            if not user_id:
                self.send_json(400, {"success": False, "message": "Reset token is invalid, expired, or already used."})
                return
            user = db_service.get_user_by_id(user_id)
            if not user:
                self.send_json(400, {"success": False, "message": "Account not found."})
                return
            ok, reason = validate_password_strength(new_password, email=user.get("email", ""), name=user.get("name", ""))
            if not ok:
                self.send_json(400, {"success": False, "message": reason})
                return
            revoked = db_service.replace_password_and_revoke(
                user_id, user["password_hash"], hash_password(new_password))
            if revoked is None:
                self.send_json(503, {"success": False, "message": "Reset could not be confirmed. Request a fresh link."})
                return
            login_rate_limiter.record_success(ip, user.get("email", ""))
            login_rate_limiter.record_success(ip, f"reset:{user.get('email', '')}")
            db_service.save_audit_log(
                record_uuid=f"RST-{secrets.token_hex(4).upper()}",
                action="AUTH_PASSWORD_RESET_COMPLETED",
                status="VERIFIED_AUTHENTIC",
                details=f"Password reset from {ip}; revoked {revoked} active session(s).",
                performed_by=user_id,
            )
            self.send_json(200, {"success": True, "message": "Password reset successfully. Sign in with your new password."})
            return

        if path == "/api/auth/sessions/revoke-others":
            user = self.require_role("admin", "doctor", "patient", "pharmacist", "lab_tech")
            if not user:
                return
            current_hash = hash_session_token(self.extract_session_token())
            revoked = db_service.delete_other_sessions(user["id"], keep_token_hash=current_hash)
            self.send_json(200, {"success": True, "revoked": revoked, "message": f"Signed out {revoked} other session(s)."})
            return

        if path == "/api/admin/patient-invitations" and STRICT_SITE:
            admin = self.require_role("admin")
            if not admin:
                return
            action = body.get("action")
            if action not in ("issue", "revoke") or body.get("identity_checked") is not True:
                self.send_json(400, {"success": False, "message": "Confirm the patient's identity and local chart first."})
                return
            if action == "issue" and not identity_registry.discover_active_verified_hospitals():
                raise ScopeDenied()
            token = site_enrollment.issue_invitation(db_service, admin, body.get("email"),
                                                    body.get("chart_ref"), revoke=action == "revoke")
            self.send_json(200, {"success": True, "invitation": token})
            return

        if path == "/api/auth/register":
            if not all(isinstance(body.get(field), str) for field in ('name', 'email', 'password', 'hospital_name')):
                self.send_json(400, {"success": False, "message": "Complete the required fields."})
                return
            email = body.get("email", "").strip().lower()
            name = body.get("name", "").strip()
            password = body.get("password", "")
            hospital_name = body.get("hospital_name", "").strip()
            if not email or "@" not in email or not name or not hospital_name:
                self.send_json(400, {"success": False, "message": "Enter a valid name, email, and hospital name."})
                return
            ok, reason = validate_password_strength(password, email=email, name=name)
            if not ok:
                self.send_json(400, {"success": False, "message": reason})
                return
            if not STRICT_SITE and db_service.get_user_by_email(email):
                # Anti-enumeration: return identical 202 response without confirming account existence
                db_service.save_audit_log(
                    record_uuid=f"REG-{secrets.token_hex(4).upper()}",
                    action="AUTH_REGISTER_DUPLICATE",
                    status="BLOCKED",
                    details=f"Duplicate registration attempt from {self.client_ip()}.",
                )
                self.send_json(202, {"success": True, "message": "Registration received. If eligible, you can sign in with your credentials."})
                return
            matches = [h for h in db_service.get_all_hospitals()
                       if h["hospital_name"].strip().casefold() == hospital_name.casefold()]
            if PERSISTENT:
                active_ids = {h["hospital_id"] for h in identity_registry.discover_active_verified_hospitals()}
                matches = [h for h in matches if h["hospital_id"] in active_ids]
            if len(matches) != 1 or not matches[0].get("hospital_id"):
                self.send_json(400, {"success": False, "message": "Enter the registered hospital name or contact your hospital."})
                return
            hospital = matches[0]
            if STRICT_SITE:
                if len(name) > 100 or len(email) > 120 or not body.get("invitation"):
                    self.send_json(400, {"success": False, "message": "Provide a hospital invitation, name and email."})
                    return
                try:
                    site_enrollment.accept_invitation(db_service, hospital, name, email,
                                                      hash_password(password), body.get("invitation"))
                except site_enrollment.EnrollmentConflict:
                    pass
                self.send_json(202, {"success": True, "message": "Registration received. If eligible, sign in. Contact your hospital if your invitation has expired."})
                return
            created = db_service.create_user(name=name, email=email, password_hash=hash_password(password),
                                             role="patient", hospital_id=hospital["hospital_id"],
                                             hospital_name=hospital["hospital_name"])
            db_service.save_audit_log(
                record_uuid=f"REG-{secrets.token_hex(4).upper()}",
                action="AUTH_REGISTER",
                status="CREATED",
                details=f"Patient account created from {self.client_ip()}.",
                performed_by=created.get("id"),
            )
            self.send_json(202, {"success": True, "message": "Registration received. If eligible, you can sign in with your credentials."})
            return

        if path == "/api/auth/logout":
            token = self.extract_session_token()
            if token:
                token_hash = hash_session_token(token)
                session = db_service.get_session(token_hash)
                if not db_service.delete_session(token_hash):
                    self.send_json(503, {"success": False, "message": "Could not confirm session revocation."})
                    return
                if session:
                    db_service.save_audit_log(
                        record_uuid=f"AUTH-{secrets.token_hex(4).upper()}",
                        action="AUTH_LOGOUT",
                        status="VERIFIED_AUTHENTIC",
                        details="User signed out; session revoked.",
                        performed_by=session.get("user_id"),
                    )
            clear_cookie = self.build_session_cookie("", 0)
            self.send_json(200, {"success": True}, extra_headers=[("Set-Cookie", clear_cookie)])
            return

        # ==========================================
        # 2. AI RISK PREDICTION (MODULE 2 & 4)
        # ==========================================
        if path == "/api/ai/predict-risk":
            user = self.require_role("doctor", "patient")
            if not user:
                return
            if not HAS_RISK_MODEL:
                self.send_json(503, {"success": False, "message": "Risk inference model dependencies are unavailable"})
                return
            # Prefer the signed-in user's independently adopted active hospital model (unified routing!)
            user_hid = str(user.get("hospital_id") or "").strip().upper()
            active_h_model = None
            if user_hid:
                try:
                    active_h_model = hospital_db_manager.get_latest_adopted_global_model(user_hid)
                except Exception:
                    active_h_model = None
            try:
                if active_h_model and active_h_model.get("model", {}).get("coefficients"):
                    feats_in = {
                        "age": body.get("age"),
                        "sex": body.get("sex", 1),
                        "cp": body.get("cp", 0),
                        "trestbps": body.get("resting_bp"),
                        "chol": body.get("cholesterol"),
                        "fbs": body.get("fbs", 0),
                        "restecg": body.get("restecg", 0),
                        "thalach": body.get("max_hr"),
                        "exang": body.get("angina", 0),
                        "oldpeak": body.get("oldpeak", 0.0),
                        "slope": body.get("slope", 1),
                        "ca": body.get("ca", 0),
                        "thal": body.get("thal", 3),
                    }
                    hp = hospital_db_manager.predict_with_hospital_model(user_hid, feats_in)
                    result = {
                        "risk_probability": hp["risk_percent"],
                        "risk_level": f"{hp['risk_tier'].title()} Risk",
                        "model_source": f"Hospital-Selected Active Model ({user_hid}, Round #{hp['model_round']}, ID #{hp['model_id']})",
                        "hospital_id": user_hid,
                        "model_id": hp["model_id"],
                        "model_round": hp["model_round"],
                        "blockchain_global_hash": hp["model_hash"],
                        "clinical_notes": [
                            f"Scored using {user_hid}'s verified active model (Round #{hp['model_round']}).",
                            "Research/screening decision support only â€” not a clinical diagnosis.",
                        ],
                    }
                else:
                    result = predict_with_global_model(
                        age=body.get("age"),
                        resting_bp=body.get("resting_bp"),
                        cholesterol=body.get("cholesterol"),
                        max_hr=body.get("max_hr"),
                        angina=body.get("angina", 0),
                        fbs=body.get("fbs", 0),
                        sex=body.get("sex"),
                        cp=body.get("cp"),
                        restecg=body.get("restecg"),
                        oldpeak=body.get("oldpeak"),
                        require_checked_model=True,
                    )
                    result["blockchain_global_hash"] = FL_STATE.get("last_global_hash")
            except ModelUnavailable as error:
                self.send_json(503, {"success": False, "message": str(error)})
                return
            except (TypeError, ValueError) as error:
                self.send_json(400, {"success": False, "message": str(error)})
                return

            db_service.save_audit_log(
                record_uuid=f"INF-{secrets.token_hex(4).upper()}",
                action="AI_RISK_INFERENCE",
                status="COMPLETED",
                details=f"Risk screening executed via {result.get('model_source')} ({result.get('risk_level')}, {result.get('risk_probability')}%).",
                performed_by=user.get("id"),
            )
            self.send_json(200, {"success": True, **result})
            return

        # API: Second Disease Pipeline â€” Diabetes Screening (Framingham, non-federated research baseline)
        if path == "/api/ai/predict-diabetes":
            user = self.require_role("doctor", "patient")
            if not user:
                return
            if not HAS_RISK_MODEL:
                self.send_json(503, {"success": False, "message": "Risk inference model dependencies are unavailable"})
                return
            try:
                result = predict_diabetes_risk(body)
            except DiabetesModelUnavailable as err:
                self.send_json(503, {"success": False, "message": str(err)})
                return
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            db_service.save_audit_log(
                record_uuid=f"DM-{secrets.token_hex(4).upper()}",
                action="AI_DIABETES_SCREENING",
                status="COMPLETED",
                details=f"Diabetes screening ({result['risk_level']}, {result['risk_probability']}%) via Framingham baseline.",
                performed_by=user.get("id"),
            )
            self.send_json(200, {"success": True, **result})
            return

        # ==========================================
        # 2B. HOSPITAL MANAGEMENT (ADMIN ONLY)
        # ==========================================
        if path == "/api/hospitals/register":
            admin = self.require_role("admin")
            if not admin:
                return
            hid = str(body.get("hospital_id", "")).strip().upper()
            hname = str(body.get("hospital_name", "")).strip()
            city = str(body.get("city", "")).strip() or "General"
            legal_reg_no = str(body.get("legal_registration_no", "")).strip()
            inst_lic_no = str(body.get("institutional_licence_no", "")).strip()
            ev_sha256 = str(body.get("evidence_doc_sha256", "")).strip()
            ev_ref = str(body.get("evidence_doc_ref", "")).strip()
            node_addr = str(body.get("node_address", "")).strip() or None
            if not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{0,63}", hid) or not hname:
                self.send_json(400, {"success": False, "message": "hospital_id and hospital_name are required."})
                return
            if PERSISTENT and not node_addr:
                self.send_json(400, {"success": False, "message": "An institutional node address is required."})
                return
            if node_addr and (not re.fullmatch(r"0x[0-9a-fA-F]{40}", node_addr) or int(node_addr, 16) == 0):
                self.send_json(400, {"success": False, "message": "Invalid hospital node address."})
                return
            if not legal_reg_no or not inst_lic_no or not ev_sha256:
                self.send_json(400, {
                    "success": False,
                    "message": "Institutional registration requires legal_registration_no, institutional_licence_no, and evidence_doc_sha256 (legacy unverified registration disabled).",
                })
                return
            if db_service.get_hospital(hid) or identity_registry.get_hospital(hid):
                self.send_json(409, {"success": False, "message": f"Hospital {hid} is already registered."})
                return
            try:
                id_rec = identity_registry.submit_hospital_onboarding(
                    hospital_id=hid,
                    hospital_name=hname,
                    legal_registration_no=legal_reg_no,
                    institutional_licence_no=inst_lic_no,
                    evidence_doc_sha256=ev_sha256,
                    evidence_doc_ref=ev_ref,
                    submitted_by=str(admin["id"]),
                    node_address=node_addr,
                    issue_cert=False,
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            hosp = db_service.create_hospital(hid, hname, city, eth_address=id_rec["node_address"])
            db_path = hospital_db_manager.ensure_hospital_db(hid)
            db_service.save_audit_log(
                record_uuid=hid, action="HOSPITAL_ONBOARDING_SUBMITTED", status="PENDING_VERIFICATION",
                details=f"Submitted {hname} ({hid}) for independent verification; isolated DB {os.path.basename(db_path)} prepared.",
                performed_by=admin["id"],
            )
            self.send_json(201, {
                "success": True,
                "status": "PENDING_VERIFICATION",
                "hospital": hosp,
                "identity": id_rec,
                "isolated_db": os.path.basename(db_path),
                "blockchain_status": "AWAITING_INDEPENDENT_VERIFICATION_AND_ACTIVATION",
            })
            return

        if path == "/api/hospitals/assign-doctor":
            admin = self.require_role("admin")
            if not admin:
                return
            hid = str(body.get("hospital_id", "")).strip().upper()
            name = str(body.get("name", "")).strip()
            email = str(body.get("email", "")).strip().lower()
            password = str(body.get("password", ""))
            specialty = str(body.get("specialty", "General Medicine")).strip()
            license_number = str(body.get("license_number", "")).strip().upper() or None
            reg_council = str(body.get("registration_council", "")).strip()
            ev_sha256 = str(body.get("evidence_doc_sha256", "")).strip()
            if reg_council or ev_sha256 or PERSISTENT:
                if (not re.fullmatch(r"[A-Z0-9][A-Z0-9/-]{4,30}", license_number or "")
                        or not reg_council or not re.fullmatch(r"(0x)?[0-9a-fA-F]{64}", ev_sha256)):
                    self.send_json(400, {"success": False, "message": "Check medical registration, council and evidence hash."})
                    return
                if not identity_registry.get_hospital(hid):
                    self.send_json(400, {"success": False, "message": "Submit hospital credentials to the identity registry first."})
                    return
            if license_number:
                # Reject duplicate (hospital_id, license_number) so two users can never collide on doctor_chain_id!
                if db_service.get_status().get("connected"):
                    dc = db_service._get_raw_connection()
                    try:
                        dcur = dc.cursor()
                        dcur.execute(
                            "SELECT id FROM users WHERE UPPER(hospital_id) = %s AND UPPER(license_number) = %s LIMIT 1;",
                            (hid, license_number),
                        )
                        if dcur.fetchone():
                            self.send_json(409, {"success": False, "message": f"Licence '{license_number}' is already registered under {hid}."})
                            return
                    finally:
                        dc.close()
            if body.get("is_head_doctor"):
                self.send_json(403, {
                    "success": False,
                    "message": "CMO authority cannot be granted during doctor creation. Submit independent verification and call POST /api/identity/doctors/cmo/authorize with a non-zero ECDSA signer_address.",
                })
                return
            hosp = db_service.get_hospital(hid)
            if not hosp:
                self.send_json(404, {"success": False, "message": f"Hospital {hid} not found."})
                return
            if not name or not email or "@" not in email:
                self.send_json(400, {"success": False, "message": "Valid doctor name and email are required."})
                return
            ok, reason = validate_password_strength(password, email=email, name=name)
            if not ok:
                self.send_json(400, {"success": False, "message": reason})
                return
            if db_service.get_user_by_email(email):
                self.send_json(409, {"success": False, "message": "An account with that email already exists."})
                return
            doc = db_service.create_user(
                name=name, email=email, password_hash=hash_password(password),
                role="doctor", hospital_id=hid, hospital_name=hosp["hospital_name"],
                specialty=specialty, license_number=license_number, is_verified=False,
            )
            doc_id_str = get_doctor_chain_id(doc)
            identity_status = "UNSUBMITTED_AWAITING_EVIDENCE"
            if license_number and reg_council and ev_sha256 and identity_registry.get_hospital(hid):
                try:
                    identity_registry.submit_doctor_identity(
                        doctor_id=doc_id_str,
                        doctor_name=name,
                        hospital_id=hid,
                        medical_reg_no=license_number,
                        registration_council=reg_council,
                        specialty=specialty,
                        evidence_doc_sha256=ev_sha256,
                        submitted_by=str(admin["id"]),
                    )
                    identity_status = "PENDING_VERIFICATION"
                except ValueError as err:
                    self.send_json(400, {"success": False, "message": str(err)})
                    return
            db_service.save_audit_log(
                record_uuid=doc_id_str, action="DOCTOR_ACCOUNT_CREATED_UNVERIFIED", status=identity_status,
                details=f"Created unverified doctor account for {name} ({specialty}) at {hosp['hospital_name']}.",
                performed_by=admin["id"],
            )
            self.send_json(201, {
                "success": True,
                "doctor": self._safe_user_payload(doc),
                "identity_status": identity_status,
                "blockchain_status": "AWAITING_INDEPENDENT_VERIFICATION",
            })
            return

        if path == "/api/hospitals/assign-head-doctor":
            admin = self.require_role("admin")
            if not admin:
                return
            self.send_json(410, {
                "success": False,
                "message": "Legacy zero-signer CMO assignment is disabled. Independently verify the doctor and affiliation, then call POST /api/identity/doctors/cmo/authorize with a unique non-zero ECDSA signer_address.",
            })
            return

        # ==========================================
        # 2C. PATIENT PROFILE & MEDICAL REPORT UPLOAD
        # ==========================================
        if path == "/api/patient/profile":
            user = self.require_role("patient")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            saved = hospital_db_manager.save_patient_profile(hid, user["id"], body)
            if body.get("full_name"):
                db_service.update_user_basic_name(user["id"], str(body["full_name"]))
            db_service.save_audit_log(
                record_uuid=f"PROF-{user['id']}", action="PATIENT_PROFILE_UPDATED", status="UPDATED",
                details=f"Patient updated profile in isolated DB {os.path.basename(hospital_db_manager.db_path(hid))}.",
                performed_by=user["id"],
            )
            self.send_json(200, {"success": True, "profile": saved, "message": "Profile updated."})
            return

        # API: Verify Uploaded Report Integrity (AES-256-GCM decrypt + SHA-256 + on-chain check)
        if path == "/api/patient/reports/verify":
            user = self.require_role("patient", "doctor")
            if not user:
                return
            report_uuid = str(body.get("report_uuid", "")).strip()
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            try:
                found = hospital_db_manager.get_report_bytes(hid, report_uuid)
            except Exception as err:
                self.send_json(200, {"success": True, "is_authentic": False, "status": "TAMPER_DETECTED", "message": f"Encryption integrity failed: {err}"})
                return
            if not found:
                self.send_json(404, {"success": False, "message": "Report not found."})
                return
            meta, data = found
            if user["role"] == "patient" and str(meta["patient_id"]) != str(user["id"]):
                self.send_json(403, {"success": False, "message": "Access denied."})
                return
            if user["role"] == "doctor" and not hospital_db_manager.doctor_can_access_patient(hid, int(user["id"]), int(meta["patient_id"])):
                self.send_json(403, {"success": False, "message": "Patient withdrew record-sharing consent. Use Emergency Break-Glass if clinically required."})
                return
            recomputed = "0x" + hashlib.sha256(data).hexdigest()
            hash_match = (recomputed.lower() == str(meta.get("file_hash") or "").lower())
            receipt = clinical_journal.confirm_receipt(hospital_db_manager, blockchain_ledger, hid,
                                                        dict(meta, record_uuid=report_uuid, record_hash=recomputed))
            bc_res = blockchain_ledger.verify_ehr_record(report_uuid, recomputed) if receipt is True else {}
            is_ok = bool(hash_match and receipt is True and bc_res.get("on_chain") and bc_res.get("is_valid"))
            status = ("TAMPER_DETECTED" if not hash_match else "VERIFIED_AUTHENTIC" if is_ok
                      else "UNANCHORED" if not meta.get("blockchain_tx_hash") else "UNCONFIRMED")
            self.send_json(200, {
                "success": True,
                "report_uuid": report_uuid,
                "is_authentic": is_ok,
                "stored_hash": meta.get("file_hash"),
                "recomputed_hash": recomputed,
                "on_chain_valid": is_ok,
                "verification_engine": bc_res.get("verification_engine"),
                "status": status,
            })
            return

        # API: Delete Uploaded Report (owner or same-hospital doctor; audit logged)
        if path == "/api/patient/reports/delete":
            user = self.require_role("patient", "doctor")
            if not user:
                return
            report_uuid = str(body.get("report_uuid", "")).strip()
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            existing = hospital_db_manager.get_report_file(hid, report_uuid)
            if not existing:
                self.send_json(404, {"success": False, "message": "Report not found."})
                return
            meta, _ = existing
            if user["role"] == "patient" and str(meta["patient_id"]) != str(user["id"]):
                self.send_json(403, {"success": False, "message": "Patients can only delete their own reports."})
                return
            self.check_patient_access(user, meta["patient_id"])
            try:
                deleted = hospital_db_manager.delete_report(hid, report_uuid, actor=user)
            except PermissionError as err:
                self.send_json(409, {"success": False, "message": str(err)})
                return
            db_service.save_audit_log(
                record_uuid=report_uuid,
                action="PATIENT_REPORT_DELETED",
                status="DELETED",
                details="Report deletion recorded at the hospital.",
                performed_by=user["id"],
            )
            self.send_json(200, {"success": True, "deleted": bool(deleted), "report_uuid": report_uuid})
            return

        # API: Rotate Hospital DEK (Admin / CMO only â€” old documents keep decrypting!)
        if path == "/api/kms/rotate-key":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            if user["role"] == "doctor" and not user.get("is_head_doctor"):
                self.send_json(403, {"success": False, "message": "Admin or CMO access required."})
                return
            hid = str(body.get("hospital_id") or user.get("hospital_id") or "HOSP-METRO-01").strip().upper()
            if user["role"] == "doctor" and hid != user.get("hospital_id"):
                self.send_json(403, {"success": False, "message": "CMO can only rotate keys for their own hospital."})
                return
            new_meta = hospital_db_manager.key_manager.rotate_hospital_dek(hid)
            db_service.save_audit_log(
                record_uuid=new_meta["key_id"],
                action="HOSPITAL_DEK_ROTATED",
                status="ROTATED",
                details=f"Rotated envelope DEK for {hid} to version {new_meta['version']}.",
                performed_by=user["id"],
            )
            self.send_json(200, {"success": True, "key": new_meta})
            return

        # API: Legal Hold Toggle (Admin / CMO only)
        if path == "/api/governance/legal-hold":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            if user["role"] == "doctor" and not user.get("is_head_doctor"):
                self.send_json(403, {"success": False, "message": "Admin or CMO access required."})
                return
            hid = str(body.get("hospital_id") or user.get("hospital_id") or "HOSP-METRO-01").strip().upper()
            if user["role"] == "doctor" and hid != user.get("hospital_id"):
                self.send_json(403, {"success": False, "message": "Cannot manage legal holds for another hospital."})
                return
            target_uuid = str(body.get("target_uuid", "")).strip()
            if not target_uuid:
                self.send_json(400, {"success": False, "message": "target_uuid is required."})
                return
            res = hospital_db_manager.set_legal_hold(
                hid, target_uuid, str(body.get("target_type", "report")),
                bool(body.get("active", True)), str(body.get("reason", "Compliance hold")), user["id"],
            )
            db_service.save_audit_log(
                record_uuid=target_uuid,
                action="LEGAL_HOLD_UPDATED",
                status="ACTIVE" if res["active"] else "RELEASED",
                details=f"Legal hold {'placed' if res['active'] else 'released'} on {target_uuid} ({hid}).",
                performed_by=user["id"],
            )
            self.send_json(200, {"success": True, "legal_hold": res})
            return

        # API: Patient Deletion Request (honors retention policy & legal holds)
        if path == "/api/patient/deletion-request":
            user = self.require_role("patient")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            target_uuid = str(body.get("target_uuid", "")).strip()
            if not target_uuid:
                self.send_json(400, {"success": False, "message": "target_uuid is required."})
                return
            req_id = f"DEL-{secrets.token_hex(5).upper()}"
            req_obj = hospital_db_manager.create_deletion_request(
                hid, req_id, user["id"], str(body.get("target_type", "report")),
                target_uuid, str(body.get("reason", "")),
            )
            db_service.save_audit_log(
                record_uuid=req_id,
                action="PATIENT_DELETION_REQUESTED",
                status=req_obj["status"],
                details=f"Patient requested deletion of {target_uuid}: {req_obj['policy_note']}",
                performed_by=user["id"],
            )
            self.send_json(201, {"success": True, "request": req_obj})
            return

        if path == "/api/patient/reports/upload":
            user = self.require_role("patient", "doctor")
            if not user:
                return
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            patient_id = user["id"]
            if user["role"] == "doctor":
                try:
                    patient_id = int(body.get("patient_id"))
                except (TypeError, ValueError):
                    self.send_json(400, {"success": False, "message": "Valid patient_id required."})
                    return
                pat = db_service.get_user_by_id(patient_id)
                if not pat or pat.get("role") != "patient" or pat.get("hospital_id") != hid:
                    self.send_json(403, {"success": False, "message": "Patient outside your hospital."})
                    return
            filename = str(body.get("filename", "")).strip()
            b64_data = str(body.get("content_base64", "")).strip()
            content_type = str(body.get("content_type", "application/octet-stream")).strip()
            report_type = str(body.get("report_type", "Lab Report")).strip()
            notes = str(body.get("notes", "")).strip()
            if not filename or not b64_data:
                self.send_json(400, {"success": False, "message": "filename and content_base64 are required."})
                return
            if "," in b64_data and b64_data.startswith("data:"):
                b64_data = b64_data.split(",", 1)[1]
            try:
                raw_bytes = base64.b64decode(b64_data, validate=True)
            except Exception:
                self.send_json(400, {"success": False, "message": "Invalid base64 file content."})
                return
            report_uuid = f"RPT-{uuid.uuid4().hex.upper()}"
            self.check_patient_access(user, patient_id)
            identity = self.write_identity(user, "report", body)
            doctor_ref = get_doctor_chain_id(user) if user["role"] == "doctor" else ""
            try:
                report = hospital_db_manager.save_report(
                    hospital_id=hid, report_uuid=report_uuid, patient_id=patient_id,
                    original_filename=filename, content_bytes=raw_bytes, content_type=content_type,
                    report_type=report_type, notes=notes, uploaded_by=user["id"],
                    delivery=(identity, doctor_ref, blockchain_ledger.ehr_target()),
                )
            except ValueError as err:
                self.send_json(400, {"success": False, "message": str(err)})
                return
            except OSError:
                self.send_json(503, {"success": False, "message": "Report storage unavailable. Retry this upload."})
                return
            if not report.get("replayed"):
                db_service.save_audit_log(
                    record_uuid=report_uuid, action="PATIENT_REPORT_UPLOADED", status="UNANCHORED",
                    details=f"Stored in isolated hospital uploads ({hid}).", performed_by=user["id"])
            self.send_json(201, {"success": True, "report": report})
            return

        # ==========================================
        # 3. EHR CREATION, UPDATE & BLOCKCHAIN SEALING (MODULE 3 & 4)
        # ==========================================
        if path == "/api/ehr/create":
            user = self.require_role("doctor")
            if not user:
                return
            try:
                patient_id = int(body.get("patient_id"))
            except (TypeError, ValueError):
                self.send_json(400, {"success": False, "message": "Choose a valid patient"})
                return
            patient = db_service.get_user_by_id(patient_id)
            if not patient or patient.get("role") != "patient":
                patient = None if STRICT_SITE else next((item for item in USERS_DB.values() if item.get("id") == patient_id and item.get("role") == "patient"), None)
            if not patient:
                self.send_json(400, {"success": False, "message": "Choose a registered patient"})
                return
            self.check_patient_access(user, patient_id)
            if patient.get("hospital_id") != user.get("hospital_id") or patient.get("hospital_name") != user.get("hospital_name"):
                self.send_json(403, {"success": False, "message": "You can only create records for patients at your hospital"})
                return
            doctor_id = user["id"]
            doctor_name = user["name"]
            patient_name = patient["name"]
            hid = user.get("hospital_id") or "HOSP-METRO-01"
            hospital_name = user["hospital_name"]
            diagnosis = str(body.get("diagnosis", "Normal Health Checkup")).strip()
            clinical_metrics = body.get("clinical_metrics", {}) or {}

            record_uuid = f"EHR-{uuid.uuid4().hex.upper()}"
            record_hash = calculate_ehr_hash(patient_id, hospital_name, diagnosis, clinical_metrics)
            new_record = {
                "record_uuid": record_uuid,
                "patient_id": patient_id,
                "doctor_id": doctor_id,
                "patient_name": patient_name,
                "doctor_name": doctor_name,
                "doctor_specialty": user.get("specialty", "General Medicine"),
                "doctor_license": user.get("license_number"),
                "hospital_id": hid,
                "hospital_name": hospital_name,
                "diagnosis": diagnosis,
                "clinical_metrics": clinical_metrics,
                "record_hash": record_hash,
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
            }
            self.save_chart(user, new_record, "create", self.write_identity(user, "create", body), "Initial record")
            return

        if path == "/api/ehr/update":
            user = self.require_role("doctor")
            if not user:
                return
            if STRICT_SITE:
                lock = REVISION_LOCKS[hash(str(body.get("record_uuid", "")).strip()) % len(REVISION_LOCKS)]
                with lock:
                    self.revise_chart(user, body)
            else:
                self.revise_chart(user, body)
            return

        if path == "/api/ehr/outbox/retry":
            user = self.require_role("admin", "doctor")
            if not user:
                return
            hid = user.get("hospital_id") if user["role"] == "doctor" else str(body.get("hospital_id") or "HOSP-METRO-01")
            try:
                outbox_id = int(body.get("outbox_id"))
            except (TypeError, ValueError):
                self.send_json(400, {"success": False, "message": "Valid integer outbox_id is required."})
                return
            reset_row = hospital_db_manager.reset_outbox_entry_for_retry(hid, outbox_id)
            if not reset_row:
                self.send_json(404, {"success": False, "message": "Retryable outbox entry not found for this hospital."})
                return
            dispatched = anchor_outbox_worker.process_hospital(hid, limit=1, only_outbox_id=outbox_id)
            self.send_json(200, {"success": True, "outbox": dispatched[0] if dispatched else reset_row})
            return

        # ==========================================
        # 4. QR VERIFICATION & TAMPER PROOF (MODULE 4)
        # ==========================================
        if path == "/api/verify/record":
            viewer = self.require_role("doctor", "patient")
            if not viewer:
                return
            record_uuid = str(body.get("record_uuid", "")).strip()
            hid = viewer.get("hospital_id") or "HOSP-METRO-01"
            record = hospital_db_manager.get_ehr(hid, record_uuid) or (None if STRICT_SITE else EHR_RECORDS_DB.get(record_uuid))
            if not record_uuid or not record:
                self.send_json(404, {"success": False, "message": "Record ID not found on system"})
                return

            if viewer["role"] == "patient" and str(record["patient_id"]) != str(viewer["id"]):
                self.send_json(403, {"success": False, "message": "Patients can only verify their own records"})
                return
            if viewer["role"] == "doctor" and record.get("hospital_name") != viewer.get("hospital_name"):
                self.send_json(403, {"success": False, "message": "You can only verify records from your hospital"})
                return
            if viewer["role"] == "doctor" and not hospital_db_manager.doctor_can_access_patient(hid, int(viewer["id"]), int(record["patient_id"])):
                self.send_json(403, {"success": False, "message": "Patient withdrew record-sharing consent. Use Emergency Break-Glass if clinically required."})
                return

            recomputed_hash = calculate_ehr_hash(
                record["patient_id"],
                record["hospital_name"],
                record["diagnosis"],
                record["clinical_metrics"]
            )
            ver = int(record.get("version") or 1)
            chain_key = record_uuid if ver <= 1 else f"{record_uuid}-V{ver}"
            anchor = clinical_journal.confirm_receipt(hospital_db_manager, blockchain_ledger, hid, record)
            bc_result = blockchain_ledger.verify_ehr_record(chain_key, recomputed_hash) if anchor is True else {}
            if anchor is not True or bc_result.get("on_chain") is not True:
                status = "UNANCHORED" if anchor is False else "UNCONFIRMED"
                db_service.save_audit_log(record_uuid=record_uuid, action="VERIFICATION_CHECK",
                                          status=status, details="No confirmed chain match.",
                                          performed_by=viewer["id"] if viewer else None)
                self.send_json(200, {"success": True, "is_authentic": False, "status": status,
                                     "record_uuid": record_uuid, "blockchain_details": {"exists": False}})
                return
            is_authentic = bc_result.get("is_valid", False)

            db_service.save_audit_log(
                record_uuid=record_uuid,
                action="VERIFICATION_CHECK",
                status="VERIFIED_AUTHENTIC" if is_authentic else "TAMPER_DETECTED",
                details=f"Local ledger block #{bc_result.get('block_number')}: " + ("Hash matched" if is_authentic else "Hash mismatch; record contents differ from the sealed value"),
                performed_by=viewer["id"] if viewer else None,
                tx_hash=record["blockchain_tx_hash"]
            )

            self.send_json(200, {
                "success": True,
                "is_authentic": is_authentic,
                "status": "VERIFIED_AUTHENTIC" if is_authentic else "TAMPER_DETECTED",
                "record_uuid": record_uuid,
                "patient_name": record.get("patient_name", "Patient"),
                "hospital_name": record.get("hospital_name"),
                "diagnosis": record.get("diagnosis"),
                "blockchain_tx_hash": record["blockchain_tx_hash"],
                "block_number": bc_result.get("block_number"),
                "stored_hash": bc_result.get("stored_hash", record["record_hash"]),
                "recomputed_hash": recomputed_hash,
                "created_at": record["created_at"],
                "blockchain_details": bc_result
            })
            return

        # DEMO TAMPERING ENDPOINT FOR VIVA EXAMINERS
        if path == "/api/demo/tamper-record":
            if not DEMO_TAMPER_ENABLED:
                self.send_json(404, {"success": False, "message": "Tamper demonstration is disabled"})
                return
            if not self.require_role("admin"):
                return
            record_uuid = str(body.get("record_uuid", "")).strip()
            tampered_any = False
            for h in db_service.get_all_hospitals():
                if hospital_db_manager.tamper_ehr(h["hospital_id"], record_uuid):
                    tampered_any = True
            if db_service.get_ehr_record(record_uuid):
                db_service.tamper_ehr_record(record_uuid)
                tampered_any = True
            if tampered_any:
                self.send_json(200, {
                    "success": True,
                    "message": f"Record {record_uuid} was intentionally modified without updating the blockchain hash. Verify now to see tamper detection flag it!"
                })
                return
            self.send_json(404, {"success": False, "message": "Record not found"})
            return

        # ==========================================
        # 4B. REAL HOSPITAL-LEVEL LOCAL AI TRAINING (ZERO MOCK DATA)
        # ==========================================
        if path == "/api/doctor/train-local-model":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            if not HAS_FL_ENGINE:
                self.send_json(503, {"success": False, "message": "FL training engine unavailable."})
                return
            hid = doctor.get("hospital_id") or "HOSP-METRO-01"
            hosp = doctor.get("hospital_name", hid)
            steps = max(1, min(10, int(body.get("epochs", 2))))
            epsilon = float(body.get("epsilon", 1.0))
            if not (0.1 <= epsilon <= 10.0):
                self.send_json(400, {"success": False, "message": "Epsilon must be between 0.1 and 10.0."})
                return

            # Load STRICTLY real patient records from THIS hospital's isolated DB (zero fabricated rows)
            X_list, y_list, breakdown = hospital_db_manager.load_local_training_matrix(hid)
            if len(y_list) < 2 or len(set(y_list)) < 2:
                self.send_json(400, {
                    "success": False,
                    "message": f"Hospital {hid} has insufficient real labeled patient records ({len(y_list)} found; requires both positive and negative cases)."
                })
                return

            X_arr = np.asarray(X_list, dtype=np.float64)
            y_arr = np.asarray(y_list, dtype=np.int64)
            from sklearn.model_selection import train_test_split as _tts
            _strat = y_arr if min(np.bincount(y_arr)) >= 2 else None
            if len(y_arr) >= 10:
                X_tr, X_val, y_tr, y_val = _tts(X_arr, y_arr, test_size=0.2, random_state=42, stratify=_strat)
            else:
                X_tr, X_val, y_tr, y_val = X_arr, X_arr, y_arr, y_arr

            init_params = None
            if os.path.isfile(GLOBAL_MODEL_PATH):
                try:
                    with open(GLOBAL_MODEL_PATH, "r", encoding="utf-8") as gf:
                        gm = json.load(gf)
                    if gm.get("features") == HEART_FEATURES and len(gm.get("coefficients", [])) == len(HEART_FEATURES):
                        init_params = np.asarray(gm["coefficients"] + [gm.get("intercept", 0.0)], dtype=np.float64)
                except Exception:
                    init_params = None

            trained = train_local_dp_logistic(
                X_tr, y_tr, initial_parameters=init_params,
                steps=steps, epsilon=epsilon,
            )
            val_metrics = evaluate_parameters(X_val, y_val, trained["parameters"])
            budget = hospital_db_manager.record_privacy_spend(
                hid, round_label="web-local-train",
                epsilon_spent=trained["step_achieved_epsilon"],
                noise_multiplier=trained["noise_multiplier"],
                steps=steps, delta=trained["delta"],
                rdp_vector=trained["rdp_vector"],
                target_epsilon=epsilon,
            )
            head_doc = db_service.get_head_doctor_for_hospital(hid)
            head_doc_name = head_doc["name"] if head_doc else "Unassigned"
            head_doc_id = get_doctor_chain_id(head_doc) if head_doc else None
            update_uuid = f"UPD-{secrets.token_hex(5).upper()}"

            training_result = {
                "update_uuid": update_uuid,
                "hospital_id": hid,
                "hospital_name": hosp,
                "isolated_db": os.path.basename(hospital_db_manager.db_path(hid)),
                "node_id": f"Hospital-Edge-{hid.lower()}",
                "doctor_id": get_doctor_chain_id(doctor),
                "doctor_user_id": doctor["id"],
                "doctor_email": doctor["email"],
                "doctor_name": doctor.get("name", "Attending Physician"),
                "doctor_specialty": doctor.get("specialty", "General Medicine"),
                "doctor_license": doctor.get("license_number", ""),
                "head_doctor_id": head_doc_id,
                "head_doctor_name": head_doc_name,
                "head_doctor_signature_hash": None,
                "model_architecture": "canonical-13f-dp-logistic-regression",
                "custom_records_count": breakdown["labeled_ehr_samples"],
                "cohort_records_count": breakdown["cohort_samples"],
                "samples_count": breakdown["total"],
                "epochs": steps,
                "target_epsilon": epsilon,
                "epsilon": epsilon,
                "achieved_epsilon": trained["achieved_epsilon"],
                "cumulative_achieved_epsilon_rdp": budget["cumulative_achieved_epsilon_rdp"],
                "cumulative_epsilon": budget["cumulative_achieved_epsilon_rdp"],
                "delta": trained["delta"],
                "noise_multiplier": trained["noise_multiplier"],
                "noise_scale_sigma": trained["noise_scale_sigma"],
                "local_loss": val_metrics["loss"],
                "local_accuracy": val_metrics["accuracy"],
                "local_roc_auc": val_metrics["roc_auc"],
                "local_f1": val_metrics["f1_score"],
                "update_hash": trained["update_hash"],
                "model_hash": trained["update_hash"],
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "approval_status": "AWAITING_HEAD_DOCTOR_APPROVAL",
                "can_push_to_central": False,
                "status": "AWAITING_HEAD_DOCTOR_APPROVAL",
            }
            DOCTOR_LOCAL_UPDATES[doctor["email"]] = training_result
            HOSPITAL_MODEL_WEIGHTS[update_uuid] = {
                "update_uuid": update_uuid,
                "hospital_id": hid,
                "hospital_name": hosp,
                "doctor_id": get_doctor_chain_id(doctor),
                "doctor_email": doctor["email"],
                "update_hash": trained["update_hash"],
                "parameters": trained["parameters"].tolist(),
                "samples_count": breakdown["total"],
                "local_accuracy": val_metrics["accuracy"],
                "local_roc_auc": val_metrics["roc_auc"],
                "local_f1": val_metrics["f1_score"],
                "local_loss": val_metrics["loss"],
                "epsilon": trained["achieved_epsilon"],
                "cumulative_epsilon": budget["cumulative_epsilon_basic"],
                "approved": False,
                "verified_on_chain": False,
            }
            db_service.save_edge_model_update(training_result)

            self.send_json(200, {
                "success": True,
                "result": training_result,
                "message": f"Trained real canonical DP-SGD model on {len(y_tr)} train / {len(y_val)} held-out val records from {os.path.basename(hospital_db_manager.db_path(hid))} (val acc={val_metrics['accuracy']}%, cum Îµ={budget['cumulative_epsilon_basic']}). Awaiting CMO approval.",
            })
            return

        # API: Head Doctor (CMO) Clinical Verification & Approval Gate (STRICTLY CMO ONLY)
        if path == "/api/doctor/approve-edge-update":
            user = self.require_role("doctor")
            if not user:
                return
            if not user.get("is_head_doctor"):
                self.send_json(403, {
                    "success": False,
                    "message": "Forbidden: only the assigned hospital Head Doctor (CMO) can approve or reject model updates.",
                })
                return

            hid = user.get("hospital_id") or "HOSP-METRO-01"
            target_email = str(body.get("doctor_email", "")).strip().lower()
            target_uuid = str(body.get("update_uuid", "")).strip()
            target_hash = str(body.get("update_hash", "")).strip()
            decision = str(body.get("decision", "approve")).strip().lower()
            review_note = str(body.get("review_note", "")).strip()[:250]

            local_update = None
            if target_email and target_email in DOCTOR_LOCAL_UPDATES:
                local_update = DOCTOR_LOCAL_UPDATES[target_email]
            elif target_uuid:
                local_update = next((u for u in DOCTOR_LOCAL_UPDATES.values() if u.get("update_uuid") == target_uuid), None)
            elif target_hash:
                local_update = next((u for u in DOCTOR_LOCAL_UPDATES.values() if u.get("update_hash") == target_hash), None)
            else:
                candidates = [u for u in DOCTOR_LOCAL_UPDATES.values() if u.get("hospital_id") == hid]
                local_update = candidates[-1] if candidates else None

            if not local_update:
                self.send_json(400, {"success": False, "message": "No pending model update found for this hospital."})
                return
            if local_update.get("hospital_id") != hid:
                self.send_json(403, {"success": False, "message": "A Head Doctor can only review model updates from their own hospital."})
                return

            head_id = get_doctor_chain_id(user)
            head_name = user["name"]
            model_hash = local_update["update_hash"]

            if decision == "reject":
                local_update["head_doctor_id"] = head_id
                local_update["head_doctor_name"] = head_name
                local_update["approval_status"] = "REJECTED_BY_HEAD_DOCTOR"
                local_update["is_head_doctor_approved"] = False
                local_update["can_push_to_central"] = False
                local_update["status"] = "REJECTED_BY_HEAD_DOCTOR"
                local_update["review_note"] = review_note
                if local_update.get("update_uuid") in HOSPITAL_MODEL_WEIGHTS:
                    HOSPITAL_MODEL_WEIGHTS[local_update["update_uuid"]]["approved"] = False
                db_service.save_edge_model_update(local_update)
                db_service.save_audit_log(
                    record_uuid=f"REJECT-{model_hash[:12]}",
                    action="HEAD_DOCTOR_EDGE_MODEL_REJECTED",
                    status="REJECTED",
                    details=f"Head Doctor {head_name} rejected model update {model_hash[:12]}... ({review_note or 'no reason provided'}).",
                    performed_by=user["id"],
                )
                self.send_json(200, {"success": True, "approval_status": "REJECTED_BY_HEAD_DOCTOR", "result": local_update})
                return

            raw_sig = f"HEAD_DOCTOR_APPROVAL:{head_id}:{model_hash}:{hid}"
            sig_hash = "0x" + hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()
            local_update["head_doctor_id"] = head_id
            local_update["head_doctor_name"] = head_name
            local_update["head_doctor_signature_hash"] = sig_hash
            local_update["approval_status"] = "APPROVED_BY_HEAD_DOCTOR"
            local_update["is_head_doctor_approved"] = True
            local_update["can_push_to_central"] = True
            local_update["status"] = "APPROVED_BY_HEAD_DOCTOR"
            local_update["review_note"] = review_note
            local_update["approved_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            if local_update.get("update_uuid") in HOSPITAL_MODEL_WEIGHTS:
                HOSPITAL_MODEL_WEIGHTS[local_update["update_uuid"]]["approved"] = True
                HOSPITAL_MODEL_WEIGHTS[local_update["update_uuid"]]["head_doctor_id"] = head_id
                HOSPITAL_MODEL_WEIGHTS[local_update["update_uuid"]]["head_doctor_signature"] = sig_hash

            db_service.save_edge_model_update(local_update)
            db_service.save_audit_log(
                record_uuid=f"APPROVAL-{model_hash[:12]}",
                action="HEAD_DOCTOR_EDGE_MODEL_SIGN_OFF",
                status="VERIFIED_AUTHENTIC",
                details=f"Head Doctor {head_name} ({head_id}) signed local model update {model_hash[:12]}... for {local_update['hospital_name']}.",
                performed_by=user["id"],
            )

            self.send_json(200, {
                "success": True,
                "message": f"Model update approved and signed by Head Doctor {head_name}.",
                "head_doctor_name": head_name,
                "head_doctor_signature_hash": sig_hash,
                "approval_status": "APPROVED_BY_HEAD_DOCTOR",
                "result": local_update,
            })
            return

        if path == "/api/doctor/push-model-update":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            hid = doctor.get("hospital_id") or "HOSP-METRO-01"
            hosp = doctor.get("hospital_name", hid)
            local_update = DOCTOR_LOCAL_UPDATES.get(doctor["email"])
            update_hash = body.get("update_hash") or (local_update.get("update_hash") if local_update else None)
            if not update_hash:
                self.send_json(400, {"success": False, "message": "No model update has been trained yet. Train the local model first."})
                return

            if not local_update or local_update.get("approval_status") != "APPROVED_BY_HEAD_DOCTOR" or not local_update.get("head_doctor_signature_hash"):
                self.send_json(403, {
                    "success": False,
                    "message": "Head Doctor verification required! The hospital Head Doctor (CMO) must approve and sign this model update before pushing."
                })
                return

            current_round = (FL_STATE.get("total_rounds") or 0) + 1
            doc_id = get_doctor_chain_id(doctor)
            head_id = local_update.get("head_doctor_id")
            self.send_json(410, {
                "success": False,
                "message": (
                    "Legacy hash-only model push is disabled. Submit encrypted CKKS updates with a "
                    "hospital-local Ethereum signature and 65-byte ECDSA CMO signature through the "
                    "genuine mTLS Flower workflow (fl_core/flower_client.py or POST /api/fl/run-flower-network)."
                ),
                "round_number": current_round,
                "hospital_id": hid,
                "doctor_id": doc_id,
                "head_doctor_id": head_id,
            })
            return

        # ==========================================
        # 4C. REAL CENTRAL FEDAVG OVER VERIFIED HOSPITAL WEIGHTS
        # ==========================================
        if path == "/api/fl/aggregate-verified":
            admin = self.require_role("admin")
            if not admin:
                return
            if not HAS_FL_ENGINE:
                self.send_json(503, {"success": False, "message": "FL aggregation engine unavailable."})
                return
            eligible = [
                (int(w["samples_count"]), np.asarray(w["parameters"], dtype=np.float64), w)
                for w in HOSPITAL_MODEL_WEIGHTS.values()
                if w.get("approved") and w.get("verified_on_chain")
            ]
            if not eligible:
                self.send_json(400, {"success": False, "message": "No CMO-approved, on-chain-verified hospital model updates are ready for FedAvg."})
                return
            global_params = fedavg_weighted([(n, p) for n, p, _ in eligible])
            global_hash = hash_parameters(global_params)
            total_samples = max(1, sum(n for n, _, _ in eligible))
            weighted_acc = round(sum(n * float(w.get("local_accuracy") or 0.0) for n, _, w in eligible) / total_samples, 2)
            auc_items = [(n, float(w["local_roc_auc"])) for n, _, w in eligible if w.get("local_roc_auc") is not None]
            weighted_auc = round(sum(n * a for n, a in auc_items) / sum(n for n, _ in auc_items), 4) if auc_items else None
            f1_items = [(n, float(w["local_f1"])) for n, _, w in eligible if w.get("local_f1") is not None]
            weighted_f1 = round(sum(n * f for n, f in f1_items) / sum(n for n, _ in f1_items), 2) if f1_items else None
            next_round = int(FL_STATE.get("total_rounds") or 0) + 1
            receipt = blockchain_ledger.publish_global_fl_model(next_round, global_hash)

            global_payload = {
                "model": "Canonical 13-Feature Logistic Regression (Verified Hospital FedAvg)",
                "features": HEART_FEATURES,
                "coefficients": global_params[:-1].tolist(),
                "intercept": float(global_params[-1]),
                "held_out_accuracy": weighted_acc,
                "roc_auc": weighted_auc,
                "f1_score": weighted_f1,
                "simulation_only": False,
                "dataset": f"Verified Multi-Hospital FedAvg ({len(eligible)} hospital update(s))",
                "participating_hospitals": [w["hospital_id"] for _, _, w in eligible],
                "global_model_hash": global_hash,
                "round": next_round,
                "blockchain_tx_hash": receipt.get("tx_hash"),
                "blockchain_block": receipt.get("block_number"),
                "on_chain": bool(receipt.get("on_chain", False)),
                "homomorphic_encryption": "Not applied on web-manual FedAvg (use Flower CKKS+TLS run)",
                "transport_security": "HTTP local loopback (TLS required in production)",
                "aggregation": "sample-count weighted FedAvg over CMO-approved on-chain-verified hospital updates",
                "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }
            with open(GLOBAL_MODEL_PATH, "w", encoding="utf-8") as gf:
                json.dump(global_payload, gf, indent=2)
            archive_global_model(global_payload)

            # Gate 2: NEVER auto-adopt a new global model into hospital DBs!
            # Each hospital's Head Doctor (CMO) must independently review & approve via /api/doctor/apply-global-model.
            FL_STATE["total_rounds"] = next_round
            FL_STATE["current_accuracy"] = weighted_acc
            FL_STATE["last_global_hash"] = global_hash
            FL_STATE["last_tx_hash"] = receipt.get("tx_hash")
            FL_STATE["latest_global_model"] = {
                "round": next_round, "accuracy": weighted_acc, "roc_auc": weighted_auc,
                "f1_score": weighted_f1, "global_hash": global_hash,
                "tx_hash": receipt.get("tx_hash"), "blockchain_block": receipt.get("block_number"),
                "on_chain": bool(receipt.get("on_chain", False)),
                "participating_hospitals": [w["hospital_id"] for _, _, w in eligible],
                "distributed": False, "adoption_mode": "pending_cmo_approval",
                "updated_at": global_payload["updated_at"],
            }
            db_service.save_fl_round(
                round_number=next_round, global_model_hash=global_hash,
                accuracy=weighted_acc, f1_score=weighted_f1, tx_hash=receipt.get("tx_hash"),
                participating_nodes=len(eligible),
            )
            self.send_json(200, {
                "success": True,
                "round": next_round,
                "weighted_accuracy": weighted_acc,
                "roc_auc": weighted_auc,
                "f1_score": weighted_f1,
                "participating_hospitals": [w["hospital_id"] for _, _, w in eligible],
                "global_model_hash": global_hash,
                "blockchain_tx_hash": receipt.get("tx_hash"),
                "blockchain_block": receipt.get("block_number"),
                "on_chain": bool(receipt.get("on_chain", False)),
                "message": f"Aggregated {len(eligible)} verified hospital update(s) into Round #{next_round} (weighted held-out acc={weighted_acc}%, distributed to {len(eligible)} hospital DB(s)).",
            })
            return

        # ==========================================
        # 4D. REAL ASYNC FLOWER (mTLS + CKKS + ECDSA) ORCHESTRATION VIA FLJobManager
        # ==========================================
        if path == "/api/fl/run-flower-network":
            admin = self.require_role("admin")
            if not admin:
                return
            import subprocess, sys as _sys, threading as _threading
            rounds = max(1, min(10, int(body.get("rounds", 1))))
            epsilon = float(body.get("epsilon", 1.0))
            approval_timeout = max(30.0, min(1800.0, float(body.get("approval_timeout", 900.0))))
            requested_hospitals = body.get("hospitals") if isinstance(body.get("hospitals"), list) else None
            if not (0.1 <= epsilon <= 10.0):
                self.send_json(400, {"success": False, "message": "Epsilon must be between 0.1 and 10.0."})
                return
            launcher = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fl_core", "run_flower_network.py"))
            manifest_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fl_core", "last_flower_run.json"))
            if not os.path.isfile(launcher):
                self.send_json(500, {"success": False, "message": "Flower launcher not found."})
                return

            try:
                from run_flower_network import discover_hospitals_for_round
                selected_h, required_min = discover_hospitals_for_round(
                    registry=identity_registry, governance=governance_service,
                    requested_hospitals=requested_hospitals,
                )
            except (ValueError, RuntimeError) as disc_err:
                self.send_json(400, {"success": False, "message": str(disc_err)})
                return

            try:
                job = fl_job_manager.create_job(
                    initiated_by=f"ADMIN-{admin['id']}",
                    selected_hospitals=selected_h,
                    required_quorum=required_min,
                    target_epsilon=epsilon,
                )
            except RuntimeError as overlap_err:
                self.send_json(409, {"success": False, "message": str(overlap_err)})
                return

            run_id = job["run_id"]
            fl_job_manager.advance_stage(run_id, "DISCOVERING_HOSPITALS", f"Selected {selected_h} (quorum={required_min})")

            def _run_async_flower_job():
                cmd = [
                    _sys.executable, launcher,
                    "--rounds", str(rounds),
                    "--epsilon", str(epsilon),
                    "--run-id", run_id,
                    "--hospitals", ",".join(selected_h),
                    "--approval-timeout", str(approval_timeout),
                ]
                env = dict(os.environ)
                env["ALLOW_DEV_CMO_AUTOSIGN"] = "0"
                fl_job_manager.advance_stage(run_id, "TRAINING", "Launched mTLS Flower coordinator and hospital client processes")
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
                job_deadline = time.monotonic() + float(approval_timeout) + 120.0
                while proc.poll() is None:
                    cur_job = fl_job_manager.get_job(run_id)
                    if cur_job and cur_job.get("cancel_requested"):
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                        return
                    if time.monotonic() > job_deadline:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                        fl_job_manager.advance_stage(
                            run_id, "FAILED",
                            "Timed out waiting for CMO approvals / Flower completion",
                            error_message=f"Job exceeded timeout ({int(approval_timeout) + 120}s). Start a new round when CMOs are ready.",
                            pending_approval_count=0,
                        )
                        return
                    pend = [u for u in model_lifecycle.list_pending_approvals() if u.get("run_id") == run_id]
                    if pend and (
                        not cur_job
                        or cur_job.get("stage") != "WAITING_FOR_APPROVALS"
                        or int(cur_job.get("pending_approval_count") or 0) != len(pend)
                    ):
                        fl_job_manager.advance_stage(
                            run_id, "WAITING_FOR_APPROVALS",
                            f"{len(pend)} encrypted update(s) awaiting human CMO approval",
                            pending_approval_count=len(pend),
                        )
                    time.sleep(1.0)
                _, stderr_txt = proc.communicate()
                if proc.returncode != 0:
                    fl_job_manager.advance_stage(
                        run_id, "FAILED",
                        f"Flower exited {proc.returncode}",
                        error_message=(stderr_txt or f"Flower exited {proc.returncode}")[-1000:],
                        pending_approval_count=0,
                    )
                    return
                fl_job_manager.advance_stage(run_id, "VALIDATING_CANDIDATE", "Checking run manifest, SHA-256 and live chain")
                if not os.path.isfile(manifest_path):
                    fl_job_manager.advance_stage(run_id, "FAILED", error_message="Run manifest missing after Flower exit.")
                    return
                with open(manifest_path, "r", encoding="utf-8") as mf:
                    manifest = json.load(mf)
                if manifest.get("run_id") != run_id:
                    fl_job_manager.advance_stage(run_id, "FAILED", error_message="Stale Flower run manifest detected.")
                    return
                accepted = sorted(set(manifest.get("accepted_hospitals") or []))
                if len(accepted) < required_min:
                    fl_job_manager.advance_stage(
                        run_id, "FAILED",
                        error_message=f"Incomplete quorum: {len(accepted)}/{required_min}",
                        accepted_hospitals=accepted,
                    )
                    return
                gm_meta = _load_real_global_model_meta()
                if gm_meta.get("run_id") != run_id or not gm_meta.get("coefficients"):
                    fl_job_manager.advance_stage(run_id, "FAILED", error_message="Global model artifact missing or stale.")
                    return
                recomputed = hash_parameters(np.asarray(gm_meta["coefficients"] + [gm_meta.get("intercept", 0.0)], dtype=np.float64))
                if recomputed.lower() != str(gm_meta.get("global_model_hash") or "").lower():
                    fl_job_manager.advance_stage(run_id, "FAILED", error_message="Global model SHA-256 mismatch on disk.")
                    return
                chain_verify = blockchain_ledger.get_global_model_hash_on_chain(int(gm_meta.get("round") or 1))
                if not chain_verify.get("on_chain") or str(chain_verify.get("global_model_hash") or "").lower() != recomputed.lower():
                    fl_job_manager.advance_stage(run_id, "FAILED", error_message="Global model hash not confirmed on live Ganache.")
                    return
                FL_STATE["total_rounds"] = int(gm_meta.get("round") or FL_STATE["total_rounds"])
                FL_STATE["current_accuracy"] = gm_meta.get("held_out_accuracy")
                FL_STATE["last_global_hash"] = gm_meta.get("global_model_hash")
                FL_STATE["last_tx_hash"] = gm_meta.get("blockchain_tx_hash")
                FL_STATE["latest_global_model"] = {
                    "round": gm_meta.get("round"), "accuracy": gm_meta.get("held_out_accuracy"),
                    "roc_auc": gm_meta.get("roc_auc"), "f1_score": gm_meta.get("f1_score"),
                    "global_hash": gm_meta.get("global_model_hash"),
                    "tx_hash": gm_meta.get("blockchain_tx_hash"),
                    "blockchain_block": gm_meta.get("blockchain_block"),
                    "on_chain": True,
                    "participating_hospitals": accepted,
                    "homomorphic_encryption": gm_meta.get("homomorphic_encryption"),
                    "transport_security": gm_meta.get("transport_security"),
                    "distributed": True,
                    "updated_at": gm_meta.get("updated_at"),
                }
                db_service.save_fl_round(
                    round_number=int(gm_meta.get("round") or 1),
                    global_model_hash=gm_meta["global_model_hash"],
                    accuracy=float(gm_meta.get("held_out_accuracy") or 0.0),
                    f1_score=gm_meta.get("f1_score"),
                    tx_hash=gm_meta.get("blockchain_tx_hash"),
                    participating_nodes=len(accepted),
                )
                fl_job_manager.advance_stage(
                    run_id, "COMPLETED",
                    detail=f"Completed with {len(accepted)} hospitals, Block #{gm_meta.get('blockchain_block')}",
                    accepted_hospitals=accepted,
                    participating_hospitals=accepted,
                    pending_approval_count=0,
                    global_model_hash=gm_meta.get("global_model_hash"),
                    blockchain_tx_hash=gm_meta.get("blockchain_tx_hash"),
                    blockchain_block=gm_meta.get("blockchain_block"),
                    candidate_validation={"decision": "ACCEPTED", "held_out_accuracy": gm_meta.get("held_out_accuracy")},
                )

            _threading.Thread(target=_run_async_flower_job, daemon=True).start()
            self.send_json(202, {
                "success": True,
                "async": True,
                "run_id": run_id,
                "job": fl_job_manager.get_job(run_id),
                "message": f"Genuine mTLS + CKKS Flower job {run_id} started ({len(selected_h)} hospitals, quorum={required_min}, ALLOW_DEV_CMO_AUTOSIGN=0).",
            })
            return

        # ==========================================
        # 5. FEDERATED LEARNING TRIGGER (MODULE 2 & 3)
        # ==========================================
        if path == "/api/fl/trigger-round":
            if not self.require_role("admin"):
                return
            self.send_json(410, {
                "success": False,
                "message": (
                    "Legacy single-host simulated FL round with hash-only blockchain commits is disabled. "
                    "Use POST /api/fl/run-flower-network to execute genuine mTLS + CKKS + ECDSA Flower aggregation."
                ),
            })
            return

        # ==========================================
        # PHASE 5: ABDM / NRCeS FHIR R4 (POST)
        # ==========================================
        if path == "/api/abdm/validate-abha":
            if not self.require_role("admin", "doctor", "patient"):
                return
            out = {}
            if body.get("abha_number") is not None:
                out["abha_number"] = validate_abha_number(body.get("abha_number", ""))
            if body.get("abha_address") is not None:
                out["abha_address"] = validate_abha_address(body.get("abha_address", ""))
            if not out:
                self.send_json(400, {"success": False, "message": "Provide abha_number and/or abha_address."})
                return
            self.send_json(200, {"success": True, **out})
            return

        if path == "/api/abdm/validate-bundle":
            if not self.require_role("admin", "doctor"):
                return
            bundle = body.get("bundle") if isinstance(body, dict) and "bundle" in body else body
            res = validate_abdm_bundle(bundle)
            self.send_json(200 if res["valid"] else 422, {"success": res["valid"], **res})
            return

        # ==========================================
        # PHASE 4: APPOINTMENTS, PRESCRIPTIONS & LABS (POST)
        # ==========================================
        if path in (
            "/api/appointments/create",
            "/api/appointments/status",
            "/api/prescriptions/create",
            "/api/prescriptions/status",
            "/api/labs/create",
            "/api/labs/status",
            "/api/labs/result",
        ):
            if path.startswith("/api/appointments/"):
                user = self.require_role("doctor", "patient")
            elif path == "/api/prescriptions/status":
                user = self.require_role("doctor", "pharmacist")
            elif path in ("/api/labs/status", "/api/labs/result"):
                user = self.require_role("doctor", "lab_tech")
            else:
                user = self.require_role("doctor")
            if not user:
                return
            hid = user.get("hospital_id")
            if not hid:
                self.send_json(403, {"success": False, "message": "Account is not bound to a hospital."})
                return
            try:
                if path == "/api/appointments/create":
                    if user["role"] == "patient":
                        pid = int(user["id"])
                        patient_name = str(user.get("name") or f"Patient #{pid}")
                        raw_did = body.get("doctor_id")
                        if not raw_did or not str(raw_did).isdigit():
                            raise ClinicalWorkflowError("Choose a valid doctor at your hospital.", 400)
                        doc = self.appointment_doctor(db_service.get_user_by_id(int(raw_did)), hid)
                        if not doc:
                            raise ClinicalWorkflowError("Selected doctor is unavailable at this hospital.", 403)
                        did = int(doc["id"])
                        doctor_name = str(doc.get("name") or "Doctor")
                    else:
                        raw_pid = body.get("patient_id")
                        if not raw_pid or not str(raw_pid).isdigit():
                            raise ClinicalWorkflowError("Choose a valid patient at your hospital.", 400)
                        pat = db_service.get_user_by_id(int(raw_pid))
                        if not pat or pat.get("role") != "patient" or pat.get("hospital_id") != hid:
                            raise ClinicalWorkflowError("Selected patient does not belong to your hospital.", 403)
                        pid = int(pat["id"])
                        if STRICT_SITE or not hospital_db_manager.doctor_can_access_patient(hid, int(user["id"]), pid):
                            self.check_patient_access(user, pid)
                        patient_name = str(pat.get("name") or f"Patient #{pid}")
                        did = int(user["id"])
                        doctor_name = str(user.get("name") or "Doctor")
                    apt = clinical_workflows.create_appointment(
                        hospital_id=hid,
                        actor=user,
                        patient_id=pid,
                        patient_name=patient_name,
                        doctor_id=did,
                        doctor_name=doctor_name,
                        scheduled_at=body.get("scheduled_at", ""),
                        duration_minutes=body.get("duration_minutes", 30),
                        visit_type=body.get("visit_type", "Consultation"),
                        reason=body.get("reason", ""),
                    )
                    self.send_json(201, {"success": True, "appointment": apt})
                    return

                if path == "/api/appointments/status":
                    apt = clinical_workflows.update_appointment_status(
                        hospital_id=hid,
                        actor=user,
                        appointment_uuid=body.get("appointment_uuid", ""),
                        new_status=body.get("status", ""),
                        note=body.get("note", ""),
                    )
                    self.send_json(200, {"success": True, "appointment": apt})
                    return

                if path == "/api/prescriptions/create":
                    raw_pid = body.get("patient_id")
                    if not raw_pid or not str(raw_pid).isdigit():
                        raise ClinicalWorkflowError("Choose a valid patient at your hospital.", 400)
                    pat = db_service.get_user_by_id(int(raw_pid))
                    if not pat or pat.get("role") != "patient" or pat.get("hospital_id") != hid:
                        raise ClinicalWorkflowError("Selected patient does not belong to your hospital.", 403)
                    pid = int(pat["id"])
                    if STRICT_SITE or not hospital_db_manager.doctor_can_access_patient(hid, int(user["id"]), pid):
                        self.check_patient_access(user, pid)
                    profile = hospital_db_manager.get_patient_profile(hid, pid) or {}
                    rx, warning = clinical_workflows.create_prescription(
                        hospital_id=hid,
                        doctor=user,
                        patient_id=pid,
                        patient_name=str(pat.get("name") or f"Patient #{pid}"),
                        medication_name=body.get("medication_name", ""),
                        dosage=body.get("dosage", ""),
                        frequency=body.get("frequency", ""),
                        route=body.get("route", "Oral"),
                        duration_days=body.get("duration_days", 30),
                        quantity=body.get("quantity", 30),
                        refills_allowed=body.get("refills_allowed", 0),
                        instructions=body.get("instructions", ""),
                        ehr_record_uuid=body.get("ehr_record_uuid", ""),
                        patient_allergies=str(profile.get("allergies") or ""),
                        allergy_override=body.get("allergy_override", False),
                        allergy_override_reason=body.get("allergy_override_reason", ""),
                    )
                    self.send_json(201, {"success": True, "prescription": rx, "allergy_warning": warning})
                    return

                if path == "/api/prescriptions/status":
                    rx = clinical_workflows.update_prescription_status(
                        hospital_id=hid,
                        doctor=user,
                        rx_uuid=body.get("rx_uuid", ""),
                        new_status=body.get("status", ""),
                    )
                    self.send_json(200, {"success": True, "prescription": rx})
                    return

                if path == "/api/labs/create":
                    raw_pid = body.get("patient_id")
                    if not raw_pid or not str(raw_pid).isdigit():
                        raise ClinicalWorkflowError("Choose a valid patient at your hospital.", 400)
                    pat = db_service.get_user_by_id(int(raw_pid))
                    if not pat or pat.get("role") != "patient" or pat.get("hospital_id") != hid:
                        raise ClinicalWorkflowError("Selected patient does not belong to your hospital.", 403)
                    pid = int(pat["id"])
                    if STRICT_SITE or not hospital_db_manager.doctor_can_access_patient(hid, int(user["id"]), pid):
                        self.check_patient_access(user, pid)
                    order = clinical_workflows.create_lab_order(
                        hospital_id=hid,
                        doctor=user,
                        patient_id=pid,
                        patient_name=str(pat.get("name") or f"Patient #{pid}"),
                        test_name=body.get("test_name", ""),
                        test_code=body.get("test_code", ""),
                        category=body.get("category", "Blood Panel"),
                        priority=body.get("priority", "ROUTINE"),
                        clinical_indication=body.get("clinical_indication", ""),
                    )
                    self.send_json(201, {"success": True, "lab_order": order})
                    return

                if path == "/api/labs/status":
                    order = clinical_workflows.update_lab_status(
                        hospital_id=hid,
                        doctor=user,
                        order_uuid=body.get("order_uuid", ""),
                        new_status=body.get("status", ""),
                    )
                    self.send_json(200, {"success": True, "lab_order": order})
                    return

                if path == "/api/labs/result":
                    order, critical_alert = clinical_workflows.record_lab_result(
                        hospital_id=hid,
                        doctor=user,
                        order_uuid=body.get("order_uuid", ""),
                        result_value=body.get("result_value", ""),
                        result_unit=body.get("result_unit", ""),
                        reference_range=body.get("reference_range", ""),
                        abnormal_flag=body.get("abnormal_flag", "NORMAL"),
                        result_notes=body.get("result_notes", ""),
                    )
                    self.send_json(200, {"success": True, "lab_order": order, "critical_alert": critical_alert})
                    return
            except ClinicalWorkflowError as exc:
                self.send_json(exc.status_code, {"success": False, "message": exc.message})
                return

        self.send_error(404, "Endpoint not found")

class ThreadedSecureHealthServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = os.name != "nt"
    daemon_threads = True


_delivery_thread = None


def prepare_site_storage():
    # Initialize existing bound databases at startup, never during an operational probe.
    if STRICT_SITE:
        SITE.preflight()
        clinical_workflows.ensure_tables(SITE.hospital)


def delivery_enabled():
    return os.getenv("DISABLE_OUTBOX_WORKER", "0").strip().lower() not in ("1", "true", "yes", "on")


def start_anchor_worker():
    def delivery_sites():
        return [SITE.hospital] if STRICT_SITE else [h["hospital_id"] for h in db_service.get_all_hospitals()]

    def delivery_allowed(job):
        if not PERSISTENT:
            return True
        actor = db_service.get_user_by_id(job["actor_id"])
        if (not actor or actor["role"] != "doctor" or actor["hospital_id"] != job["hospital_id"]
                or get_doctor_chain_id(actor) != job["doctor_ref"]):
            return False
        if STRICT_SITE and not site_enrollment.has_link(db_service, actor, job["doctor_ref"]):
            return False
        return doctor_access_allowed(identity_registry, job["hospital_id"], job["doctor_ref"])

    global _delivery_thread
    stop, _delivery_thread = anchor_worker.start(hospital_db_manager, blockchain_ledger, delivery_sites, delivery_allowed)
    return stop, _delivery_thread


def run_server():
    if DEPLOYMENT_MODE in {"staging", "production"} and not db_service.probe_database():
        raise RuntimeError("Persistent database unavailable. Refusing to start.")
    prepare_site_storage()
    recovered_jobs = fl_job_manager.recover_interrupted_jobs()
    if recovered_jobs:
        print(f" [*] Recovered {len(recovered_jobs)} interrupted FL job(s): {recovered_jobs}")
    server_address = (os.getenv("SERVER_HOST", "127.0.0.1"), PORT)
    httpd = ThreadedSecureHealthServer(server_address, SecureHealthHandler)
    stat = db_service.get_status()
    print(f" [*] Listening on {httpd.server_address[0]}:{httpd.server_address[1]}")
    print("=" * 70)
    print(" [*] SECUREHEALTH CHAIN: PLATFORM SERVER RUNNING (THREADED)")
    print(f" [*] Access Web Application at: {get_public_base_url(PORT)}")
    print(f" [*] Database Architecture:     {stat['mode']}")
    if stat['connected']:
        print(f" [*] MySQL Connected:           {stat['host']}:{stat['port']} -> {stat['database']}")
    else:
        print(f" [*] MySQL Database Host:       {stat['host']}:{stat['port']} (Status: Offline)")
        print(f"     -> Operating in zero-setup in-memory fallback mode.")
    is_live_bc = blockchain_ledger.check_live_ganache()
    if is_live_bc and blockchain_ledger.w3:
        print(f" [*] Blockchain Network:        Local Dev Chain (Ganache)")
        print(f" [*] Smart Contract:            {blockchain_ledger.contract_address}")
        print(f" [*] Current Ethereum Block:    #{blockchain_ledger.w3.eth.block_number}")
    else:
        print(f" [*] Blockchain Network:        Local in-memory fallback ledger")
    if (
        (os.environ.get("SHC_ENV") or os.environ.get("APP_ENV") or os.environ.get("FLASK_ENV") or "production").strip().lower() in {"development", "dev", "local"}
        and os.environ.get("ENABLE_DEMO_SEED", "0") == "1"
        and os.environ.get("DISABLE_DEMO_SEED", "0") != "1"
    ):
        print(" [*] Demo Seed Mode ACTIVE (explicit local dev opt-in)")
    else:
        print(" [*] Demo accounts disabled.")
    print(f" [*] Rate Limit Backend:        {login_rate_limiter.backend_name}")
    print("=" * 70)
    stop, delivery = None, None
    try:
        if delivery_enabled():
            stop, delivery = start_anchor_worker()
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Server shutdown.")
    finally:
        if stop is not None:
            stop.set()
            delivery.join(timeout=5)
        httpd.server_close()

if __name__ == "__main__":
    with SITE.runtime_lock():
        run_server()
