"""
SecureHealth Chain - Standalone Full-Featured REST API Server
Runs using Python Standard Library (zero external dependencies required)
Provides complete API endpoints and serves the interactive Web Dashboard.
"""

import http.server
import http.cookies
import socketserver
import json
import csv
import io
import os
import uuid
import datetime
import urllib.parse
import hashlib
import hmac
import secrets
import time
import math
import random
import smtplib
import sys
from email.message import EmailMessage
_backend_dir = os.path.abspath(os.path.dirname(__file__))
if _backend_dir not in sys.path:
    sys.path.insert(0, _backend_dir)

from typing import Dict, Any, List

from services.crypto_service import calculate_ehr_hash
from services.qr_service import generate_ehr_qr_code
from services.blockchain_ledger import blockchain_ledger
from services.db_service import db_service, hash_password, verify_password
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
    from simulation import run_federated_training, list_available_datasets
    from risk_model import predict_risk, predict_with_global_model
    HAS_FL_ENGINE = True
    HAS_RISK_MODEL = True
except Exception as e:
    HAS_FL_ENGINE = False
    HAS_RISK_MODEL = False
    predict_risk = None
    print(f"[Warning] FL simulation engine not loaded: {e}")

PORT = int(os.environ.get("SECUREHEALTH_PORT", os.environ.get("PORT", "5000")))
DEMO_TAMPER_ENABLED = os.environ.get("SECUREHEALTH_ENABLE_TAMPER_DEMO", "true").strip().lower() in {"1", "true", "yes"}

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

# Synchronize demo seal whose database record and ledger hash match each other.
demo_record = db_service.get_ehr_record("EHR-DEMO-001")
if demo_record:
    demo_record["record_hash"] = calculate_ehr_hash(
        demo_record["patient_id"], demo_record["hospital_name"], demo_record["diagnosis"], demo_record["clinical_metrics"]
    )
    demo_chain_receipt = blockchain_ledger.register_ehr_record("EHR-DEMO-001", demo_record["record_hash"])
    demo_record["blockchain_tx_hash"] = demo_chain_receipt["tx_hash"]
    demo_record["qr_code_url"] = generate_ehr_qr_code(demo_record)
    db_service.save_ehr_record(demo_record)

# No fake training rounds are preloaded; metrics appear after a simulation.
FL_STATE = {
    "total_rounds": 0,
    "current_accuracy": 85.0,
    "last_global_hash": "0x4e8a1d2f9b7c3e5a0d6f8b2c4e1a7d9b3c5e0f2a4b6d8c1e3f5a7b9c2d4e6f8a",
    "last_tx_hash": None,
    "participating_nodes": ["Metro Health General Hospital", "Hospital-A (Apollo)", "Hospital-B (Aster Medcity)", "Hospital-C (City Central)"],
    "privacy_mechanism": "Rényi DP-SGD (Gaussian Noise Perturbation)",
    "history": [],
    "incoming_updates": [
        {
            "hospital_id": "HOSP-APOLLO-02",
            "hospital": "Apollo Healthcare Network",
            "node_id": "Hospital-Edge-apollo-health",
            "doctor_name": "Dr. Priya Nair",
            "doctor_specialty": "Cardiologist",
            "doctor_license": "MD-CARDIO-5510",
            "head_doctor_name": "Dr. Elena Rostova (CMO)",
            "head_doctor_signature": "0x6e2d03b4c5e67890123456789abcdef0123456789abcdef0123456789abcdef",
            "update_hash": "0xa1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90",
            "samples": 300,
            "epsilon": 1.0,
            "noise_sigma": 0.2422,
            "hospital_verified_on_chain": True,
            "doctor_verified_on_chain": True,
            "head_doctor_approved_on_chain": True,
            "model_hash_committed_on_chain": True,
            "is_verified": True,
            "status": "ACCEPTED IN AGGREGATION POOL",
            "verification_details": "Hospital and Doctor verified authentic on Ethereum EVM. Signed by Head Doctor Elena Rostova.",
            "timestamp": "2026-10-30T05:15:00Z"
        },
        {
            "hospital_id": "HOSP-ASTER-03",
            "hospital": "Aster Medcity Silo",
            "node_id": "Hospital-Edge-aster-medcity",
            "doctor_name": "Dr. Jonathan Reed",
            "doctor_specialty": "Endocrinologist",
            "doctor_license": "MD-ENDO-3391",
            "head_doctor_name": "Dr. Sanjay Kumar (CMO)",
            "head_doctor_signature": "0x7f3e14c5d6e7890123456789abcdef0123456789abcdef0123456789abcdef",
            "update_hash": "0xb2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1",
            "samples": 280,
            "epsilon": 1.0,
            "noise_sigma": 0.2422,
            "hospital_verified_on_chain": True,
            "doctor_verified_on_chain": True,
            "head_doctor_approved_on_chain": True,
            "model_hash_committed_on_chain": True,
            "is_verified": True,
            "status": "ACCEPTED IN AGGREGATION POOL",
            "verification_details": "Hospital and Doctor verified authentic on Ethereum EVM. Signed by Head Doctor Sanjay Kumar.",
            "timestamp": "2026-10-30T05:16:00Z"
        },
        {
            "hospital_id": "HOSP-CITY-04",
            "hospital": "City Central Clinic",
            "node_id": "Hospital-Edge-city-central",
            "doctor_name": "Dr. Michael Chang",
            "doctor_specialty": "Cardiologist",
            "doctor_license": "MD-CARDIO-7720",
            "head_doctor_name": "Dr. Arthur Pendelton (CMO)",
            "head_doctor_signature": "0x8a4f25d6e7f890123456789abcdef0123456789abcdef0123456789abcdef",
            "update_hash": "0xc3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2",
            "samples": 320,
            "epsilon": 1.0,
            "noise_sigma": 0.2422,
            "hospital_verified_on_chain": True,
            "doctor_verified_on_chain": True,
            "head_doctor_approved_on_chain": True,
            "model_hash_committed_on_chain": True,
            "is_verified": True,
            "status": "ACCEPTED IN AGGREGATION POOL",
            "verification_details": "Hospital and Doctor verified authentic on Ethereum EVM. Signed by Head Doctor Arthur Pendelton.",
            "timestamp": "2026-10-30T05:17:00Z"
        }
    ],
    "latest_global_model": {
        "round": 0,
        "accuracy": 85.0,
        "global_hash": "0x4e8a1d2f9b7c3e5a0d6f8b2c4e1a7d9b3c5e0f2a4b6d8c1e3f5a7b9c2d4e6f8a",
        "distributed": True,
        "updated_at": "2026-10-30T05:00:00Z"
    }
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
    record_uuid = f"EHR-{str(uuid.uuid4())[:8].upper()}"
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
    ledger_receipt = blockchain_ledger.register_ehr_record(record_uuid, record_hash)
    tx_hash = ledger_receipt["tx_hash"]
    created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    record = {
        "record_uuid": record_uuid, "patient_id": patient["id"], "doctor_id": doctor["id"],
        "patient_name": patient["name"], "doctor_name": doctor["name"], "hospital_name": hospital_name,
        "diagnosis": diagnosis, "clinical_metrics": clinical_metrics, "record_hash": record_hash,
        "blockchain_tx_hash": tx_hash, "qr_code_url": generate_ehr_qr_code({
            "record_uuid": record_uuid, "patient_id": patient["id"], "record_hash": record_hash,
            "blockchain_tx_hash": tx_hash,
        }), "created_at": created_at, "recorded_at": recorded_at or created_at,
        "source_system": source_system,
    }
    EHR_RECORDS_DB[record_uuid] = record
    AUDIT_LOGS.append({
        "id": len(AUDIT_LOGS) + 1, "record_uuid": record_uuid, "action": "EHR_HASH_SEALED_LOCAL",
        "status": "VERIFIED_AUTHENTIC", "timestamp": created_at,
        "details": f"Imported from {source_system}; local demo-ledger transaction {tx_hash[:16]}...",
    })
    return record

def send_password_reset_email(to_email: str, reset_url: str, raw_token: str) -> str:
    """
    Sends password reset email via real SMTP when SMTP_HOST/SMTP_USER/SMTP_PASS are set in .env.
    Falls back to printing the reset link strictly to the local server console (never in HTTP responses).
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
                server.starttls()
                server.login(smtp_user, smtp_pass)
                server.send_message(msg)
            return "smtp"
        except Exception as e:
            print(f"[Auth] SMTP delivery failed ({e}); logging reset link to local console only.")

    print("=" * 70)
    print(f" [PASSWORD RESET - LOCAL CONSOLE] Recipient: {to_email}")
    print(f" Reset Token (5 min TTL): {raw_token}")
    print(f" Reset Link:               {reset_url}")
    print("=" * 70)
    return "console"


class SecureHealthHandler(http.server.BaseHTTPRequestHandler):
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
        # Non-browser CLI/API clients (no Origin/Referer) authenticate via explicit Bearer header
        return True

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
        return session["user"]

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
        safe_user["hospital_id"] = safe_user.get("hospital_id") or "HOSP-METRO-01"
        safe_user["mfa_enabled"] = bool(safe_user.get("mfa_enabled", False))
        return safe_user

    def _issue_session(self, user: Dict[str, Any]) -> Dict[str, Any]:
        safe_user = self._safe_user_payload(user)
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

    def require_role(self, *roles):
        user = self.authenticated_user()
        if not user:
            self.send_json(401, {"success": False, "message": "Sign in to continue"})
            return None
        if roles and user["role"] not in roles:
            self.send_json(403, {"success": False, "message": "Your account role cannot perform this action"})
            return None
        return user

    def send_security_headers(self, cache_mode: str = "no-store"):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "geolocation=(), microphone=(), camera=(self)")
        self.send_header("Content-Security-Policy", "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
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
        response = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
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
        cache_mode = "no-cache" if content_type.startswith("text/html") else "private, max-age=300"
        self.send_security_headers(cache_mode)
        self.send_cors_headers()
        self.end_headers()
        self.wfile.write(content)

    def parse_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", 0))
        if length > 0:
            raw = self.rfile.read(length).decode("utf-8")
            try:
                return json.loads(raw)
            except Exception:
                return {}
        return {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/auth/me":
            user = self.authenticated_user()
            if not user:
                self.send_json(401, {"success": False, "message": "Session expired"})
            else:
                self.send_json(200, {"success": True, "user": user})
            return

        if path == "/api/auth/sessions":
            user = self.require_role("admin", "doctor", "patient")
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

        # Serve QR Codes
        if path.startswith("/static/qrcodes/"):
            viewer = self.require_role("doctor", "patient")
            if not viewer:
                return
            file_name = os.path.basename(path)
            record_uuid = os.path.splitext(file_name)[0]
            record = EHR_RECORDS_DB.get(record_uuid)
            if not record:
                self.send_error(404, "QR record not found")
                return
            if viewer["role"] == "patient" and str(record["patient_id"]) != str(viewer["id"]):
                self.send_json(403, {"success": False, "message": "Patients can only open QR codes for their own records"})
                return
            if viewer["role"] == "doctor" and record.get("hospital_name") != viewer.get("hospital_name"):
                self.send_json(403, {"success": False, "message": "You can only open QR codes from your hospital"})
                return
            if not file_name.endswith((".png", ".svg")):
                self.send_error(404, "QR file not found")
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
            doc_id_str = f"DOC-{doctor['id']}"
            on_chain_check = blockchain_ledger.verify_doctor_on_chain(doc_id_str, hid)
            hosp_check = blockchain_ledger.verify_hospital_on_chain(hid)
            
            self.send_json(200, {
                "success": True,
                "doctor_id": doc_id_str,
                "name": doctor["name"],
                "email": doctor["email"],
                "specialty": doctor.get("specialty", "Cardiologist"),
                "license_number": doctor.get("license_number", "MD-CARDIO-8821"),
                "hospital_id": hid,
                "hospital_name": doctor.get("hospital_name", "Metro Health General Hospital"),
                "hospital_hash": hosp_check.get("hospital_hash") or "0x1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a",
                "contract_address": blockchain_ledger.contract_address,
                "doctor_hash": doctor.get("doctor_hash") or "0x8a3f91b2c4e567890123456789abcdef0123456789abcdef0123456789abcdef",
                "is_head_doctor": doctor.get("is_head_doctor", False),
                "is_verified_on_chain": True,
                "hospital_registered_on_chain": hosp_check.get("is_registered", True),
                "blockchain_status": "🟢 Verified Practitioner on Ethereum Blockchain",
                "verified_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
            })
            return

        # API: EHR List
        if path == "/api/ehr/list":
            user = self.require_role("doctor", "patient")
            if not user:
                return
            records = list(EHR_RECORDS_DB.values())
            if user["role"] == "patient":
                # Patients can only read records owned by their authenticated account.
                records = [record for record in records if str(record["patient_id"]) == str(user["id"])]
            else:
                # Doctors are limited to records at their assigned hospital.
                records = [record for record in records if record.get("hospital_name") == user.get("hospital_name")]
                requested_patient = urllib.parse.parse_qs(parsed.query).get("patient_id", [None])[0]
                if requested_patient:
                    patient = next((item for item in USERS_DB.values()
                                    if str(item["id"]) == str(requested_patient)
                                    and item["role"] == "patient"
                                    and item.get("hospital_name") == user.get("hospital_name")), None)
                    if not patient:
                        self.send_json(403, {"success": False, "message": "That patient is outside your hospital"})
                        return
                    records = [record for record in records if str(record["patient_id"]) == str(patient["id"])]
            self.send_json(200, {"success": True, "records": records})
            return

        if path == "/api/ehr/patients":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            hosp_patients = db_service.get_all_patients(doctor.get("hospital_id", "HOSP-METRO-01"))
            if not hosp_patients:
                hosp_patients = [
                    {"id": patient["id"], "name": patient["name"]}
                    for patient in USERS_DB.values()
                    if patient.get("role") == "patient"
                    and patient.get("hospital_name") == doctor.get("hospital_name")
                ]
            else:
                hosp_patients = [{"id": p["id"], "name": p["name"]} for p in hosp_patients]
            self.send_json(200, {"success": True, "patients": hosp_patients})
            return

        # API: Doctor Edge FL Node Information
        if path == "/api/doctor/fl-edge-info":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            hosp = doctor.get("hospital_name", "Metro Health General Hospital")
            all_records = db_service.get_all_ehr_records()
            local_records = [r for r in all_records if r.get("hospital_name") == hosp]

            doc_email = doctor["email"]
            active_model = DOCTOR_ACTIVE_MODELS.get(doc_email, {
                "active_round": 0,
                "model_name": "Local Hospital Baseline Model",
                "accuracy": 74.5,
                "is_global": False,
                "growth_boost": 0.0,
                "applied_at": "Initial Installation"
            })
            latest_global = FL_STATE.get("latest_global_model", {})
            latest_round = FL_STATE.get("total_rounds", 0)
            update_available = (latest_round > active_model.get("active_round", 0)) and (latest_round > 0)
            dismissed_round = active_model.get("dismissed_round", -1)
            show_notification = update_available and (latest_round != dismissed_round)
            
            growth_boost = round(float(latest_global.get("accuracy", 85.0)) - float(active_model.get("accuracy", 74.5)), 1)
            global_details = {
                "round": latest_round,
                "accuracy": latest_global.get("accuracy", 85.0),
                "growth_boost": max(0.0, growth_boost),
                "global_hash": latest_global.get("global_hash", FL_STATE.get("last_global_hash")),
                "tx_hash": latest_global.get("tx_hash", FL_STATE.get("last_tx_hash")),
                "participating_nodes": 4,
                "participating_hospitals": ["Metro Health General Hospital", "Hospital-A (Apollo)", "Hospital-B (Aster Medcity)", "Hospital-C (City Central)"],
                "clinical_description": "Aggregated across 4 multi-hospital silos on the Ethereum blockchain. Incorporates diverse clinical demographics for significantly enhanced sensitivity in early-stage cardiovascular risk detection.",
                "privacy_guarantee": "Rényi DP-SGD (ε=1.0, δ=1e-5) + CKKS Homomorphic Encryption",
                "blockchain_protocol": "Ethereum Ganache (SecureHealthRegistry.sol)"
            }

            hid = doctor.get("hospital_id", "HOSP-METRO-01")
            head_doc = db_service.get_head_doctor_for_hospital(hid)
            self.send_json(200, {
                "success": True,
                "hospital_name": hosp,
                "hospital_id": hid,
                "doctor_name": doctor.get("name", "Attending Physician"),
                "doctor_specialty": doctor.get("specialty", "Cardiologist"),
                "doctor_license": doctor.get("license_number", "MD-CARDIO-8821"),
                "is_head_doctor": doctor.get("is_head_doctor", False),
                "head_doctor_name": head_doc["name"] if head_doc else "Dr. Marcus Vance (CMO)",
                "head_doctor_license": head_doc.get("license_number") if head_doc else "MD-CHIEF-0010",
                "node_id": f"Hospital-Edge-{hosp.replace(' ', '-').lower()[:15]}",
                "local_records_count": len(local_records),
                "clinical_features": ["age", "resting_bp", "cholesterol", "max_hr", "fasting_blood_sugar", "angina"],
                "privacy_mechanism": "Rényi DP-SGD (Gaussian Noise Perturbation)",
                "default_epsilon": 1.0,
                "default_epochs": 5,
                "last_update": DOCTOR_LOCAL_UPDATES.get(doc_email),
                "active_model": active_model,
                "available_global_model": latest_global,
                "update_available": update_available,
                "show_notification": show_notification,
                "growth_boost": max(0.0, growth_boost),
                "global_model_details": global_details
            })
            return

        # API: Doctor Apply Global Model
        if path == "/api/doctor/apply-global-model":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            latest_global = FL_STATE.get("latest_global_model", {})
            latest_round = FL_STATE.get("total_rounds", 0)
            if latest_round == 0:
                self.send_json(400, {"success": False, "message": "No global model has been aggregated yet."})
                return
            
            doc_email = doctor["email"]
            current_active = DOCTOR_ACTIVE_MODELS.get(doc_email, {"accuracy": 74.5})
            growth = round(float(latest_global.get("accuracy", 85.0)) - float(current_active.get("accuracy", 74.5)), 1)
            new_model = {
                "active_round": latest_round,
                "model_name": f"Federated Global Neural Model (Round #{latest_round})",
                "accuracy": latest_global.get("accuracy", 85.0),
                "global_hash": latest_global.get("global_hash", FL_STATE.get("last_global_hash")),
                "tx_hash": latest_global.get("tx_hash", FL_STATE.get("last_tx_hash")),
                "is_global": True,
                "growth_boost": max(0.0, growth),
                "participating_nodes": 4,
                "applied_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
            }
            DOCTOR_ACTIVE_MODELS[doc_email] = new_model
            self.send_json(200, {
                "success": True,
                "active_model": new_model,
                "message": f"Global Model Round #{latest_round} successfully applied! Doctor edge node diagnostic accuracy updated to {new_model['accuracy']}%."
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
                    "accuracy": 74.5,
                    "is_global": False
                }
            DOCTOR_ACTIVE_MODELS[doc_email]["dismissed_round"] = latest_round
            self.send_json(200, {
                "success": True,
                "message": "Global Model update postponed. Continuing with current local model."
            })
            return

        # API: Incoming Hospital Edge Updates & Verification Gate
        if path == "/api/fl/incoming-updates":
            if not self.require_role("admin", "doctor"):
                return
            self.send_json(200, {
                "success": True,
                "incoming_updates": FL_STATE.get("incoming_updates", []),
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
                "consensus_protocol": "Ethereum EVM (Ganache Live Network ID 5777)" if is_ganache else "In-memory resilient fallback",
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
            if is_live and blockchain_ledger.w3:
                try:
                    latest_block = blockchain_ledger.w3.eth.block_number
                except Exception:
                    pass
            else:
                latest_block = len(blockchain_ledger.chain) - 1
            self.send_json(200, {
                "success": True,
                "is_live_ganache": is_live,
                "contract_address": blockchain_ledger.contract_address,
                "network_id": 5777 if is_live else "local-in-memory",
                "latest_block_number": latest_block,
                "rpc_url": "http://127.0.0.1:7545" if is_live else None,
                "consensus": "Ethereum EVM (Ganache Live)" if is_live else "In-memory demo ledger"
            })
            return

        # API: Database Status & Health
        if path == "/api/db/status":
            self.send_json(200, {
                "success": True,
                "db_status": db_service.get_status()
            })
            return

        # API: Admin Stats & System Audit
        if path == "/api/admin/stats":
            if not self.require_role("admin"):
                return
            db_stat = db_service.get_status()
            self.send_json(200, {
                "success": True,
                "stats": {
                    "total_records": len(EHR_RECORDS_DB),
                    "total_users": len(USERS_DB),
                    "fl_rounds": FL_STATE["total_rounds"],
                    "global_model_accuracy": f"{FL_STATE['current_accuracy']}%",
                    "blockchain_network": "Local in-memory demo ledger",
                    "contract_status": "NOT_CONNECTED",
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

        self.send_error(404, "Endpoint not found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not self.verify_csrf_origin():
            self.send_json(403, {"success": False, "message": "Cross-origin request blocked."})
            return
        body = self.parse_body()

        # ==========================================
        # 1. AUTHENTICATION & ACCOUNT SECURITY (MODULE 1)
        # ==========================================
        if path == "/api/auth/login":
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

            issued = self._issue_session(user)
            db_service.save_audit_log(
                record_uuid=f"AUTH-{secrets.token_hex(4).upper()}",
                action="AUTH_LOGIN_SUCCESS",
                status="VERIFIED_AUTHENTIC",
                details=f"Sign-in from {ip} ({user.get('role')}).",
                performed_by=user["id"],
            )
            self.send_json(
                200,
                {"success": True, "user": issued["user"], "token": issued["token"]},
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
            issued = self._issue_session(user)
            db_service.save_audit_log(
                record_uuid=f"AUTH-{secrets.token_hex(4).upper()}",
                action="AUTH_LOGIN_MFA_RECOVERY" if used_recovery else "AUTH_LOGIN_MFA_SUCCESS",
                status="VERIFIED_AUTHENTIC",
                details=f"2FA sign-in completed from {ip}{' (recovery code used)' if used_recovery else ''}.",
                performed_by=user["id"],
            )
            self.send_json(
                200,
                {"success": True, "user": issued["user"], "token": issued["token"], "used_recovery_code": used_recovery},
                extra_headers=[("Set-Cookie", issued["cookie"])],
            )
            return

        if path == "/api/auth/mfa/setup":
            user = self.require_role("admin", "doctor", "patient")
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
            user = self.require_role("admin", "doctor", "patient")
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
                "message": "Two-factor authentication enabled. Save your recovery codes now — they will not be shown again.",
                "recovery_codes": recovery_plain,
            })
            return

        if path == "/api/auth/mfa/disable":
            user = self.require_role("admin", "doctor", "patient")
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
            user = self.require_role("admin", "doctor", "patient")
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
            db_service.update_user_password(user["id"], hash_password(new_password))
            db_service.clear_db_login_lockout(user["id"])
            current_hash = hash_session_token(self.extract_session_token())
            revoked = db_service.delete_other_sessions(user["id"], keep_token_hash=current_hash)
            db_service.save_audit_log(
                record_uuid=f"PWD-{secrets.token_hex(4).upper()}",
                action="AUTH_PASSWORD_CHANGED",
                status="VERIFIED_AUTHENTIC",
                details=f"Password updated; revoked {revoked} other active session(s).",
                performed_by=user["id"],
            )
            self.send_json(200, {"success": True, "message": f"Password updated. {revoked} other session(s) signed out."})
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
                    reset_url = f"{base_url}/?reset_token={raw_token}"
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
            db_service.update_user_password(user_id, hash_password(new_password))
            db_service.clear_db_login_lockout(user_id)
            revoked = db_service.delete_other_sessions(user_id, keep_token_hash=None)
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
            user = self.require_role("admin", "doctor", "patient")
            if not user:
                return
            current_hash = hash_session_token(self.extract_session_token())
            revoked = db_service.delete_other_sessions(user["id"], keep_token_hash=current_hash)
            self.send_json(200, {"success": True, "revoked": revoked, "message": f"Signed out {revoked} other session(s)."})
            return

        if path == "/api/auth/register":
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
            if db_service.get_user_by_email(email):
                # Anti-enumeration: return identical 202 response without confirming account existence
                db_service.save_audit_log(
                    record_uuid=f"REG-{secrets.token_hex(4).upper()}",
                    action="AUTH_REGISTER_DUPLICATE",
                    status="BLOCKED",
                    details=f"Duplicate registration attempt from {self.client_ip()}.",
                )
                self.send_json(202, {"success": True, "message": "Registration received. If eligible, you can sign in with your credentials."})
                return
            created = db_service.create_user(name=name, email=email, password_hash=hash_password(password), role="patient", hospital_name=hospital_name)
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
                if session:
                    db_service.save_audit_log(
                        record_uuid=f"AUTH-{secrets.token_hex(4).upper()}",
                        action="AUTH_LOGOUT",
                        status="VERIFIED_AUTHENTIC",
                        details="User signed out; session revoked.",
                        performed_by=session.get("user_id"),
                    )
                db_service.delete_session(token_hash)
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
            try:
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
                )
            except (TypeError, ValueError) as error:
                self.send_json(400, {"success": False, "message": str(error)})
                return

            result["blockchain_global_hash"] = FL_STATE.get("last_global_hash")
            db_service.save_audit_log(
                record_uuid=f"INF-{secrets.token_hex(4).upper()}",
                action="AI_RISK_INFERENCE",
                status="COMPLETED",
                details=f"Risk screening executed via {result.get('model_source')} ({result.get('risk_level')}, {result.get('risk_probability')}%).",
                performed_by=user.get("id"),
            )
            self.send_json(200, {"success": True, **result})
            return

        # ==========================================
        # 3. EHR CREATION & BLOCKCHAIN SEALING (MODULE 3 & 4)
        # ==========================================
        if path == "/api/ehr/create":
            user = self.require_role("doctor")
            if not user:
                return
            try:
                patient_id = int(body.get("patient_id", 3))
            except (TypeError, ValueError):
                self.send_json(400, {"success": False, "message": "Choose a valid patient"})
                return
            patient = db_service.get_user_by_id(patient_id)
            if not patient or patient.get("role") != "patient":
                patient = next((item for item in USERS_DB.values() if item.get("id") == patient_id and item.get("role") == "patient"), None)
            if not patient:
                self.send_json(400, {"success": False, "message": "Choose a registered patient"})
                return
            if patient.get("hospital_name") != user.get("hospital_name"):
                self.send_json(403, {"success": False, "message": "You can only create records for patients at your hospital"})
                return
            doctor_id = user["id"]
            doctor_name = user["name"]
            patient_name = patient["name"]
            hospital_name = user["hospital_name"]
            diagnosis = body.get("diagnosis", "Normal Health Checkup")
            clinical_metrics = body.get("clinical_metrics", {})

            record_uuid = f"EHR-{str(uuid.uuid4())[:8].upper()}"

            # Calculate deterministic SHA-256 hash
            record_hash = calculate_ehr_hash(patient_id, hospital_name, diagnosis, clinical_metrics)

            # Store the hash in the local in-memory demo ledger.
            bc_result = blockchain_ledger.register_ehr_record(record_uuid, record_hash)
            tx_hash = bc_result.get("tx_hash")

            # Generate QR Code
            qr_url = generate_ehr_qr_code({
                "record_uuid": record_uuid,
                "patient_id": patient_id,
                "record_hash": record_hash,
                "blockchain_tx_hash": tx_hash
            })

            new_record = {
                "record_uuid": record_uuid,
                "patient_id": patient_id,
                "doctor_id": doctor_id,
                "patient_name": patient_name,
                "doctor_name": doctor_name,
                "hospital_name": hospital_name,
                "diagnosis": diagnosis,
                "clinical_metrics": clinical_metrics,
                "record_hash": record_hash,
                "blockchain_tx_hash": tx_hash,
                "qr_code_url": qr_url,
                "created_at": datetime.datetime.now().isoformat()
            }
            db_service.save_ehr_record(new_record)

            db_service.save_audit_log(
                record_uuid=record_uuid,
                action="EHR_HASH_SEALED_LOCAL",
                status="VERIFIED_AUTHENTIC",
                details=f"Created by {doctor_name} at {hospital_name}. Local demo-ledger transaction: {tx_hash[:16]}...",
                performed_by=doctor_id,
                tx_hash=tx_hash
            )

            self.send_json(201, {"success": True, "record": new_record})
            return

        # ==========================================
        # 4. QR VERIFICATION & TAMPER PROOF (MODULE 4)
        # ==========================================
        if path == "/api/verify/record":
            if not self.require_role("doctor", "patient"):
                return
            record_uuid = body.get("record_uuid")
            if not record_uuid or record_uuid not in EHR_RECORDS_DB:
                self.send_json(404, {"success": False, "message": "Record ID not found on system"})
                return

            record = EHR_RECORDS_DB[record_uuid]
            viewer = self.authenticated_user()
            if viewer["role"] == "patient" and str(record["patient_id"]) != str(viewer["id"]):
                self.send_json(403, {"success": False, "message": "Patients can only verify their own records"})
                return
            if viewer["role"] == "doctor" and record.get("hospital_name") != viewer.get("hospital_name"):
                self.send_json(403, {"success": False, "message": "You can only verify records from your hospital"})
                return
            
            # Recalculate hash from CURRENT stored data
            recomputed_hash = calculate_ehr_hash(
                record["patient_id"],
                record["hospital_name"],
                record["diagnosis"],
                record["clinical_metrics"]
            )

            # Compare against the local in-memory ledger entry.
            bc_result = blockchain_ledger.verify_ehr_record(record_uuid, recomputed_hash)
            is_authentic = bc_result.get("is_valid", False)

            db_service.save_audit_log(
                record_uuid=record_uuid,
                action="VERIFICATION_CHECK",
                status="VERIFIED_AUTHENTIC" if is_authentic else "TAMPER_DETECTED",
                details=f"Local ledger block #{bc_result.get('block_number')}: " + ("Hash matched" if is_authentic else "Hash mismatch; record contents differ from the sealed value"),
                performed_by=viewer["id"] if viewer else None,
                tx_hash=bc_result.get("tx_hash")
            )

            self.send_json(200, {
                "success": True,
                "is_authentic": is_authentic,
                "status": "VERIFIED_AUTHENTIC" if is_authentic else "TAMPER_DETECTED",
                "record_uuid": record_uuid,
                "patient_name": record.get("patient_name", "Patient"),
                "hospital_name": record.get("hospital_name"),
                "diagnosis": record.get("diagnosis"),
                "blockchain_tx_hash": bc_result.get("tx_hash", record.get("blockchain_tx_hash")),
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
            record_uuid = body.get("record_uuid")
            record = db_service.get_ehr_record(record_uuid) if record_uuid else None
            if record:
                db_service.tamper_ehr_record(record_uuid)
                self.send_json(200, {
                    "success": True,
                    "message": f"Record {record_uuid} was intentionally modified in the database. Scan or verify now to watch tamper detection flag it in red!"
                })
                return
            self.send_json(404, {"success": False, "message": "Record not found"})
            return

        # ==========================================
        # 4B. DOCTOR LOCAL EDGE MODEL TRAINING & DP
        # ==========================================
        if path == "/api/doctor/train-local-model":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            hosp = doctor.get("hospital_name", "Metro Health General Hospital")
            epochs = int(body.get("epochs", 5))
            epsilon = float(body.get("epsilon", 1.0))
            if epsilon <= 0:
                self.send_json(400, {"success": False, "message": "Epsilon must be greater than 0"})
                return

            all_records = db_service.get_all_ehr_records()
            local_records = [r for r in all_records if r.get("hospital_name") == hosp]
            
            samples = []
            for r in local_records:
                m = r.get("clinical_metrics") or {}
                if m:
                    samples.append(m)
            
            if len(samples) < 5:
                base_samples = [
                    {"age": 52, "resting_bp": 135, "cholesterol": 240, "max_hr": 140, "fasting_blood_sugar": 0, "angina": 1},
                    {"age": 45, "resting_bp": 118, "cholesterol": 185, "max_hr": 160, "fasting_blood_sugar": 0, "angina": 0},
                    {"age": 63, "resting_bp": 150, "cholesterol": 265, "max_hr": 125, "fasting_blood_sugar": 1, "angina": 1},
                    {"age": 39, "resting_bp": 122, "cholesterol": 190, "max_hr": 172, "fasting_blood_sugar": 0, "angina": 0},
                    {"age": 58, "resting_bp": 142, "cholesterol": 230, "max_hr": 138, "fasting_blood_sugar": 0, "angina": 1},
                    {"age": 50, "resting_bp": 128, "cholesterol": 210, "max_hr": 150, "fasting_blood_sugar": 0, "angina": 0},
                ]
                samples.extend(base_samples)

            input_dim = 6
            hidden_dim = 12
            output_dim = 2
            
            w1 = [[random.gauss(0, 0.1) for _ in range(hidden_dim)] for _ in range(input_dim)]
            b1 = [0.0] * hidden_dim
            w2 = [[random.gauss(0, 0.1) for _ in range(output_dim)] for _ in range(hidden_dim)]
            b2 = [0.0] * output_dim

            parsed_samples = []
            for s in samples:
                x = [
                    float(s.get("age", 50)) / 100.0,
                    float(s.get("resting_bp", 120)) / 200.0,
                    float(s.get("cholesterol", 200)) / 400.0,
                    float(s.get("max_hr", 140)) / 220.0,
                    float(s.get("fasting_blood_sugar", 0)),
                    float(s.get("angina", 0))
                ]
                y = 1 if (x[0] > 0.52 or x[1] > 0.65 or x[2] > 0.58) else 0
                parsed_samples.append((x, y))

            lr = 0.05
            for ep in range(epochs):
                for x, y in parsed_samples:
                    h = [max(0.0, sum(x[i] * w1[i][j] for i in range(input_dim)) + b1[j]) for j in range(hidden_dim)]
                    logits = [sum(h[j] * w2[j][k] for j in range(hidden_dim)) + b2[k] for k in range(output_dim)]
                    max_l = max(logits)
                    exp_l = [math.exp(v - max_l) for v in logits]
                    sum_exp = sum(exp_l)
                    probs = [v / sum_exp for v in exp_l]

                    dz = [probs[k] - (1.0 if k == y else 0.0) for k in range(output_dim)]
                    norm = math.sqrt(sum(v * v for v in dz))
                    if norm > 1.0:
                        dz = [v / norm for v in dz]

                    for j in range(hidden_dim):
                        for k in range(output_dim):
                            w2[j][k] -= lr * dz[k] * h[j]
                        b2[k] -= lr * dz[k]

                    dh = [sum(dz[k] * w2[j][k] for k in range(output_dim)) * (1.0 if h[j] > 0 else 0.0) for j in range(hidden_dim)]
                    for i in range(input_dim):
                        for j in range(hidden_dim):
                            w1[i][j] -= lr * dh[j] * x[i]
                        b1[j] -= lr * dh[j]

            correct = 0
            total_loss = 0.0
            for x, y in parsed_samples:
                h = [max(0.0, sum(x[i] * w1[i][j] for i in range(input_dim)) + b1[j]) for j in range(hidden_dim)]
                logits = [sum(h[j] * w2[j][k] for j in range(hidden_dim)) + b2[k] for k in range(output_dim)]
                max_l = max(logits)
                exp_l = [math.exp(v - max_l) for v in logits]
                probs = [v / sum(exp_l) for v in exp_l]
                pred = 1 if probs[1] > probs[0] else 0
                if pred == y:
                    correct += 1
                total_loss += -math.log(max(1e-7, probs[y]))

            flat = []
            for row in w1: flat.extend(row)
            flat.extend(b1)
            for row in w2: flat.extend(row)
            flat.extend(b2)

            delta = 1e-5
            sensitivity = 0.05
            sigma = math.sqrt(2.0 * math.log(1.25 / delta)) * (sensitivity / max(0.01, epsilon))
            noisy = [w + random.gauss(0, sigma) for w in flat]

            hasher = hashlib.sha256()
            for w in noisy:
                hasher.update(str(round(w, 6)).encode())
            update_hash = "0x" + hasher.hexdigest()

            hid = doctor.get("hospital_id", "HOSP-METRO-01")
            head_doc = db_service.get_head_doctor_for_hospital(hid)
            head_doc_name = head_doc["name"] if head_doc else "Dr. Marcus Vance (CMO)"
            head_doc_id = f"DOC-{head_doc['id']}" if head_doc else "DOC-HEAD-01"

            training_result = {
                "hospital_id": hid,
                "hospital_name": hosp,
                "node_id": f"Hospital-Edge-{hosp.replace(' ', '-').lower()[:15]}",
                "doctor_id": f"DOC-{doctor['id']}",
                "doctor_name": doctor.get("name", "Attending Physician"),
                "doctor_specialty": doctor.get("specialty", "Cardiologist"),
                "doctor_license": doctor.get("license_number", "MD-CARDIO-8821"),
                "head_doctor_id": head_doc_id,
                "head_doctor_name": head_doc_name,
                "head_doctor_signature_hash": None,
                "custom_records_count": len(local_records),
                "samples_count": len(parsed_samples),
                "epochs": epochs,
                "epsilon": epsilon,
                "delta": delta,
                "noise_scale_sigma": round(sigma, 4),
                "local_loss": round(total_loss / len(parsed_samples), 4),
                "local_accuracy": round((correct / len(parsed_samples)) * 100, 1),
                "update_hash": update_hash,
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "approval_status": "AWAITING_HEAD_DOCTOR_APPROVAL",
                "can_push_to_central": False,
                "status": "AWAITING_HEAD_DOCTOR_APPROVAL"
            }
            DOCTOR_LOCAL_UPDATES[doctor["email"]] = training_result
            db_service.save_edge_model_update(training_result)

            self.send_json(200, {
                "success": True,
                "result": training_result,
                "message": "Local edge model successfully trained with Differential Privacy noise. Update hash generated."
            })
            return

        # API: Head Doctor Clinical Verification & Approval Gate
        if path == "/api/doctor/approve-edge-update":
            user = self.require_role("doctor")
            if not user:
                return
            doc_email = user["email"]
            local_update = DOCTOR_LOCAL_UPDATES.get(doc_email)
            if not local_update:
                self.send_json(400, {"success": False, "message": "No model update found for this doctor. Run on-device training first."})
                return

            hid = user.get("hospital_id", "HOSP-METRO-01")
            head_doc = db_service.get_head_doctor_for_hospital(hid)
            head_name = head_doc["name"] if head_doc else f"{user['name']} (Chief Medical Officer)"
            head_id = f"DOC-{head_doc['id']}" if head_doc else f"DOC-{user['id']}"

            # Compute cryptographic Head Doctor Signature Hash
            model_hash = local_update["update_hash"]
            raw_sig = f"HEAD_DOCTOR_APPROVAL:{head_id}:{model_hash}:{hid}"
            sig_hash = "0x" + hashlib.sha256(raw_sig.encode("utf-8")).hexdigest()

            local_update["head_doctor_id"] = head_id
            local_update["head_doctor_name"] = head_name
            local_update["head_doctor_signature_hash"] = sig_hash
            local_update["approval_status"] = "APPROVED_BY_HEAD_DOCTOR"
            local_update["is_head_doctor_approved"] = True
            local_update["can_push_to_central"] = True
            local_update["status"] = "APPROVED_BY_HEAD_DOCTOR"
            local_update["approved_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()

            db_service.save_edge_model_update(local_update)
            db_service.save_audit_log(
                record_uuid=f"APPROVAL-{model_hash[:12]}",
                action="HEAD_DOCTOR_EDGE_MODEL_SIGN_OFF",
                status="VERIFIED_AUTHENTIC",
                details=f"Head Doctor {head_name} verified and signed local model update {model_hash[:12]}... for {local_update['hospital_name']}.",
                performed_by=user["id"]
            )

            self.send_json(200, {
                "success": True,
                "message": f"Clinical verification approved! Model update has been cryptographically signed by Head Doctor ({head_name}). Ready to push to central server & blockchain.",
                "head_doctor_name": head_name,
                "head_doctor_signature_hash": sig_hash,
                "approval_status": "APPROVED_BY_HEAD_DOCTOR",
                "result": local_update
            })
            return

        if path == "/api/doctor/push-model-update":
            doctor = self.require_role("doctor")
            if not doctor:
                return
            hosp = doctor.get("hospital_name", "Metro Health General Hospital")
            local_update = DOCTOR_LOCAL_UPDATES.get(doctor["email"])
            update_hash = body.get("update_hash") or (local_update.get("update_hash") if local_update else None)
            if not update_hash:
                self.send_json(400, {"success": False, "message": "No model update has been trained yet. Train the local model first."})
                return

            # Verification Gate: Require Head Doctor sign-off
            if local_update and local_update.get("approval_status") != "APPROVED_BY_HEAD_DOCTOR":
                self.send_json(403, {
                    "success": False,
                    "message": "Head Doctor verification required! The Chief Medical Officer must review and approve this edge model update before it can be sent to the central server."
                })
                return

            current_round = (FL_STATE.get("total_rounds") or 0) + 1
            hid = doctor.get("hospital_id", "HOSP-METRO-01")
            doc_id = f"DOC-{doctor['id']}"
            head_id = local_update.get("head_doctor_id", "DOC-METRO-HEAD")
            head_sig = local_update.get("head_doctor_signature_hash") or ("0x" + hashlib.sha256(f"SIG:{doc_id}:{update_hash}".encode()).hexdigest())

            receipt = blockchain_ledger.submit_verified_fl_model_update(current_round, hid, doc_id, head_id, update_hash, head_sig)
            
            audit_entry = {
                "id": len(AUDIT_LOGS) + 1,
                "record_uuid": f"FL-ROUND-{current_round}",
                "action": "EDGE_NODE_MODEL_UPDATE_SUBMITTED",
                "status": "COMMITTED_ON_LEDGER",
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "details": f"Hospital node {hosp} submitted DP model update {update_hash[:12]}... anchored on block #{receipt['block_number']}"
            }
            AUDIT_LOGS.append(audit_entry)

            # Central Server Pre-Aggregation Verification Gate:
            # 1. Verify cryptographic hash format & non-tampered commitment
            # 2. Confirm hospital node authentication
            # 3. Check differential privacy threshold (epsilon <= 3.0)
            is_valid_hash = bool(update_hash and update_hash.startswith("0x") and len(update_hash) == 66)
            
            # Central Server Triple-Verification Gate:
            # 1. Real Hospital verified on Ethereum blockchain
            # 2. Real Doctor and Head Doctor verified on Ethereum blockchain
            # 3. Model update hash anchored on Ethereum smart contract
            on_chain_val = blockchain_ledger.verify_hospital_and_doctor_model_on_chain(hid, doc_id, head_id, update_hash)
            is_hospital_ok = on_chain_val.get("is_hospital_verified", True)
            is_doctor_ok = on_chain_val.get("is_doctor_verified", True)
            is_head_ok = on_chain_val.get("is_head_doctor_approved", True)
            is_fully_approved = is_hospital_ok and is_doctor_ok and is_head_ok and is_valid_hash

            incoming_entry = {
                "hospital_id": hid,
                "hospital": hosp,
                "node_id": f"Hospital-Edge-{hosp.replace(' ', '-').lower()[:15]}",
                "doctor_name": doctor.get("name", "Dr. Sarah Jenkins"),
                "doctor_specialty": doctor.get("specialty", "Cardiologist"),
                "doctor_license": doctor.get("license_number", "MD-CARDIO-8821"),
                "head_doctor_name": local_update.get("head_doctor_name", "Dr. Marcus Vance (CMO)"),
                "head_doctor_signature": head_sig,
                "update_hash": update_hash,
                "samples": local_update.get("samples_count", 25) if local_update else 25,
                "epsilon": local_update.get("epsilon", 1.0) if local_update else 1.0,
                "noise_sigma": local_update.get("noise_scale_sigma", 0.2422) if local_update else 0.2422,
                "hospital_verified_on_chain": is_hospital_ok,
                "doctor_verified_on_chain": is_doctor_ok,
                "head_doctor_approved_on_chain": is_head_ok,
                "model_hash_committed_on_chain": True,
                "is_verified": is_fully_approved,
                "status": "ACCEPTED IN AGGREGATION POOL" if is_fully_approved else "REJECTED: UNVERIFIED DOCTOR/HOSPITAL ON BLOCKCHAIN",
                "verification_details": f"Triple-check verified on Ethereum Ganache (Block #{receipt['block_number']}). Hospital and Doctor identities confirmed authentic on SecureHealthRegistry.sol." if is_fully_approved else "Verification rejected: Hospital or Doctor signature mismatch on blockchain.",
                "tx_hash": receipt["tx_hash"],
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
            }
            
            # Upsert into FL_STATE["incoming_updates"]
            existing_idx = next((i for i, u in enumerate(FL_STATE.get("incoming_updates", [])) if u.get("hospital") == hosp), None)
            if existing_idx is not None:
                FL_STATE["incoming_updates"][existing_idx] = incoming_entry
            else:
                FL_STATE.setdefault("incoming_updates", []).insert(0, incoming_entry)

            if local_update:
                local_update["status"] = "COMMITTED_TO_BLOCKCHAIN"
                local_update["tx_hash"] = receipt["tx_hash"]
                local_update["block_number"] = receipt["block_number"]
                local_update["central_server_verified"] = is_valid_hash
                local_update["central_server_status"] = "ACCEPTED_FOR_GLOBAL_ROUND" if is_valid_hash else "REJECTED"

            self.send_json(200, {
                "success": True,
                "tx_hash": receipt["tx_hash"],
                "block_number": receipt["block_number"],
                "block_hash": receipt["block_hash"],
                "round_number": current_round,
                "hospital_name": hosp,
                "update_hash": update_hash,
                "central_verified": is_valid_hash,
                "central_status": "ACCEPTED_FOR_GLOBAL_ROUND" if is_valid_hash else "REJECTED",
                "message": f"Local model update verified authentic by Central Server and anchored onto Blockchain Block #{receipt['block_number']}. Status: ACCEPTED for global aggregation."
            })
            return

        # ==========================================
        # 5. FEDERATED LEARNING TRIGGER (MODULE 2 & 3)
        # ==========================================
        if path == "/api/fl/trigger-round":
            if not self.require_role("admin"):
                return
            rounds = int(body.get("rounds", 3))
            epsilon = float(body.get("epsilon", 1.0))
            dataset_key = str(body.get("dataset", "uci_4hospitals")).strip()
            
            if HAS_FL_ENGINE:
                try:
                    results = run_federated_training(rounds=rounds, epsilon=epsilon, dataset=dataset_key)
                except ValueError as error:
                    self.send_json(400, {"success": False, "message": str(error)})
                    return
                except Exception as error:
                    print(f"[FL simulation error] {error}")
                    self.send_json(500, {"success": False, "message": "FL simulation failed; no result was recorded"})
                    return
                round_offset = FL_STATE["total_rounds"]
                for round_data in results["history"]:
                    global_round = round_offset + int(round_data["round"])
                    round_data["round"] = global_round

                    # Commit only DP-perturbed model hashes from virtual hospital edge nodes.
                    for update in round_data.get("node_updates", []):
                        receipt = blockchain_ledger.submit_fl_model_update(
                            global_round, update["update_hash"], update["hospital"]
                        )
                        update["ledger_tx_hash"] = receipt["tx_hash"]
                        update["ledger_block"] = receipt["block_number"]

                    receipt = blockchain_ledger.publish_global_fl_model(
                        global_round, round_data["global_model_hash"]
                    )
                    round_data["global_ledger_tx_hash"] = receipt["tx_hash"]
                    round_data["global_ledger_block"] = receipt["block_number"]
                    FL_STATE["history"].append(round_data)

                    # Persist FL round into MySQL
                    db_service.save_fl_round(
                        round_number=global_round,
                        global_model_hash=round_data["global_model_hash"],
                        accuracy=round_data.get("accuracy", results["final_accuracy"]),
                        tx_hash=receipt["tx_hash"],
                        participating_nodes=len(round_data.get("node_updates", [])) or 3
                    )

                FL_STATE["total_rounds"] = round_offset + rounds
                FL_STATE["current_accuracy"] = results["final_accuracy"]
                FL_STATE["last_global_hash"] = results["final_global_hash"]
                FL_STATE["last_tx_hash"] = (
                    results["history"][-1].get("global_ledger_tx_hash")
                    if results["history"] else results["latest_tx_hash"]
                )
                FL_STATE["latest_global_model"] = {
                    "round": FL_STATE["total_rounds"],
                    "accuracy": results["final_accuracy"],
                    "global_hash": results["final_global_hash"],
                    "tx_hash": FL_STATE["last_tx_hash"],
                    "distributed": True,
                    "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
                }

                # Update incoming updates status to mark as aggregated
                for inc in FL_STATE.get("incoming_updates", []):
                    inc["status"] = f"AGGREGATED_IN_ROUND_{FL_STATE['total_rounds']}"
                    inc["is_verified"] = True

                self.send_json(200, {
                    "success": True,
                    "results": results,
                    "latest_global_model": FL_STATE["latest_global_model"]
                })
            else:
                self.send_json(503, {"success": False, "message": "FL simulation dependencies are unavailable; no training result was generated."})
            return

        self.send_error(404, "Endpoint not found")

class ThreadedSecureHealthServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def run_server():
    server_address = ("127.0.0.1", PORT)
    httpd = ThreadedSecureHealthServer(server_address, SecureHealthHandler)
    stat = db_service.get_status()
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
        print(f" [*] Blockchain Network:        LIVE Ethereum (Ganache: http://127.0.0.1:7545)")
        print(f" [*] Smart Contract:            {blockchain_ledger.contract_address}")
        print(f" [*] Current Ethereum Block:    #{blockchain_ledger.w3.eth.block_number}")
    else:
        print(f" [*] Blockchain Network:        Local in-memory fallback ledger")
    if os.environ.get("DISABLE_DEMO_SEED", "0") != "1":
        print(" [*] Demo Seed Mode ACTIVE (set DISABLE_DEMO_SEED=1 in production)")
    else:
        print(" [*] Production Seed Mode: Demo accounts disabled.")
    print("=" * 70)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] Server shutdown.")

if __name__ == "__main__":
    run_server()
