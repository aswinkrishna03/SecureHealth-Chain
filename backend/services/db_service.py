"""
SecureHealth Chain - MySQL Database Service
Dual-Mode Database Architecture:
- Primary: Real-time MySQL persistence (hospitals, users, ehr_records, edge_model_updates, fl_rounds, audit_logs)
- Resilient Fallback: In-memory store when MySQL is offline / unreachable
Supports Multi-Hospital and Multi-Doctor hierarchical verification architecture.
"""

import os
import json
import datetime
import hashlib
import hmac
import re
import secrets
from contextlib import closing
from typing import Dict, Any, List, Optional

# Load .env file if present
def load_env_file():
    candidates = [
        os.path.join(os.path.dirname(__file__), "..", ".env"),
        os.path.join(os.path.dirname(__file__), "..", "..", ".env"),
        os.path.abspath(".env")
    ]
    for env_path in candidates:
        if os.path.isfile(env_path):
            try:
                with open(env_path, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            k, v = line.split("=", 1)
                            k, v = k.strip(), v.strip().strip("'\"")
                            if k not in os.environ:
                                os.environ[k] = v
                break
            except Exception:
                pass

load_env_file()

from .site_scope import Site, StoreUnavailable, ScopeDenied
from .runtime_infra import session_idle_tracker
from . import site_enrollment

# Password hashing utilities
def hash_password(password: str, salt: bytes = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310000)
    return f"{salt.hex()}${digest.hex()}"

def verify_password(password: str, stored: str) -> bool:
    if not stored or not password:
        return False
    try:
        if "$" in stored:
            parts = stored.split("$")
            if len(parts) == 2:
                salt_hex, digest_hex = parts
                candidate = hash_password(password, bytes.fromhex(salt_hex)).split("$", 1)[1]
                return hmac.compare_digest(candidate, digest_hex)
            elif len(parts) == 4 and parts[0] == "pbkdf2:sha256":
                salt_str = parts[2]
                digest_hex = parts[3]
                calc = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_str.encode("utf-8"), int(parts[1]))
                return hmac.compare_digest(calc.hex(), digest_hex)
        return False
    except Exception:
        return False

# Database Driver selection (PyMySQL or mysql-connector-python)
DB_DRIVER = None
try:
    import pymysql
    import pymysql.cursors
    DB_DRIVER = "pymysql"
except ImportError:
    try:
        import mysql.connector
        DB_DRIVER = "mysql.connector"
    except ImportError:
        DB_DRIVER = None

def compute_hospital_hash(hospital_id: str, hospital_name: str, node_id: str) -> str:
    raw = f"HOSPITAL:{hospital_id}:{hospital_name}:{node_id}"
    return "0x" + hashlib.sha256(raw.encode("utf-8")).hexdigest()

def compute_doctor_hash(doctor_id: str, hospital_id: str, license_number: str, specialty: str) -> str:
    raw = f"DOCTOR:{doctor_id}:{hospital_id}:{license_number}:{specialty}"
    return "0x" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


# Canonical on-chain doctor IDs independent of MySQL AUTO_INCREMENT ids
_CANONICAL_DOCTOR_IDS = {
    ("HOSP-METRO-01", "MD-CARDIO-8821"): "DOC-METRO-01",
    ("HOSP-METRO-01", "MD-INT-4412"): "DOC-METRO-02",
    ("HOSP-METRO-01", "MD-CHIEF-0010"): "DOC-METRO-HEAD",
    ("HOSP-APOLLO-02", "MD-CARDIO-5510"): "DOC-APOLLO-01",
    ("HOSP-APOLLO-02", "MD-CHIEF-0020"): "DOC-APOLLO-HEAD",
    ("HOSP-ASTER-03", "MD-CARDIO-7710"): "DOC-ASTER-01",
    ("HOSP-ASTER-03", "MD-CHIEF-0030"): "DOC-ASTER-HEAD",
    ("HOSP-CITY-04", "MD-CARDIO-6610"): "DOC-CITY-01",
    ("HOSP-CITY-04", "MD-CHIEF-0040"): "DOC-CITY-HEAD",
}


def get_doctor_chain_id(user: Dict[str, Any]) -> str:
    """Returns the canonical, hospital-scoped on-chain doctorId (never depends on fragile DB row order)."""
    if not user:
        return "DOC-UNKNOWN"
    hid = str(user.get("hospital_id") or "").strip().upper()
    lic = str(user.get("license_number") or "").strip().upper()
    canonical = _CANONICAL_DOCTOR_IDS.get((hid, lic))
    if canonical:
        return canonical
    # Safe hospital-scoped fallback for newly registered doctors
    safe_lic = re.sub(r"[^A-Za-z0-9]", "", lic)
    return f"DOC-{hid}-{safe_lic or user.get('id', '0')}"

class DatabaseService:
    def __init__(self):
        self.site = Site.from_env(os.environ)
        self.host = os.environ.get("MYSQL_HOST", "127.0.0.1")
        self.port = int(os.environ.get("MYSQL_PORT", 3306))
        self.user = os.environ.get("MYSQL_USER", "root")
        self.password = os.environ.get("MYSQL_PASSWORD", "")
        self.database = os.environ.get("MYSQL_DATABASE", "securehealth_db")
        
        if self.site.hospital and (self.user.lower() == "root" or not self.password or not os.getenv("MYSQL_DATABASE")):
            raise StoreUnavailable("Configure a dedicated MySQL account and schema.")
        self.driver = DB_DRIVER
        self.is_connected = False
        self.last_error = None
        
        # In-memory storage for resilient fallback and fast cache
        self.hospitals_cache: Dict[str, Dict[str, Any]] = {}
        self.users_cache: Dict[str, Dict[str, Any]] = {}
        self.users_by_id: Dict[int, Dict[str, Any]] = {}
        self.ehr_cache: Dict[str, Dict[str, Any]] = {}
        self.edge_updates_cache: Dict[str, Dict[str, Any]] = {}
        self.sessions_cache: Dict[str, Dict[str, Any]] = {}
        self.reset_tokens_cache: Dict[str, Dict[str, Any]] = {}
        self.mfa_challenges_cache: Dict[str, Dict[str, Any]] = {}
        self.audit_cache: List[Dict[str, Any]] = []
        self.fl_cache: List[Dict[str, Any]] = []
        
        # Demo seeding is STRICTLY OPT-IN in explicit development mode only (never in production!).
        env_name = (os.environ.get("SHC_ENV") or os.environ.get("APP_ENV") or os.environ.get("FLASK_ENV") or "production").strip().lower()
        demo_seed_enabled = (
            env_name in ("development", "dev", "local")
            and os.environ.get("ENABLE_DEMO_SEED", "0") == "1"
            and os.environ.get("DISABLE_DEMO_SEED", "0") != "1"
        )
        self._demo_seed_enabled = demo_seed_enabled
        if demo_seed_enabled:
            self._seed_in_memory_defaults()
        else:
            boot_email = os.environ.get("BOOTSTRAP_ADMIN_EMAIL", "").strip().lower()
            boot_pw = os.environ.get("BOOTSTRAP_ADMIN_PASSWORD", "")
            if boot_email and boot_pw:
                boot_user = {
                    "id": 1, "name": "System Administrator", "email": boot_email,
                    "password_hash": hash_password(boot_pw), "role": "admin",
                    "hospital_id": self.site.hospital or "CENTRAL-HQ", "hospital_name": self.site.hospital or "Health Network Central Coordinator",
                    "specialty": "Central FL Architecture", "license_number": None,
                    "is_head_doctor": False, "doctor_hash": None, "is_verified": True,
                    "eth_address": None, "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat()
                }
                self.users_cache[boot_email] = boot_user
                self.users_by_id[1] = boot_user
        
        # Attempt MySQL connection
        if not self.init_database() and self.site.hospital:
            raise StoreUnavailable("Check account database binding and availability.")

    def _seed_in_memory_defaults(self):
        """Seed multi-hospital and multi-doctor network defaults."""
        default_hospitals = [
            {
                "id": 1,
                "hospital_id": "HOSP-METRO-01",
                "hospital_name": "Metro Health General Hospital",
                "city": "New York",
                "node_id": "Hospital-Edge-metro-health",
                "hospital_hash": compute_hospital_hash("HOSP-METRO-01", "Metro Health General Hospital", "Hospital-Edge-metro-health"),
                "eth_address": "0xB52f7303852B523e4992DE6ED81Cd85Fb875Ff51",
                "is_registered": True
            },
            {
                "id": 2,
                "hospital_id": "HOSP-APOLLO-02",
                "hospital_name": "Apollo Healthcare Network",
                "city": "Chicago",
                "node_id": "Hospital-Edge-apollo-health",
                "hospital_hash": compute_hospital_hash("HOSP-APOLLO-02", "Apollo Healthcare Network", "Hospital-Edge-apollo-health"),
                "eth_address": "0x299480aE0259E42A94BCaec8530f01Ce4173428D",
                "is_registered": True
            },
            {
                "id": 3,
                "hospital_id": "HOSP-ASTER-03",
                "hospital_name": "Aster Medcity Silo",
                "city": "San Francisco",
                "node_id": "Hospital-Edge-aster-medcity",
                "hospital_hash": compute_hospital_hash("HOSP-ASTER-03", "Aster Medcity Silo", "Hospital-Edge-aster-medcity"),
                "eth_address": "0x45Bc9f17C10Fcd882E3790f7390986f70D825eBc",
                "is_registered": True
            },
            {
                "id": 4,
                "hospital_id": "HOSP-CITY-04",
                "hospital_name": "City Central Clinic",
                "city": "Boston",
                "node_id": "Hospital-Edge-city-central",
                "hospital_hash": compute_hospital_hash("HOSP-CITY-04", "City Central Clinic", "Hospital-Edge-city-central"),
                "eth_address": "0x2c06353B41FB7076511A7f47F82BEE53D1A31AAe",
                "is_registered": True
            }
        ]
        for h in default_hospitals:
            self.hospitals_cache[h["hospital_id"]] = h

        # Multi-Doctor network with specializations & Head Doctors
        default_users = [
            {
                "id": 1,
                "name": "System Administrator",
                "email": "admin@securehealth.org",
                "password_hash": hash_password("admin"),
                "role": "admin",
                "hospital_id": "CENTRAL-HQ",
                "hospital_name": "Health Network Central Coordinator",
                "specialty": "Central FL Architecture",
                "license_number": "ADMIN-COORD-0001",
                "is_head_doctor": False,
                "doctor_hash": "0x0000000000000000000000000000000000000000000000000000000000000000",
                "is_verified": True,
                "eth_address": None,
                "created_at": "2026-10-26T20:00:00Z"
            },
            # Hospital 1: Metro Health General Hospital
            {
                "id": 2,
                "name": "Dr. Sarah Jenkins",
                "email": "doctor@securehealth.org",
                "password_hash": hash_password("doctor"),
                "role": "doctor",
                "hospital_id": "HOSP-METRO-01",
                "hospital_name": "Metro Health General Hospital",
                "specialty": "Cardiologist",
                "license_number": "MD-CARDIO-8821",
                "is_head_doctor": False,
                "doctor_hash": compute_doctor_hash("DOC-METRO-01", "HOSP-METRO-01", "MD-CARDIO-8821", "Cardiologist"),
                "is_verified": True,
                "eth_address": "0xB52f7303852B523e4992DE6ED81Cd85Fb875Ff51",
                "created_at": "2026-10-26T20:05:00Z"
            },
            {
                "id": 3,
                "name": "Dr. Alex Morgan",
                "email": "alex.morgan@metrohealth.org",
                "password_hash": hash_password("doctor"),
                "role": "doctor",
                "hospital_id": "HOSP-METRO-01",
                "hospital_name": "Metro Health General Hospital",
                "specialty": "General Physician",
                "license_number": "MD-INT-4412",
                "is_head_doctor": False,
                "doctor_hash": compute_doctor_hash("DOC-METRO-02", "HOSP-METRO-01", "MD-INT-4412", "General Physician"),
                "is_verified": True,
                "eth_address": "0xB52f7303852B523e4992DE6ED81Cd85Fb875Ff51",
                "created_at": "2026-10-26T20:06:00Z"
            },
            {
                "id": 4,
                "name": "Dr. Marcus Vance (CMO)",
                "email": "head.doctor@metrohealth.org",
                "password_hash": hash_password("doctor"),
                "role": "doctor",
                "hospital_id": "HOSP-METRO-01",
                "hospital_name": "Metro Health General Hospital",
                "specialty": "Chief Medical Officer",
                "license_number": "MD-CHIEF-0010",
                "is_head_doctor": True,
                "doctor_hash": compute_doctor_hash("DOC-METRO-HEAD", "HOSP-METRO-01", "MD-CHIEF-0010", "Chief Medical Officer"),
                "is_verified": True,
                "eth_address": "0xB52f7303852B523e4992DE6ED81Cd85Fb875Ff51",
                "created_at": "2026-10-26T20:07:00Z"
            },
            # Hospital 2: Apollo Healthcare Network
            {
                "id": 5,
                "name": "Dr. Priya Nair",
                "email": "priya.nair@apollohealth.org",
                "password_hash": hash_password("doctor"),
                "role": "doctor",
                "hospital_id": "HOSP-APOLLO-02",
                "hospital_name": "Apollo Healthcare Network",
                "specialty": "Cardiologist",
                "license_number": "MD-CARDIO-5510",
                "is_head_doctor": False,
                "doctor_hash": compute_doctor_hash("DOC-APOLLO-01", "HOSP-APOLLO-02", "MD-CARDIO-5510", "Cardiologist"),
                "is_verified": True,
                "eth_address": "0x299480aE0259E42A94BCaec8530f01Ce4173428D",
                "created_at": "2026-10-26T20:08:00Z"
            },
            {
                "id": 6,
                "name": "Dr. Elena Rostova (CMO)",
                "email": "head.doctor@apollohealth.org",
                "password_hash": hash_password("doctor"),
                "role": "doctor",
                "hospital_id": "HOSP-APOLLO-02",
                "hospital_name": "Apollo Healthcare Network",
                "specialty": "Chief Medical Officer",
                "license_number": "MD-CHIEF-0020",
                "is_head_doctor": True,
                "doctor_hash": compute_doctor_hash("DOC-APOLLO-HEAD", "HOSP-APOLLO-02", "MD-CHIEF-0020", "Chief Medical Officer"),
                "is_verified": True,
                "eth_address": "0x299480aE0259E42A94BCaec8530f01Ce4173428D",
                "created_at": "2026-10-26T20:09:00Z"
            },
            # Hospital 3: Aster Medcity Silo
            {
                "id": 8,
                "name": "Dr. Lukas Weber",
                "email": "lukas.weber@astermedcity.org",
                "password_hash": hash_password("doctor"),
                "role": "doctor",
                "hospital_id": "HOSP-ASTER-03",
                "hospital_name": "Aster Medcity Silo",
                "specialty": "Cardiologist",
                "license_number": "MD-CARDIO-7710",
                "is_head_doctor": False,
                "doctor_hash": compute_doctor_hash("DOC-ASTER-01", "HOSP-ASTER-03", "MD-CARDIO-7710", "Cardiologist"),
                "is_verified": True,
                "eth_address": "0x45Bc9f17C10Fcd882E3790f7390986f70D825eBc",
                "created_at": "2026-10-26T20:09:10Z"
            },
            {
                "id": 9,
                "name": "Dr. Hannah Keller (CMO)",
                "email": "head.doctor@astermedcity.org",
                "password_hash": hash_password("doctor"),
                "role": "doctor",
                "hospital_id": "HOSP-ASTER-03",
                "hospital_name": "Aster Medcity Silo",
                "specialty": "Chief Medical Officer",
                "license_number": "MD-CHIEF-0030",
                "is_head_doctor": True,
                "doctor_hash": compute_doctor_hash("DOC-ASTER-HEAD", "HOSP-ASTER-03", "MD-CHIEF-0030", "Chief Medical Officer"),
                "is_verified": True,
                "eth_address": "0x45Bc9f17C10Fcd882E3790f7390986f70D825eBc",
                "created_at": "2026-10-26T20:09:20Z"
            },
            # Hospital 4: City Central Clinic
            {
                "id": 10,
                "name": "Dr. David Chen",
                "email": "david.chen@citycentral.org",
                "password_hash": hash_password("doctor"),
                "role": "doctor",
                "hospital_id": "HOSP-CITY-04",
                "hospital_name": "City Central Clinic",
                "specialty": "Cardiologist",
                "license_number": "MD-CARDIO-6610",
                "is_head_doctor": False,
                "doctor_hash": compute_doctor_hash("DOC-CITY-01", "HOSP-CITY-04", "MD-CARDIO-6610", "Cardiologist"),
                "is_verified": True,
                "eth_address": "0x2c06353B41FB7076511A7f47F82BEE53D1A31AAe",
                "created_at": "2026-10-26T20:09:30Z"
            },
            {
                "id": 11,
                "name": "Dr. Maya Patel (CMO)",
                "email": "head.doctor@citycentral.org",
                "password_hash": hash_password("doctor"),
                "role": "doctor",
                "hospital_id": "HOSP-CITY-04",
                "hospital_name": "City Central Clinic",
                "specialty": "Chief Medical Officer",
                "license_number": "MD-CHIEF-0040",
                "is_head_doctor": True,
                "doctor_hash": compute_doctor_hash("DOC-CITY-HEAD", "HOSP-CITY-04", "MD-CHIEF-0040", "Chief Medical Officer"),
                "is_verified": True,
                "eth_address": "0x2c06353B41FB7076511A7f47F82BEE53D1A31AAe",
                "created_at": "2026-10-26T20:09:40Z"
            },
            # Patients
            {
                "id": 7,
                "name": "Aswin Krishna",
                "email": "patient@securehealth.org",
                "password_hash": hash_password("patient"),
                "role": "patient",
                "hospital_id": "HOSP-METRO-01",
                "hospital_name": "Metro Health General Hospital",
                "specialty": "Patient",
                "license_number": None,
                "is_head_doctor": False,
                "doctor_hash": None,
                "is_verified": True,
                "eth_address": None,
                "created_at": "2026-10-26T20:10:00Z"
            }
        ]
        for u in default_users:
            self.users_cache[u["email"]] = u
            self.users_by_id[u["id"]] = u

        demo_record = {
            "record_uuid": "EHR-DEMO-001",
            "patient_id": 7,
            "doctor_id": 2,
            "patient_name": "Aswin Krishna",
            "doctor_name": "Dr. Sarah Jenkins",
            "doctor_specialty": "Cardiologist",
            "doctor_license": "MD-CARDIO-8821",
            "hospital_id": "HOSP-METRO-01",
            "hospital_name": "Metro Health General Hospital",
            "diagnosis": "Cardiovascular Assessment - Normal Sinus Rhythm",
            "clinical_metrics": {
                "age": 48,
                "resting_bp": 122,
                "cholesterol": 195,
                "max_hr": 154,
                "fasting_blood_sugar": 0,
                "angina": 0
            },
            "record_hash": "0x7a8f9c1b2e3d4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f90",
            "blockchain_tx_hash": "0x4b6d91f2c83a74e50d18293746a5b2c1d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8",
            "qr_code_url": "/static/qrcodes/EHR-DEMO-001.svg",
            "created_at": "2026-10-26T20:15:00Z"
        }
        self.ehr_cache["EHR-DEMO-001"] = demo_record

        self.audit_cache.append({
            "id": 1,
            "record_uuid": "EHR-DEMO-001",
            "action": "RECORD_CREATED_AND_SEALED",
            "status": "VERIFIED_AUTHENTIC",
            "timestamp": "2026-10-26T20:15:00Z",
            "details": "Initial authentic EHR record anchored on blockchain ledger by Dr. Sarah Jenkins (Cardiologist, Verified)."
        })

    def _get_raw_connection(self, include_db=True):
        conn = self._open_connection(include_db)
        if self.site.hospital:
            try:
                self.site.check_mysql(conn)
            except Exception as exc:
                conn.close()
                raise StoreUnavailable("Cannot validate the account database.") from exc
        return conn

    def _open_connection(self, include_db):
        if not self.driver:
            raise RuntimeError("Neither pymysql nor mysql-connector-python is installed")

        db_name = self.database if include_db else None

        if self.driver == "pymysql":
            return pymysql.connect(
                host=self.host,
                port=self.port,
                user=self.user,
                password=self.password,
                database=db_name,
                charset="utf8mb4",
                cursorclass=pymysql.cursors.DictCursor,
                connect_timeout=3,
                init_command="SET SESSION TRANSACTION READ ONLY" if os.environ.get("SHC_IDENTITY_AUDIT") == "1" else None,
                autocommit=True
            )
        else:
            import mysql.connector
            params = {
                "host": self.host,
                "port": self.port,
                "user": self.user,
                "password": self.password,
                "connection_timeout": 3,
                "autocommit": True
            }
            if db_name:
                params["database"] = db_name
            return mysql.connector.connect(**params)

    def init_database(self) -> bool:
        """Connect to MySQL, create database and tables if missing, and sync state."""
        # Inspection subprocesses must never create tables, sync users or seed rows.
        if os.environ.get("SHC_IDENTITY_AUDIT") == "1":
            self.is_connected = True
            self.is_connected = self.probe_database()
            return self.is_connected
        if not self.driver:
            self.is_connected = False
            self.last_error = "No MySQL driver installed (run: pip install pymysql)"
            return False

        try:
            if not self.site.hospital:
                raw_conn = self._get_raw_connection(include_db=False)
                cursor = raw_conn.cursor()
                cursor.execute(f"CREATE DATABASE IF NOT EXISTS `{self.database}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;")
                cursor.close()
                raw_conn.close()

            conn = self._get_raw_connection(include_db=True)
            if not self.site.hospital:
                try:
                    self.site.check_mysql(conn)
                except Exception:
                    conn.close()
                    raise
            cursor = conn.cursor()

            # Table 1: hospitals
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS hospitals (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    hospital_id VARCHAR(64) NOT NULL UNIQUE,
                    hospital_name VARCHAR(150) NOT NULL,
                    city VARCHAR(100) NOT NULL,
                    node_id VARCHAR(64) NOT NULL,
                    hospital_hash VARCHAR(66) NOT NULL,
                    eth_address VARCHAR(42) DEFAULT NULL,
                    is_registered BOOLEAN DEFAULT TRUE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_hosp_id (hospital_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)

            # Table 2: users (with doctor specialty & verification fields)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    name VARCHAR(100) NOT NULL,
                    email VARCHAR(120) NOT NULL UNIQUE,
                    password_hash VARCHAR(255) NOT NULL,
                    role ENUM('admin', 'doctor', 'patient', 'pharmacist', 'lab_tech') NOT NULL,
                    hospital_id VARCHAR(64) DEFAULT 'HOSP-METRO-01',
                    hospital_name VARCHAR(150) DEFAULT 'Metro Health General Hospital',
                    specialty VARCHAR(100) DEFAULT 'General Medicine',
                    license_number VARCHAR(50) DEFAULT NULL,
                    is_head_doctor BOOLEAN DEFAULT FALSE,
                    doctor_hash VARCHAR(66) DEFAULT NULL,
                    is_verified BOOLEAN DEFAULT FALSE,
                    eth_address VARCHAR(42) DEFAULT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)

            # Migrate users columns if missing
            try:
                cursor.execute(
                    "ALTER TABLE users MODIFY COLUMN role ENUM('admin', 'doctor', 'patient', 'pharmacist', 'lab_tech') NOT NULL;"
                )
            except Exception:
                pass
            self._ensure_column_exists(cursor, "users", "hospital_id", "VARCHAR(64) DEFAULT 'HOSP-METRO-01'")
            self._ensure_column_exists(cursor, "users", "specialty", "VARCHAR(100) DEFAULT 'General Medicine'")
            self._ensure_column_exists(cursor, "users", "license_number", "VARCHAR(50) DEFAULT NULL")
            self._ensure_column_exists(cursor, "users", "is_head_doctor", "BOOLEAN DEFAULT FALSE")
            self._ensure_column_exists(cursor, "users", "doctor_hash", "VARCHAR(66) DEFAULT NULL")
            self._ensure_column_exists(cursor, "users", "is_verified", "BOOLEAN DEFAULT FALSE")
            self._ensure_column_exists(cursor, "users", "mfa_enabled", "BOOLEAN DEFAULT FALSE")
            self._ensure_column_exists(cursor, "users", "mfa_secret", "VARCHAR(255) DEFAULT NULL")
            self._ensure_column_exists(cursor, "users", "mfa_recovery_hashes", "JSON DEFAULT NULL")
            self._ensure_column_exists(cursor, "users", "failed_login_attempts", "INT DEFAULT 0")
            self._ensure_column_exists(cursor, "users", "locked_until", "DOUBLE DEFAULT NULL")
            self._ensure_column_exists(cursor, "users", "password_changed_at", "TIMESTAMP NULL DEFAULT NULL")
            try:
                cursor.execute("ALTER TABLE users MODIFY COLUMN mfa_secret VARCHAR(255) DEFAULT NULL;")
            except Exception:
                pass
            try:
                cursor.execute("ALTER TABLE users MODIFY COLUMN locked_until DOUBLE DEFAULT NULL;")
            except Exception:
                pass

            # Table 2B: Persistent user_sessions (stores SHA-256 token digests only)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS user_sessions (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    token_hash VARCHAR(64) NOT NULL UNIQUE,
                    user_id INT NOT NULL,
                    ip_address VARCHAR(64) DEFAULT NULL,
                    user_agent VARCHAR(255) DEFAULT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    expires_at DOUBLE NOT NULL,
                    last_activity_at DOUBLE DEFAULT NULL,
                    INDEX idx_session_user (user_id),
                    INDEX idx_session_exp (expires_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)

            self._ensure_column_exists(cursor, "user_sessions", "last_activity_at", "DOUBLE DEFAULT NULL")
            cursor.execute("SELECT last_activity_at FROM user_sessions LIMIT 0")
            cursor.fetchall()

            # Table 2C: Single-use password_reset_tokens (SHA-256 digests only)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS password_reset_tokens (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    token_hash VARCHAR(64) NOT NULL UNIQUE,
                    user_id INT NOT NULL,
                    expires_at DOUBLE NOT NULL,
                    used BOOLEAN DEFAULT FALSE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_reset_user (user_id),
                    INDEX idx_reset_exp (expires_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)

            # Table 2D: Persistent MFA login & setup challenges (SHA-256 digests only)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS mfa_challenges (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    challenge_hash VARCHAR(64) NOT NULL UNIQUE,
                    user_id INT NOT NULL,
                    challenge_type ENUM('login', 'setup') NOT NULL,
                    secret_encrypted VARCHAR(255) DEFAULT NULL,
                    ip_address VARCHAR(64) DEFAULT NULL,
                    expires_at DOUBLE NOT NULL,
                    used BOOLEAN DEFAULT FALSE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_mfa_user (user_id),
                    INDEX idx_mfa_exp (expires_at)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)

            # Table 3: ehr_records
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS ehr_records (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    record_uuid VARCHAR(64) NOT NULL UNIQUE,
                    patient_id INT NOT NULL,
                    doctor_id INT NOT NULL,
                    patient_name VARCHAR(100) DEFAULT NULL,
                    doctor_name VARCHAR(100) DEFAULT NULL,
                    doctor_specialty VARCHAR(100) DEFAULT 'General Medicine',
                    doctor_license VARCHAR(50) DEFAULT NULL,
                    hospital_id VARCHAR(64) DEFAULT 'HOSP-METRO-01',
                    hospital_name VARCHAR(150) NOT NULL,
                    diagnosis VARCHAR(255) NOT NULL,
                    clinical_metrics JSON NOT NULL,
                    record_hash VARCHAR(66) NOT NULL,
                    blockchain_tx_hash VARCHAR(66) DEFAULT NULL,
                    qr_code_url VARCHAR(255) DEFAULT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_patient (patient_id),
                    INDEX idx_hash (record_hash)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)
            self._ensure_column_exists(cursor, "ehr_records", "doctor_specialty", "VARCHAR(100) DEFAULT 'General Medicine'")
            self._ensure_column_exists(cursor, "ehr_records", "doctor_license", "VARCHAR(50) DEFAULT NULL")
            self._ensure_column_exists(cursor, "ehr_records", "hospital_id", "VARCHAR(64) DEFAULT 'HOSP-METRO-01'")

            # Table 4: edge_model_updates
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS edge_model_updates (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    update_uuid VARCHAR(64) NOT NULL UNIQUE,
                    round_number INT NOT NULL,
                    hospital_id VARCHAR(64) NOT NULL,
                    hospital_name VARCHAR(150) NOT NULL,
                    doctor_id INT NOT NULL,
                    doctor_name VARCHAR(100) NOT NULL,
                    doctor_specialty VARCHAR(100) NOT NULL,
                    model_hash VARCHAR(66) NOT NULL,
                    samples_count INT NOT NULL,
                    local_loss FLOAT NOT NULL,
                    local_accuracy FLOAT NOT NULL,
                    dp_epsilon FLOAT NOT NULL,
                    noise_sigma FLOAT NOT NULL,
                    head_doctor_id INT DEFAULT NULL,
                    head_doctor_name VARCHAR(100) DEFAULT NULL,
                    head_doctor_signature_hash VARCHAR(66) DEFAULT NULL,
                    approval_status ENUM('PENDING_REVIEW', 'APPROVED_BY_HEAD_DOCTOR', 'REJECTED') DEFAULT 'PENDING_REVIEW',
                    blockchain_tx_hash VARCHAR(66) DEFAULT NULL,
                    central_verification_status ENUM('PENDING', 'VERIFIED_ACCEPTED', 'REJECTED_UNVERIFIED') DEFAULT 'PENDING',
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)

            # Table 5: fl_rounds
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS fl_rounds (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    round_number INT NOT NULL,
                    global_model_hash VARCHAR(66) NOT NULL,
                    accuracy FLOAT NOT NULL,
                    precision_score FLOAT DEFAULT NULL,
                    recall_score FLOAT DEFAULT NULL,
                    f1_score FLOAT DEFAULT NULL,
                    blockchain_tx_hash VARCHAR(66) DEFAULT NULL,
                    participating_nodes INT DEFAULT 4,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)

            # Table 6: audit_logs
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INT AUTO_INCREMENT PRIMARY KEY,
                    record_uuid VARCHAR(64) NOT NULL,
                    action VARCHAR(100) NOT NULL,
                    status VARCHAR(50) DEFAULT 'VERIFIED_AUTHENTIC',
                    performed_by INT DEFAULT NULL,
                    blockchain_tx_hash VARCHAR(66) DEFAULT NULL,
                    details TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    INDEX idx_record (record_uuid)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
            """)

            if self.site.hospital:
                cursor.execute(site_enrollment.DOCTOR_DDL)
                cursor.execute(site_enrollment.INVITE_DDL)
                for table in ("users", "hospitals"):
                    cursor.execute(f"SELECT DISTINCT hospital_id FROM {table}")
                    for item in cursor.fetchall():
                        self.site.require(item["hospital_id"])

            # Seed default hospitals
            cursor.execute("SELECT COUNT(*) AS cnt FROM hospitals;")
            h_count = cursor.fetchone()["cnt"]
            if h_count == 0:
                for h in self.hospitals_cache.values():
                    cursor.execute("""
                        INSERT IGNORE INTO hospitals (id, hospital_id, hospital_name, city, node_id, hospital_hash, eth_address, is_registered)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
                    """, (h["id"], h["hospital_id"], h["hospital_name"], h["city"], h["node_id"], h["hospital_hash"], h["eth_address"], h["is_registered"]))

            # Never update an existing identity on restart. A first administrator
            # may only be provisioned on a new database with no user rows.
            cursor.execute("SELECT COUNT(*) AS cnt FROM users;")
            empty = cursor.fetchone()["cnt"] == 0
            if self._demo_seed_enabled or empty:
                for u in self.users_cache.values():
                    if not self._demo_seed_enabled and u["role"] != "admin":
                        continue
                    cursor.execute("SELECT id FROM users WHERE email = %s LIMIT 1;", (u["email"],))
                    if cursor.fetchone():
                        continue
                    cursor.execute("""
                        INSERT INTO users (name, email, password_hash, role, hospital_id, hospital_name, specialty, license_number, is_head_doctor, doctor_hash, is_verified, eth_address)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                    """, (
                        u["name"], u["email"], u["password_hash"], u["role"],
                        u.get("hospital_id", "HOSP-METRO-01"), u.get("hospital_name", "Metro Health General Hospital"),
                        u.get("specialty", "General Medicine"), u.get("license_number"),
                        u.get("is_head_doctor", False), u.get("doctor_hash"), u.get("is_verified", True),
                        u.get("eth_address")
                    ))

            # Discard bootstrap-only accounts absent from the actual database.
            self.users_cache.clear()
            self.users_by_id.clear()
            self._sync_cache_from_db(cursor)

            cursor.close()
            conn.close()

            self.is_connected = True
            self.last_error = None
            return True

        except (StoreUnavailable, ScopeDenied):
            raise
        except Exception as e:
            self.is_connected = False
            self.last_error = str(e)
            return False

    def _ensure_column_exists(self, cursor, table_name: str, column_name: str, column_def: str):
        try:
            cursor.execute(f"""
                SELECT COUNT(*) AS cnt FROM information_schema.COLUMNS 
                WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s AND COLUMN_NAME = %s;
            """, (self.database, table_name, column_name))
            row = cursor.fetchone()
            if row["cnt"] == 0:
                cursor.execute(f"ALTER TABLE `{table_name}` ADD COLUMN `{column_name}` {column_def};")
        except Exception:
            pass

    def _sync_cache_from_db(self, cursor):
        try:
            # Hospitals
            cursor.execute("SELECT * FROM hospitals;")
            for row in cursor.fetchall():
                h_dict = dict(row)
                if isinstance(h_dict.get("created_at"), (datetime.date, datetime.datetime)):
                    h_dict["created_at"] = h_dict["created_at"].isoformat()
                self.hospitals_cache[h_dict["hospital_id"]] = h_dict

            # Users
            cursor.execute("SELECT * FROM users;")
            for row in cursor.fetchall():
                user_dict = dict(row)
                if isinstance(user_dict.get("created_at"), (datetime.date, datetime.datetime)):
                    user_dict["created_at"] = user_dict["created_at"].isoformat()
                self.users_cache[user_dict["email"]] = user_dict
                self.users_by_id[user_dict["id"]] = user_dict

            # EHR Records
            cursor.execute("SELECT * FROM ehr_records WHERE 1=0" if self.site.hospital else "SELECT * FROM ehr_records ORDER BY id DESC;")
            for row in cursor.fetchall():
                r = dict(row)
                if isinstance(r.get("clinical_metrics"), str):
                    try:
                        r["clinical_metrics"] = json.loads(r["clinical_metrics"])
                    except Exception:
                        pass
                if isinstance(r.get("created_at"), (datetime.date, datetime.datetime)):
                    r["created_at"] = r["created_at"].isoformat()
                self.ehr_cache[r["record_uuid"]] = r

            # Edge Model Updates
            cursor.execute("SELECT * FROM edge_model_updates ORDER BY id DESC;")
            for row in cursor.fetchall():
                u = dict(row)
                if isinstance(u.get("created_at"), (datetime.date, datetime.datetime)):
                    u["created_at"] = u["created_at"].isoformat()
                self.edge_updates_cache[u["update_uuid"]] = u

            # Audit Logs
            cursor.execute("SELECT * FROM audit_logs ORDER BY id ASC;")
            self.audit_cache = []
            for row in cursor.fetchall():
                log = dict(row)
                if isinstance(log.get("timestamp"), (datetime.date, datetime.datetime)):
                    log["timestamp"] = log["timestamp"].isoformat()
                self.audit_cache.append(log)

            # FL Rounds
            cursor.execute("SELECT * FROM fl_rounds ORDER BY round_number ASC;")
            self.fl_cache = []
            for row in cursor.fetchall():
                fl = dict(row)
                if isinstance(fl.get("timestamp"), (datetime.date, datetime.datetime)):
                    fl["timestamp"] = fl["timestamp"].isoformat()
                self.fl_cache.append(fl)

        except Exception as ex:
            print(f"[DB] Cache sync note: {ex}")

    # ==========================================
    # HOSPITAL ACCESS METHODS
    # ==========================================
    def get_all_hospitals(self) -> List[Dict[str, Any]]:
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM hospitals WHERE is_registered = TRUE ORDER BY id ASC;")
                rows = cursor.fetchall()
                cursor.close()
                conn.close()
                return [dict(r) for r in rows if not self.site.hospital or r["hospital_id"] == self.site.hospital]
            except Exception as e:
                self.last_error = str(e)
                if self.site.hospital:
                    raise StoreUnavailable() from e
        return list(self.hospitals_cache.values())

    def get_hospital(self, hospital_id: str) -> Optional[Dict[str, Any]]:
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM hospitals WHERE hospital_id = %s LIMIT 1;", (hospital_id,))
                row = cursor.fetchone()
                cursor.close()
                conn.close()
                if row:
                    d = dict(row)
                    if isinstance(d.get("created_at"), (datetime.date, datetime.datetime)):
                        d["created_at"] = d["created_at"].isoformat()
                    self.hospitals_cache[hospital_id] = d
                    return d
            except Exception as e:
                self.last_error = str(e)
        return self.hospitals_cache.get(hospital_id)

    def create_hospital(self, hospital_id: str, hospital_name: str, city: str,
                        node_id: Optional[str] = None, eth_address: Optional[str] = None) -> Dict[str, Any]:
        self.site.require(hospital_id)
        hid = hospital_id.strip().upper()
        node = node_id or f"Hospital-Edge-{hid.lower()}"
        h_hash = compute_hospital_hash(hid, hospital_name.strip(), node)
        rec = {
            "id": max((h.get("id", 0) for h in self.hospitals_cache.values()), default=0) + 1,
            "hospital_id": hid,
            "hospital_name": hospital_name.strip(),
            "city": (city or "Unknown").strip(),
            "node_id": node,
            "hospital_hash": h_hash,
            "eth_address": eth_address,
            "is_registered": True,
        }
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO hospitals (hospital_id, hospital_name, city, node_id, hospital_hash, eth_address, is_registered)
                    VALUES (%s, %s, %s, %s, %s, %s, TRUE);
                """, (rec["hospital_id"], rec["hospital_name"], rec["city"], rec["node_id"], rec["hospital_hash"], rec["eth_address"]))
                rec["id"] = cursor.lastrowid or rec["id"]
                cursor.close()
                conn.close()
            except Exception as e:
                self.last_error = str(e)
                raise
        self.hospitals_cache[hid] = rec
        return rec

    def get_doctors_for_hospital(self, hospital_id: str) -> List[Dict[str, Any]]:
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT * FROM users WHERE role = 'doctor' AND hospital_id = %s ORDER BY is_head_doctor DESC, id ASC;",
                    (hospital_id,),
                )
                rows = cursor.fetchall()
                cursor.close()
                conn.close()
                seen_emails = set()
                out = []
                for r in rows:
                    em = (r.get("email") or "").strip().lower()
                    if em in seen_emails:
                        continue
                    seen_emails.add(em)
                    d = dict(r)
                    d["is_head_doctor"] = bool(d.get("is_head_doctor", False))
                    if isinstance(d.get("created_at"), (datetime.date, datetime.datetime)):
                        d["created_at"] = d["created_at"].isoformat()
                    out.append(d)
                return out
            except Exception as e:
                self.last_error = str(e)
        seen_emails = set()
        doctors = []
        for u in self.users_cache.values():
            em = (u.get("email") or "").strip().lower()
            if u.get("role") == "doctor" and u.get("hospital_id") == hospital_id and em not in seen_emails:
                seen_emails.add(em)
                doctors.append(u)
        return doctors

    def get_patients_for_hospital(
        self,
        hospital_id: str,
        limit: int = 200,
        offset: int = 0,
        search: str = "",
    ) -> List[Dict[str, Any]]:
        """Queries hospital patients directly from MySQL with pagination (fallback to cache offline)."""
        safe_limit = max(1, min(int(limit or 200), 500))
        safe_offset = max(0, int(offset or 0))
        q = str(search or "").strip()
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                if q:
                    like = f"%{q}%"
                    cursor.execute(
                        "SELECT id, name, hospital_id FROM users "
                        "WHERE role = 'patient' AND hospital_id = %s AND name LIKE %s "
                        "ORDER BY name ASC, id ASC LIMIT %s OFFSET %s;",
                        (hospital_id, like, safe_limit, safe_offset),
                    )
                else:
                    cursor.execute(
                        "SELECT id, name, hospital_id FROM users "
                        "WHERE role = 'patient' AND hospital_id = %s "
                        "ORDER BY name ASC, id ASC LIMIT %s OFFSET %s;",
                        (hospital_id, safe_limit, safe_offset),
                    )
                rows = cursor.fetchall()
                cursor.close()
                conn.close()
                return [
                    {"id": int(r["id"]), "name": r.get("name") or f"Patient #{r['id']}"}
                    for r in rows
                ]
            except Exception as e:
                self.last_error = str(e)
        seen_p = set()
        ql = q.lower()
        out = []
        for u in self.users_cache.values():
            if u.get("role") != "patient" or u.get("hospital_id") != hospital_id:
                continue
            uid = int(u["id"])
            if uid in seen_p:
                continue
            name = str(u.get("name") or f"Patient #{uid}")
            if ql and ql not in name.lower():
                continue
            seen_p.add(uid)
            out.append({"id": uid, "name": name})
        out.sort(key=lambda x: (x["name"].lower(), x["id"]))
        return out[safe_offset:safe_offset + safe_limit]

    def get_head_doctor_for_hospital(self, hospital_id: str) -> Optional[Dict[str, Any]]:
        # Strictly return ONLY a user flagged is_head_doctor = True (no fallback to regular doctors!)
        for d in self.get_doctors_for_hospital(hospital_id):
            if d.get("is_head_doctor"):
                return d
        return None

    def assign_head_doctor(self, hospital_id: str, doctor_user_id: int) -> Optional[Dict[str, Any]]:
        """Atomically assigns exactly ONE Head Doctor (CMO) for a hospital."""
        target = self.get_user_by_id(doctor_user_id)
        if not target or target.get("role") != "doctor" or target.get("hospital_id") != hospital_id:
            return None
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("UPDATE users SET is_head_doctor = FALSE WHERE role = 'doctor' AND hospital_id = %s;", (hospital_id,))
                cursor.execute("UPDATE users SET is_head_doctor = TRUE WHERE id = %s AND hospital_id = %s;", (doctor_user_id, hospital_id))
                cursor.close()
                conn.close()
            except Exception as e:
                self.last_error = str(e)
                return None
        for u in self.users_cache.values():
            if u.get("role") == "doctor" and u.get("hospital_id") == hospital_id:
                u["is_head_doctor"] = (int(u["id"]) == int(doctor_user_id))
        for uid, u in self.users_by_id.items():
            if u.get("role") == "doctor" and u.get("hospital_id") == hospital_id:
                u["is_head_doctor"] = (int(uid) == int(doctor_user_id))
        return self.get_user_by_id(doctor_user_id)

    def update_user_basic_name(self, user_id: int, full_name: str) -> bool:
        clean = (full_name or "").strip()[:100]
        if not clean:
            return False
        if user_id in self.users_by_id:
            self.users_by_id[user_id]["name"] = clean
            em = self.users_by_id[user_id].get("email")
            if em and em in self.users_cache:
                self.users_cache[em]["name"] = clean
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("UPDATE users SET name = %s WHERE id = %s;", (clean, user_id))
                cursor.close()
                conn.close()
                return True
            except Exception as e:
                self.last_error = str(e)
                return False
        return True

    # ==========================================
    # USER DATA ACCESS METHODS
    # ==========================================
    def get_user_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        email = (email or "").strip().lower()
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM users WHERE email = %s LIMIT 1;", (email,))
                row = cursor.fetchone()
                cursor.close()
                conn.close()
                if row:
                    user_dict = dict(row)
                    if isinstance(user_dict.get("created_at"), (datetime.date, datetime.datetime)):
                        user_dict["created_at"] = user_dict["created_at"].isoformat()
                    self.users_cache[email] = user_dict
                    self.users_by_id[user_dict["id"]] = user_dict
                    return user_dict
            except Exception as e:
                self.last_error = str(e)
        return self.users_cache.get(email) if self._local_sessions() else None

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM users WHERE id = %s LIMIT 1;", (user_id,))
                row = cursor.fetchone()
                cursor.close()
                conn.close()
                if row:
                    user_dict = dict(row)
                    if isinstance(user_dict.get("created_at"), (datetime.date, datetime.datetime)):
                        user_dict["created_at"] = user_dict["created_at"].isoformat()
                    return user_dict
            except Exception as e:
                self.last_error = str(e)
        return self.users_by_id.get(user_id) if self._local_sessions() else None

    def get_all_patients(self, hospital_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                if hospital_id:
                    cursor.execute("SELECT id, name, email, hospital_name, hospital_id FROM users WHERE role = 'patient' AND hospital_id = %s ORDER BY id ASC;", (hospital_id,))
                else:
                    cursor.execute("SELECT id, name, email, hospital_name, hospital_id FROM users WHERE role = 'patient' ORDER BY id ASC;")
                rows = cursor.fetchall()
                cursor.close()
                conn.close()
                return [dict(r) for r in rows]
            except Exception as e:
                self.last_error = str(e)
        patients = [
            {"id": u["id"], "name": u["name"], "email": u["email"], "hospital_name": u.get("hospital_name"), "hospital_id": u.get("hospital_id")}
            for u in self.users_cache.values() if u.get("role") == "patient"
        ]
        if hospital_id:
            patients = [p for p in patients if p.get("hospital_id") == hospital_id]
        return patients

    def create_user(self, name: str, email: str, password_hash: str, role: str = "patient",
                    hospital_id: str = "HOSP-METRO-01", hospital_name: str = "Metro Health General Hospital",
                    specialty: str = "General Medicine", license_number: str = None, eth_address: str = None,
                    is_verified: bool = False) -> Dict[str, Any]:
        """
        Creates a user record.
        - NEVER generates fake medical licence numbers for doctors.
        - Doctors default to `is_verified=False` until independent verification succeeds.
        """
        self.site.require(hospital_id)
        if self.site.hospital and role != "doctor":
            raise ScopeDenied("Use site enrollment for new accounts.")
        email = email.strip().lower()
        new_id = max(self.users_by_id.keys(), default=0) + 1
        created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

        clean_lic = str(license_number).strip().upper() if license_number else None
        doctor_hash = None
        if role == "doctor" and clean_lic:
            doc_id = f"DOC-{secrets.token_hex(4).upper()}"
            doctor_hash = compute_doctor_hash(doc_id, hospital_id, clean_lic, specialty)

        # Doctors MUST stay unverified by default regardless of caller omission
        effective_verified = bool(is_verified) if role != "doctor" else False

        user_record = {
            "id": new_id,
            "name": name,
            "email": email,
            "password_hash": password_hash,
            "role": role,
            "hospital_id": hospital_id,
            "hospital_name": hospital_name,
            "specialty": specialty,
            "license_number": clean_lic,
            "is_head_doctor": False,
            "doctor_hash": doctor_hash,
            "is_verified": effective_verified,
            "eth_address": eth_address,
            "created_at": created_at
        }
        
        def insert(cursor):
            cursor.execute("""
                INSERT INTO users (name, email, password_hash, role, hospital_id, hospital_name, specialty,
                                   license_number, is_head_doctor, doctor_hash, is_verified, eth_address)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (name, email, password_hash, role, hospital_id, hospital_name, specialty, clean_lic,
                  False, doctor_hash, effective_verified, eth_address))
            user_record["id"] = cursor.lastrowid

        if self.site.hospital:
            if not clean_lic:
                raise ScopeDenied("Professional registration required.")
            with site_enrollment.transaction(self) as cursor:
                insert(cursor)
                cursor.execute("INSERT INTO site_doctors(doctor_id,user_id) VALUES (%s,%s)",
                               (get_doctor_chain_id(user_record), user_record["id"]))
        elif self.is_connected:
            from contextlib import closing
            try:
                with closing(self._get_raw_connection()) as conn, closing(conn.cursor()) as cursor:
                    insert(cursor)
            except Exception as exc:
                raise StoreUnavailable("Account creation failed.") from exc

        self.users_cache[email] = user_record
        self.users_by_id[user_record["id"]] = user_record
        return user_record

    # ==========================================
    # EHR RECORD DATA ACCESS METHODS
    # ==========================================
    def get_all_ehr_records(self, patient_id: Optional[int] = None, hospital_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                query = "SELECT * FROM ehr_records WHERE 1=1"
                params = []
                if patient_id:
                    query += " AND patient_id = %s"
                    params.append(patient_id)
                if hospital_id:
                    query += " AND hospital_id = %s"
                    params.append(hospital_id)
                query += " ORDER BY id DESC;"
                cursor.execute(query, tuple(params))
                rows = cursor.fetchall()
                cursor.close()
                conn.close()
                records = []
                for row in rows:
                    r = dict(row)
                    if isinstance(r.get("clinical_metrics"), str):
                        try:
                            r["clinical_metrics"] = json.loads(r["clinical_metrics"])
                        except Exception:
                            pass
                    if isinstance(r.get("created_at"), (datetime.date, datetime.datetime)):
                        r["created_at"] = r["created_at"].isoformat()
                    records.append(r)
                return records
            except Exception as e:
                self.last_error = str(e)

        records = list(self.ehr_cache.values())
        if patient_id:
            records = [r for r in records if str(r.get("patient_id")) == str(patient_id)]
        if hospital_id:
            records = [r for r in records if r.get("hospital_id") == hospital_id]
        return sorted(records, key=lambda x: x.get("created_at", ""), reverse=True)

    def get_ehr_record(self, record_uuid: str) -> Optional[Dict[str, Any]]:
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM ehr_records WHERE record_uuid = %s LIMIT 1;", (record_uuid,))
                row = cursor.fetchone()
                cursor.close()
                conn.close()
                if row:
                    r = dict(row)
                    if isinstance(r.get("clinical_metrics"), str):
                        try:
                            r["clinical_metrics"] = json.loads(r["clinical_metrics"])
                        except Exception:
                            pass
                    if isinstance(r.get("created_at"), (datetime.date, datetime.datetime)):
                        r["created_at"] = r["created_at"].isoformat()
                    self.ehr_cache[record_uuid] = r
                    return r
            except Exception as e:
                self.last_error = str(e)
        return self.ehr_cache.get(record_uuid)

    def save_ehr_record(self, record: Dict[str, Any]) -> bool:
        uuid_str = record.get("record_uuid")
        self.ehr_cache[uuid_str] = record
        
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                metrics_json = json.dumps(record.get("clinical_metrics", {}))
                cursor.execute("""
                    INSERT INTO ehr_records 
                    (record_uuid, patient_id, doctor_id, patient_name, doctor_name, doctor_specialty, doctor_license, hospital_id, hospital_name, diagnosis, clinical_metrics, record_hash, blockchain_tx_hash, qr_code_url)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        diagnosis = VALUES(diagnosis),
                        clinical_metrics = VALUES(clinical_metrics),
                        record_hash = VALUES(record_hash),
                        blockchain_tx_hash = VALUES(blockchain_tx_hash),
                        qr_code_url = VALUES(qr_code_url);
                """, (
                    uuid_str, record.get("patient_id"), record.get("doctor_id"),
                    record.get("patient_name"), record.get("doctor_name"),
                    record.get("doctor_specialty", "General Medicine"), record.get("doctor_license"),
                    record.get("hospital_id", "HOSP-METRO-01"), record.get("hospital_name"),
                    record.get("diagnosis"), metrics_json, record.get("record_hash"),
                    record.get("blockchain_tx_hash"), record.get("qr_code_url")
                ))
                cursor.close()
                conn.close()
                return True
            except Exception as e:
                self.last_error = str(e)
                print(f"[DB] Error saving EHR to MySQL: {e}")
                return False
        return True

    # ==========================================
    # EDGE MODEL UPDATE & HEAD DOCTOR APPROVAL METHODS
    # ==========================================
    def save_edge_model_update(self, update_data: Dict[str, Any]) -> Dict[str, Any]:
        update_uuid = update_data.get("update_uuid") or f"UPDATE-{secrets.token_hex(6).upper()}"
        update_data["update_uuid"] = update_uuid
        self.edge_updates_cache[update_uuid] = update_data

        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                raw_doc_id = update_data.get("doctor_user_id") if update_data.get("doctor_user_id") is not None else update_data.get("doctor_id")
                doc_id_int = int(raw_doc_id) if str(raw_doc_id or "").isdigit() else 0
                raw_head_id = update_data.get("head_doctor_user_id") if update_data.get("head_doctor_user_id") is not None else update_data.get("head_doctor_id")
                head_id_int = int(raw_head_id) if str(raw_head_id or "").isdigit() else None
                raw_status = str(update_data.get("approval_status") or "PENDING_REVIEW").upper()
                if "APPROV" in raw_status:
                    sql_status = "APPROVED_BY_HEAD_DOCTOR"
                elif "REJECT" in raw_status:
                    sql_status = "REJECTED"
                else:
                    sql_status = "PENDING_REVIEW"
                model_hash_val = update_data.get("model_hash") or update_data.get("update_hash") or ("0x" + "0" * 64)
                cursor.execute("""
                    INSERT INTO edge_model_updates
                    (update_uuid, round_number, hospital_id, hospital_name, doctor_id, doctor_name, doctor_specialty, model_hash, samples_count, local_loss, local_accuracy, dp_epsilon, noise_sigma, head_doctor_id, head_doctor_name, head_doctor_signature_hash, approval_status, blockchain_tx_hash, central_verification_status)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE
                        head_doctor_id = VALUES(head_doctor_id),
                        head_doctor_name = VALUES(head_doctor_name),
                        head_doctor_signature_hash = VALUES(head_doctor_signature_hash),
                        approval_status = VALUES(approval_status),
                        blockchain_tx_hash = VALUES(blockchain_tx_hash),
                        central_verification_status = VALUES(central_verification_status);
                """, (
                    update_uuid, update_data.get("round_number", 1),
                    update_data.get("hospital_id", "HOSP-METRO-01"), update_data.get("hospital_name", "Metro Health"),
                    doc_id_int, update_data.get("doctor_name") or "Doctor", update_data.get("doctor_specialty", "Doctor"),
                    model_hash_val, update_data.get("samples_count", 1),
                    update_data.get("local_loss", 0.0), update_data.get("local_accuracy", 0.0),
                    update_data.get("dp_epsilon", 1.0), update_data.get("noise_sigma", 0.24),
                    head_id_int, update_data.get("head_doctor_name"),
                    update_data.get("head_doctor_signature_hash"), sql_status,
                    update_data.get("blockchain_tx_hash"), update_data.get("central_verification_status", "PENDING")
                ))
                cursor.close()
                conn.close()
            except Exception as e:
                self.last_error = str(e)
                print(f"[DB] Error saving edge update: {e}")

        return update_data

    def get_latest_edge_update(self, hospital_id: str) -> Optional[Dict[str, Any]]:
        updates = [u for u in self.edge_updates_cache.values() if u.get("hospital_id") == hospital_id]
        if updates:
            return sorted(updates, key=lambda x: x.get("created_at", ""), reverse=True)[0]
        return None

    # ==========================================
    # AUDIT LOG & FL ROUND METHODS
    # ==========================================
    def save_audit_log(self, record_uuid: str, action: str, status: str = "VERIFIED_AUTHENTIC",
                       details: str = "", performed_by: Optional[int] = None, tx_hash: Optional[str] = None) -> Dict[str, Any]:
        log_id = len(self.audit_cache) + 1
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        log_entry = {
            "id": log_id,
            "record_uuid": record_uuid,
            "action": action,
            "status": status,
            "performed_by": performed_by,
            "blockchain_tx_hash": tx_hash,
            "details": details,
            "timestamp": now_iso
        }
        self.audit_cache.append(log_entry)

        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO audit_logs (record_uuid, action, status, performed_by, blockchain_tx_hash, details)
                    VALUES (%s, %s, %s, %s, %s, %s);
                """, (record_uuid, action, status, performed_by, tx_hash, details))
                log_entry["id"] = cursor.lastrowid or log_id
                cursor.close()
                conn.close()
            except Exception as e:
                self.last_error = str(e)

        return log_entry

    def save_fl_round(self, round_number: int, global_model_hash: str, accuracy: float,
                      precision_score: Optional[float] = None, recall_score: Optional[float] = None,
                      f1_score: Optional[float] = None, tx_hash: Optional[str] = None,
                      participating_nodes: int = 4) -> Dict[str, Any]:
        fl_entry = {
            "round_number": round_number,
            "global_model_hash": global_model_hash,
            "accuracy": accuracy,
            "precision_score": precision_score,
            "recall_score": recall_score,
            "f1_score": f1_score,
            "blockchain_tx_hash": tx_hash,
            "participating_nodes": participating_nodes,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
        }
        self.fl_cache.append(fl_entry)

        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("""
                    INSERT INTO fl_rounds (round_number, global_model_hash, accuracy, precision_score, recall_score, f1_score, blockchain_tx_hash, participating_nodes)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s);
                """, (round_number, global_model_hash, accuracy, precision_score, recall_score, f1_score, tx_hash, participating_nodes))
                cursor.close()
                conn.close()
            except Exception as e:
                self.last_error = str(e)

        return fl_entry

    def get_fl_history(self) -> List[Dict[str, Any]]:
        return self.fl_cache

    # ==========================================
    # PERSISTENT SESSION & ACCOUNT SECURITY METHODS
    # ==========================================
    def _local_sessions(self):
        return not self.site.hospital and not self.is_connected and os.environ.get("SHC_ENV", "").lower() in {
            "development", "dev", "local", "test", "testing"
        }

    def create_session(self, token_hash: str, user: Dict[str, Any], expires_at: float,
                       ip_address: str = "", user_agent: str = "") -> Dict[str, Any]:
        safe_ua = (user_agent or "")[:250]
        safe_ip = (ip_address or "")[:60]
        session_obj = {
            "token_hash": token_hash,
            "user_id": user["id"],
            "user": user,
            "ip_address": safe_ip,
            "user_agent": safe_ua,
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "expires_at": float(expires_at)
        }
        if self._local_sessions():
            session_obj["last_activity_at"] = datetime.datetime.now(datetime.timezone.utc).timestamp()
            self.sessions_cache[token_hash] = session_obj
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
                cursor.execute("DELETE FROM user_sessions WHERE expires_at < %s;", (now_ts,))
                cursor.execute("""
                    INSERT INTO user_sessions (token_hash, user_id, ip_address, user_agent, expires_at, last_activity_at)
                    VALUES (%s, %s, %s, %s, %s, UNIX_TIMESTAMP(CURRENT_TIMESTAMP(6)));
                """, (token_hash, user["id"], safe_ip, safe_ua, float(expires_at)))
                cursor.close()
                conn.close()
            except Exception as e:
                self.last_error = str(e)
        return session_obj

    def get_session(self, token_hash: str) -> Optional[Dict[str, Any]]:
        now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
        cached = self.sessions_cache.get(token_hash) if self._local_sessions() else None
        if cached:
            if (cached["expires_at"] <= now_ts or
                    now_ts - cached.get("last_activity_at", 0) > session_idle_tracker.idle_timeout_seconds):
                self.delete_session(token_hash)
                return None
            cached["last_activity_at"] = now_ts
            return cached
        if self.is_connected:
            try:
                # Serialize checks across processes. Older rows age from their original issue time.
                with closing(self._get_raw_connection()) as conn, closing(conn.cursor()) as cursor:
                    cursor.execute("START TRANSACTION")
                    try:
                        cursor.execute("""SELECT *, UNIX_TIMESTAMP(CURRENT_TIMESTAMP(6)) AS db_now,
                            COALESCE(last_activity_at, UNIX_TIMESTAMP(created_at)) AS last_seen
                            FROM user_sessions WHERE token_hash=%s FOR UPDATE""", (token_hash,))
                        row = cursor.fetchone()
                        if not row:
                            conn.rollback()
                            return None
                        now_ts = float(row["db_now"])
                        if (float(row["expires_at"]) <= now_ts or row["last_seen"] is None or
                                now_ts - float(row["last_seen"]) > session_idle_tracker.idle_timeout_seconds):
                            cursor.execute("DELETE FROM user_sessions WHERE token_hash=%s", (token_hash,))
                            conn.commit()
                            return None
                        cursor.execute("""UPDATE user_sessions SET last_activity_at=GREATEST(
                            COALESCE(last_activity_at,0),%s) WHERE token_hash=%s""", (now_ts, token_hash))
                        conn.commit()
                    except Exception:
                        conn.rollback()
                        raise
                user_row = self.get_user_by_id(int(row["user_id"]))
                if not user_row:
                    return None
                safe_user = {
                    key: user_row.get(key)
                    for key in ("id", "name", "email", "role", "hospital_id", "hospital_name", "specialty", "license_number", "is_head_doctor", "doctor_hash", "is_verified", "mfa_enabled")
                }
                safe_user["hospital_name"] = safe_user.get("hospital_name") or "Metro Health General Hospital"
                safe_user["specialty"] = safe_user.get("specialty") or "General Medicine"
                safe_user["mfa_enabled"] = bool(safe_user.get("mfa_enabled", False))
                session_obj = {
                    "token_hash": token_hash,
                    "user_id": safe_user["id"],
                    "user": safe_user,
                    "ip_address": row.get("ip_address") or "",
                    "user_agent": row.get("user_agent") or "",
                    "created_at": row["created_at"].isoformat() if isinstance(row.get("created_at"), (datetime.date, datetime.datetime)) else str(row.get("created_at") or ""),
                    "expires_at": float(row["expires_at"])
                }
                if self._local_sessions():
                    self.sessions_cache[token_hash] = session_obj
                return session_obj
            except Exception as e:
                self.last_error = str(e)
        return None

    def delete_session(self, token_hash: str) -> bool:
        self.sessions_cache.pop(token_hash, None)
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("DELETE FROM user_sessions WHERE token_hash = %s;", (token_hash,))
                cursor.close()
                conn.close()
            except Exception as e:
                self.last_error = str(e)
                return False
            return True
        return self._local_sessions()

    def delete_other_sessions(self, user_id: int, keep_token_hash: Optional[str] = None) -> int:
        removed = 0
        for th in list(self.sessions_cache.keys()):
            s = self.sessions_cache.get(th)
            if s and int(s.get("user_id", -1)) == int(user_id) and th != keep_token_hash:
                self.sessions_cache.pop(th, None)
                removed += 1
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                if keep_token_hash:
                    cursor.execute("DELETE FROM user_sessions WHERE user_id = %s AND token_hash <> %s;", (user_id, keep_token_hash))
                else:
                    cursor.execute("DELETE FROM user_sessions WHERE user_id = %s;", (user_id,))
                removed = max(removed, cursor.rowcount or 0)
                cursor.close()
                conn.close()
            except Exception as e:
                self.last_error = str(e)
        return removed

    def list_user_sessions(self, user_id: int, current_token_hash: str = "") -> List[Dict[str, Any]]:
        now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
        items: List[Dict[str, Any]] = []
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT token_hash, ip_address, user_agent, created_at, expires_at FROM user_sessions WHERE user_id = %s AND expires_at > UNIX_TIMESTAMP() AND COALESCE(last_activity_at, UNIX_TIMESTAMP(created_at)) >= UNIX_TIMESTAMP() - %s ORDER BY created_at DESC LIMIT 20;", (user_id, session_idle_tracker.idle_timeout_seconds))
                rows = cursor.fetchall()
                cursor.close()
                conn.close()
                for r in rows:
                    items.append({
                        "session_id": r["token_hash"][:10],
                        "ip_address": r.get("ip_address") or "unknown",
                        "user_agent": r.get("user_agent") or "Browser",
                        "created_at": r["created_at"].isoformat() if isinstance(r.get("created_at"), (datetime.date, datetime.datetime)) else str(r.get("created_at") or ""),
                        "is_current": (r["token_hash"] == current_token_hash)
                    })
                return items
            except Exception as e:
                self.last_error = str(e)
        for th, s in self.sessions_cache.items():
            if (int(s.get("user_id", -1)) == int(user_id) and s.get("expires_at", 0) > now_ts
                    and now_ts - s.get("last_activity_at", 0) <= session_idle_tracker.idle_timeout_seconds):
                items.append({
                    "session_id": th[:10],
                    "ip_address": s.get("ip_address") or "unknown",
                    "user_agent": s.get("user_agent") or "Browser",
                    "created_at": s.get("created_at") or "",
                    "is_current": (th == current_token_hash)
                })
        return items

    def replace_password_and_revoke(self, user_id, previous_hash, replacement_hash):
        """Commit the new password and invalidate outstanding credentials together."""
        if self._local_sessions():
            user = self.users_by_id.get(user_id)
            if not user or user.get("password_hash") != previous_hash:
                return None
            self.update_user_password(user_id, replacement_hash)
            for cache in (self.reset_tokens_cache, self.mfa_challenges_cache):
                for token, item in list(cache.items()):
                    if item["user_id"] == user_id:
                        cache.pop(token, None)
            return self.delete_other_sessions(user_id)
        if not self.is_connected:
            return None
        try:
            with closing(self._get_raw_connection()) as conn, closing(conn.cursor()) as cur:
                cur.execute("START TRANSACTION")
                try:
                    cur.execute("""UPDATE users SET password_hash=%s, password_changed_at=CURRENT_TIMESTAMP,
                                   failed_login_attempts=0, locked_until=NULL
                                   WHERE id=%s AND BINARY password_hash=%s""",
                                (replacement_hash, user_id, previous_hash))
                    if cur.rowcount != 1:
                        conn.rollback()
                        return None
                    cur.execute("DELETE FROM user_sessions WHERE user_id=%s", (user_id,))
                    count = cur.rowcount
                    cur.execute("DELETE FROM password_reset_tokens WHERE user_id=%s", (user_id,))
                    cur.execute("DELETE FROM mfa_challenges WHERE user_id=%s", (user_id,))
                    conn.commit()
                    return count
                except Exception:
                    conn.rollback()
                    raise
        except Exception as exc:
            self.last_error = type(exc).__name__
            return None

    def update_user_password(self, user_id: int, new_password_hash: str) -> bool:
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if user_id in self.users_by_id:
            self.users_by_id[user_id]["password_hash"] = new_password_hash
            self.users_by_id[user_id]["password_changed_at"] = now_iso
            em = self.users_by_id[user_id].get("email")
            if em and em in self.users_cache:
                self.users_cache[em]["password_hash"] = new_password_hash
                self.users_cache[em]["password_changed_at"] = now_iso
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("UPDATE users SET password_hash = %s, password_changed_at = CURRENT_TIMESTAMP WHERE id = %s;", (new_password_hash, user_id))
                cursor.close()
                conn.close()
                return True
            except Exception as e:
                self.last_error = str(e)
                return False
        return True

    def update_user_mfa(self, user_id: int, mfa_enabled: bool, mfa_secret: Optional[str]) -> bool:
        if user_id in self.users_by_id:
            self.users_by_id[user_id]["mfa_enabled"] = mfa_enabled
            self.users_by_id[user_id]["mfa_secret"] = mfa_secret
            em = self.users_by_id[user_id].get("email")
            if em and em in self.users_cache:
                self.users_cache[em]["mfa_enabled"] = mfa_enabled
                self.users_cache[em]["mfa_secret"] = mfa_secret
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("UPDATE users SET mfa_enabled = %s, mfa_secret = %s WHERE id = %s;", (bool(mfa_enabled), mfa_secret, user_id))
                cursor.close()
                conn.close()
                return True
            except Exception as e:
                self.last_error = str(e)
                return False
        return True

    def create_password_reset_token(self, token_hash: str, user_id: int, expires_at: float) -> bool:
        # Invalidate any previous unused tokens for this user
        for th, rec in list(self.reset_tokens_cache.items()):
            if int(rec.get("user_id", -1)) == int(user_id):
                self.reset_tokens_cache.pop(th, None)
        self.reset_tokens_cache[token_hash] = {
            "token_hash": token_hash,
            "user_id": int(user_id),
            "expires_at": float(expires_at),
            "used": False
        }
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
                cursor.execute("DELETE FROM password_reset_tokens WHERE expires_at < %s OR used = TRUE;", (now_ts,))
                cursor.execute("UPDATE password_reset_tokens SET used = TRUE WHERE user_id = %s AND used = FALSE;", (user_id,))
                cursor.execute(
                    "INSERT INTO password_reset_tokens (token_hash, user_id, expires_at, used) VALUES (%s, %s, %s, FALSE);",
                    (token_hash, user_id, float(expires_at))
                )
                cursor.close()
                conn.close()
                return True
            except Exception as e:
                self.last_error = str(e)
                return False
        return True

    def consume_password_reset_token(self, token_hash: str) -> Optional[int]:
        """Atomically verifies and marks a single-use reset token consumed. Returns user_id or None."""
        now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT user_id, expires_at, used FROM password_reset_tokens WHERE token_hash = %s LIMIT 1;",
                    (token_hash,)
                )
                row = cursor.fetchone()
                if not row or bool(row.get("used")) or float(row["expires_at"]) < now_ts:
                    cursor.close()
                    conn.close()
                    return None
                cursor.execute(
                    "UPDATE password_reset_tokens SET used = TRUE WHERE token_hash = %s AND used = FALSE;",
                    (token_hash,)
                )
                updated = cursor.rowcount or 0
                cursor.close()
                conn.close()
                if updated == 0:
                    return None
                self.reset_tokens_cache.pop(token_hash, None)
                return int(row["user_id"])
            except Exception as e:
                self.last_error = str(e)
                return None
        rec = self.reset_tokens_cache.get(token_hash)
        if not rec or rec.get("used") or float(rec.get("expires_at", 0)) < now_ts:
            return None
        rec["used"] = True
        return int(rec["user_id"])

    # ==========================================
    # DB-BACKED LOGIN LOCKOUT, MFA CHALLENGES & RECOVERY CODES
    # ==========================================
    def get_user_lockout_remaining(self, user_id: int) -> int:
        now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT locked_until FROM users WHERE id = %s LIMIT 1;", (user_id,))
                row = cursor.fetchone()
                cursor.close()
                conn.close()
                if row and row.get("locked_until"):
                    rem = int(float(row["locked_until"]) - now_ts)
                    return max(0, rem)
                return 0
            except Exception as e:
                self.last_error = str(e)
        u = self.users_by_id.get(user_id)
        if u and u.get("locked_until"):
            return max(0, int(float(u["locked_until"]) - now_ts))
        return 0

    def record_db_login_failure(self, user_id: int, max_attempts: int = 5, lockout_seconds: int = 900) -> Dict[str, Any]:
        now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
        attempts = 1
        locked_until = None
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT failed_login_attempts, locked_until FROM users WHERE id = %s LIMIT 1;", (user_id,))
                row = cursor.fetchone()
                prev = int(row.get("failed_login_attempts") or 0) if row else 0
                prev_lock = float(row["locked_until"]) if (row and row.get("locked_until")) else 0.0
                if prev_lock and prev_lock < now_ts:
                    prev = 0
                attempts = prev + 1
                if attempts >= max_attempts:
                    locked_until = now_ts + lockout_seconds
                cursor.execute(
                    "UPDATE users SET failed_login_attempts = %s, locked_until = %s WHERE id = %s;",
                    (attempts, locked_until, user_id)
                )
                cursor.close()
                conn.close()
            except Exception as e:
                self.last_error = str(e)
        else:
            u = self.users_by_id.get(user_id)
            if u:
                prev = int(u.get("failed_login_attempts") or 0)
                if u.get("locked_until") and float(u["locked_until"]) < now_ts:
                    prev = 0
                attempts = prev + 1
                if attempts >= max_attempts:
                    locked_until = now_ts + lockout_seconds
                u["failed_login_attempts"] = attempts
                u["locked_until"] = locked_until
        return {
            "locked": locked_until is not None,
            "retry_after": lockout_seconds if locked_until else 0,
            "remaining": max(0, max_attempts - attempts)
        }

    def clear_db_login_lockout(self, user_id: int) -> None:
        if user_id in self.users_by_id:
            self.users_by_id[user_id]["failed_login_attempts"] = 0
            self.users_by_id[user_id]["locked_until"] = None
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE id = %s;", (user_id,))
                cursor.close()
                conn.close()
            except Exception as e:
                self.last_error = str(e)

    def create_mfa_challenge(self, challenge_hash: str, user_id: int, challenge_type: str,
                             expires_at: float, secret_encrypted: Optional[str] = None, ip_address: str = "") -> None:
        safe_ip = (ip_address or "")[:60]
        if challenge_type == "setup":
            for ch, rec in list(self.mfa_challenges_cache.items()):
                if int(rec.get("user_id", -1)) == int(user_id) and rec.get("challenge_type") == "setup":
                    self.mfa_challenges_cache.pop(ch, None)
        self.mfa_challenges_cache[challenge_hash] = {
            "challenge_hash": challenge_hash,
            "user_id": int(user_id),
            "challenge_type": challenge_type,
            "secret_encrypted": secret_encrypted,
            "ip_address": safe_ip,
            "expires_at": float(expires_at),
            "used": False
        }
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
                cursor.execute("DELETE FROM mfa_challenges WHERE expires_at < %s OR used = TRUE;", (now_ts,))
                if challenge_type == "setup":
                    cursor.execute("UPDATE mfa_challenges SET used = TRUE WHERE user_id = %s AND challenge_type = 'setup' AND used = FALSE;", (user_id,))
                cursor.execute(
                    "INSERT INTO mfa_challenges (challenge_hash, user_id, challenge_type, secret_encrypted, ip_address, expires_at, used) VALUES (%s, %s, %s, %s, %s, %s, FALSE);",
                    (challenge_hash, user_id, challenge_type, secret_encrypted, safe_ip, float(expires_at))
                )
                cursor.close()
                conn.close()
            except Exception as e:
                self.last_error = str(e)

    def get_mfa_challenge(self, challenge_hash: str, challenge_type: str = "login") -> Optional[Dict[str, Any]]:
        now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT * FROM mfa_challenges WHERE challenge_hash = %s AND challenge_type = %s AND used = FALSE LIMIT 1;",
                    (challenge_hash, challenge_type)
                )
                row = cursor.fetchone()
                cursor.close()
                conn.close()
                if not row or float(row["expires_at"]) < now_ts:
                    return None
                return dict(row)
            except Exception as e:
                self.last_error = str(e)
        rec = self.mfa_challenges_cache.get(challenge_hash)
        if not rec or rec.get("used") or rec.get("challenge_type") != challenge_type or float(rec.get("expires_at", 0)) < now_ts:
            return None
        return rec

    def get_latest_mfa_setup_challenge(self, user_id: int) -> Optional[Dict[str, Any]]:
        now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute(
                    "SELECT * FROM mfa_challenges WHERE user_id = %s AND challenge_type = 'setup' AND used = FALSE AND expires_at >= %s ORDER BY id DESC LIMIT 1;",
                    (user_id, now_ts)
                )
                row = cursor.fetchone()
                cursor.close()
                conn.close()
                return dict(row) if row else None
            except Exception as e:
                self.last_error = str(e)
        candidates = [
            r for r in self.mfa_challenges_cache.values()
            if int(r.get("user_id", -1)) == int(user_id) and r.get("challenge_type") == "setup"
            and not r.get("used") and float(r.get("expires_at", 0)) >= now_ts
        ]
        return candidates[-1] if candidates else None

    def consume_mfa_challenge(self, challenge_hash: str) -> bool:
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("UPDATE mfa_challenges SET used = TRUE WHERE challenge_hash = %s AND used = FALSE;", (challenge_hash,))
                ok = (cursor.rowcount or 0) > 0
                cursor.close()
                conn.close()
                self.mfa_challenges_cache.pop(challenge_hash, None)
                return ok
            except Exception as e:
                self.last_error = str(e)
                return False
        rec = self.mfa_challenges_cache.get(challenge_hash)
        if not rec or rec.get("used"):
            return False
        rec["used"] = True
        return True

    def set_mfa_recovery_hashes(self, user_id: int, hashes: List[str]) -> bool:
        if user_id in self.users_by_id:
            self.users_by_id[user_id]["mfa_recovery_hashes"] = list(hashes)
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("UPDATE users SET mfa_recovery_hashes = %s WHERE id = %s;", (json.dumps(hashes), user_id))
                cursor.close()
                conn.close()
                return True
            except Exception as e:
                self.last_error = str(e)
                return False
        return True

    def consume_mfa_recovery_code(self, user_id: int, code_hash: str) -> bool:
        raw_hashes: List[str] = []
        if self.is_connected:
            try:
                conn = self._get_raw_connection()
                cursor = conn.cursor()
                cursor.execute("SELECT mfa_recovery_hashes FROM users WHERE id = %s LIMIT 1;", (user_id,))
                row = cursor.fetchone()
                val = row.get("mfa_recovery_hashes") if row else None
                if isinstance(val, str):
                    raw_hashes = json.loads(val)
                elif isinstance(val, list):
                    raw_hashes = val
                match_idx = next((i for i, h in enumerate(raw_hashes) if hmac.compare_digest(h, code_hash)), None)
                if match_idx is None:
                    cursor.close()
                    conn.close()
                    return False
                raw_hashes.pop(match_idx)
                cursor.execute("UPDATE users SET mfa_recovery_hashes = %s WHERE id = %s;", (json.dumps(raw_hashes), user_id))
                cursor.close()
                conn.close()
                if user_id in self.users_by_id:
                    self.users_by_id[user_id]["mfa_recovery_hashes"] = list(raw_hashes)
                return True
            except Exception as e:
                self.last_error = str(e)
                return False
        u = self.users_by_id.get(user_id)
        if not u:
            return False
        raw_hashes = list(u.get("mfa_recovery_hashes") or [])
        match_idx = next((i for i, h in enumerate(raw_hashes) if hmac.compare_digest(h, code_hash)), None)
        if match_idx is None:
            return False
        raw_hashes.pop(match_idx)
        u["mfa_recovery_hashes"] = raw_hashes
        return True

    def probe_database(self) -> bool:
        """Read-only probe. Never initialize a schema or seed data on a health request."""
        if not self.is_connected:
            return False
        try:
            conn = self._get_raw_connection()
            try:
                cursor = conn.cursor()
                try:
                    cursor.execute("SELECT 1")
                    return bool(cursor.fetchone())
                finally:
                    cursor.close()
            finally:
                conn.close()
        except Exception:
            return False

    def get_status(self) -> Dict[str, Any]:
        if not self.is_connected:
            self.init_database()

        status = {
            "connected": self.is_connected,
            "driver": self.driver,
            "mode": "MySQL Persistent Database" if self.is_connected else "Resilient In-Memory Fallback",
            "host": self.host,
            "port": self.port,
            "database": self.database,
            "user": self.user,
            "total_hospitals": len(self.hospitals_cache),
            "total_users": len(self.users_cache),
            "total_records": len(self.ehr_cache),
            "total_audit_logs": len(self.audit_cache),
            "total_fl_rounds": len(self.fl_cache),
            "last_error": self.last_error
        }
        return status

# Singleton instance
db_service = DatabaseService()
