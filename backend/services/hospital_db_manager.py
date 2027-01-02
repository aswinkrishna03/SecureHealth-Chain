"""
SecureHealth Chain - Isolated Per-Hospital EHR Database Manager
Creates and manages ONE physically separate SQLite database file per hospital:
    backend/data/hospitals/<hospital_id>.db
and one isolated report uploads folder per hospital:
    backend/data/hospitals/<hospital_id>_uploads/

Raw patient EHR records, version history, patient profile details, uploaded medical
reports, and local training cohorts live STRICTLY inside each hospital's own DB.
The Central Research / FL Server NEVER receives raw patient records from these DBs.
"""

import datetime
import hashlib
import json
import os
import re
import sqlite3
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

_fl_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "fl_core"))
if _fl_dir not in sys.path:
    sys.path.insert(0, _fl_dir)

from common import (
    HOSPITAL_TO_UCI_COHORT,
    RDP_ORDERS,
    compute_step_rdp_vector,
    encode_clinical_record,
    epsilon_from_rdp_vector,
    load_real_cohort_for_hospital,
)

DATA_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "hospitals"))
ALLOWED_REPORT_EXTS = {".pdf", ".png", ".jpg", ".jpeg", ".txt", ".csv"}
MAX_REPORT_BYTES = 5 * 1024 * 1024  # 5 MB
REPORT_ENC_MAGIC = b"SHFILE1"  # legacy v1 format (read-only backward compatibility)
DEFAULT_RETENTION_DAYS = 2555  # 7-year default clinical retention policy (configurable)

from .site_scope import Site
from . import clinical_journal
from .key_manager import ENVELOPE_MAGIC, HospitalKeyManager, hospital_key_manager
from .malware_scanner import (
    MalwareDetectedError,
    quarantine_file,
    scan_document_bytes,
    strip_image_metadata,
)


def _encrypt_report_bytes(hospital_id: str, plaintext: bytes, km: Optional[HospitalKeyManager] = None, report_uuid: str = "") -> bytes:
    """Encrypts uploaded medical documents using per-hospital envelope AES-256-GCM (SHENV2)."""
    mgr = km or hospital_key_manager
    return mgr.encrypt_envelope(hospital_id, plaintext, aad=f"report:{report_uuid}".encode("utf-8"))


def _decrypt_report_bytes(hospital_id: str, stored_bytes: bytes, km: Optional[HospitalKeyManager] = None, report_uuid: str = "") -> bytes:
    mgr = km or hospital_key_manager
    if stored_bytes.startswith(ENVELOPE_MAGIC):
        return mgr.decrypt_envelope(hospital_id, stored_bytes, aad=f"report:{report_uuid}".encode("utf-8"))
    if stored_bytes.startswith(REPORT_ENC_MAGIC):
        # Legacy v1 read-only compatibility (no new SHFILE1 files are ever written)
        raise ValueError("Legacy SHFILE1 format encountered; re-upload or migrate under SHENV2 KMS.")
    return stored_bytes


def _validate_file_structure(ext: str, content_bytes: bytes) -> None:
    """Validates actual file structure beyond extension/magic bytes (PDF EOF, image decode)."""
    if ext in (".png", ".jpg", ".jpeg"):
        try:
            import io
            from PIL import Image
            with Image.open(io.BytesIO(content_bytes)) as img:
                img.verify()
        except Exception as exc:
            raise ValueError(f"Corrupt or invalid image payload: {exc}") from exc
    if ext == ".pdf":
        if b"%%EOF" not in content_bytes[-2048:] and b"endobj" not in content_bytes:
            raise ValueError("Malformed PDF document (missing EOF/object structure).")


def _validate_file_magic(ext: str, content_bytes: bytes) -> None:
    """Rejects disguised executables/scripts by verifying actual file magic bytes."""
    if not content_bytes:
        raise ValueError("Uploaded file is empty.")
    if content_bytes[:2] == b"MZ" or content_bytes[:4] == b"\x7fELF":
        raise ValueError("Executable binaries are strictly prohibited.")
    if ext == ".pdf" and not content_bytes.startswith(b"%PDF-"):
        raise ValueError("Invalid PDF file (missing %PDF- header).")
    if ext == ".png" and not content_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("Invalid PNG image (magic header mismatch).")
    if ext in (".jpg", ".jpeg") and not content_bytes.startswith(b"\xff\xd8\xff"):
        raise ValueError("Invalid JPEG image (magic header mismatch).")
    if ext in (".txt", ".csv"):
        if b"\x00" in content_bytes:
            raise ValueError("Invalid text/CSV file (binary null bytes detected).")
        try:
            content_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Text/CSV file must be valid UTF-8.") from exc


def _safe_id(hospital_id: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_-]", "", str(hospital_id or "").strip())
    if not clean:
        raise ValueError("Invalid hospital_id")
    return clean


class HospitalDatabaseManager:
    def __init__(self, root_dir: str = DATA_ROOT, key_manager: Optional[HospitalKeyManager] = None):
        self.site = Site.from_env(os.environ)
        self.root_dir = root_dir
        self.key_manager: HospitalKeyManager = key_manager or hospital_key_manager
        if self.site.hospital:
            self.key_manager.get_active_dek(self.site.hospital)
        os.makedirs(self.root_dir, exist_ok=True)
        # Non-demo portals initialize hospital stores on demand. Creating empty
        # cohort files on import would make dry-run discovery see phantom identities.
        if (os.getenv("SHC_ENV", "").lower() in {"dev", "development", "local"}
                and os.getenv("ENABLE_DEMO_SEED") == "1" and os.getenv("DISABLE_DEMO_SEED") != "1"):
            for hid in HOSPITAL_TO_UCI_COHORT:
                self.ensure_hospital_db(hid)

    def quarantine_dir(self, hospital_id: str) -> str:
        self.site.require(hospital_id)
        d = os.path.join(self.root_dir, f"{_safe_id(hospital_id)}_quarantine")
        os.makedirs(d, exist_ok=True)
        return d

    def db_path(self, hospital_id: str) -> str:
        self.site.require(hospital_id)
        return os.path.join(self.root_dir, f"{_safe_id(hospital_id)}.db")

    def uploads_dir(self, hospital_id: str) -> str:
        self.site.require(hospital_id)
        d = os.path.join(self.root_dir, f"{_safe_id(hospital_id)}_uploads")
        os.makedirs(d, exist_ok=True)
        return d

    def _connect(self, hospital_id: str) -> sqlite3.Connection:
        conn = self.site.open_sqlite(self.db_path(hospital_id), "clinical")
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def ensure_hospital_db(self, hospital_id: str) -> str:
        self.site.require(hospital_id)
        hid = _safe_id(hospital_id)
        path = self.db_path(hid)
        conn = self._connect(hid)
        try:
            conn.executescript(clinical_journal.SCHEMA)
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS ehr_records (
                    record_uuid TEXT PRIMARY KEY,
                    patient_id INTEGER NOT NULL,
                    doctor_id INTEGER NOT NULL,
                    patient_name TEXT,
                    doctor_name TEXT,
                    doctor_specialty TEXT,
                    doctor_license TEXT,
                    hospital_id TEXT NOT NULL,
                    hospital_name TEXT NOT NULL,
                    diagnosis TEXT NOT NULL,
                    clinical_metrics_json TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    blockchain_tx_hash TEXT,
                    qr_code_url TEXT,
                    version INTEGER DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ehr_versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_uuid TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    diagnosis TEXT NOT NULL,
                    clinical_metrics_json TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    blockchain_tx_hash TEXT,
                    updated_by_doctor_id INTEGER,
                    updated_by_name TEXT,
                    change_note TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS patient_profiles (
                    patient_id INTEGER PRIMARY KEY,
                    full_name TEXT,
                    phone TEXT DEFAULT '',
                    date_of_birth TEXT DEFAULT '',
                    blood_group TEXT DEFAULT '',
                    allergies TEXT DEFAULT '',
                    emergency_contact TEXT DEFAULT '',
                    address TEXT DEFAULT '',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS patient_reports (
                    report_uuid TEXT PRIMARY KEY,
                    patient_id INTEGER NOT NULL,
                    hospital_id TEXT NOT NULL,
                    original_filename TEXT NOT NULL,
                    stored_filename TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    file_hash TEXT NOT NULL,
                    blockchain_tx_hash TEXT,
                    report_type TEXT DEFAULT 'Lab Report',
                    notes TEXT DEFAULT '',
                    uploaded_by INTEGER,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS local_training_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    raw_features_json TEXT NOT NULL,
                    target INTEGER NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS privacy_budget_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    round_label TEXT NOT NULL,
                    epsilon_spent REAL NOT NULL,
                    noise_multiplier REAL NOT NULL,
                    steps INTEGER NOT NULL,
                    delta REAL NOT NULL,
                    rdp_vector_json TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS adopted_global_models (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    round_number INTEGER NOT NULL,
                    global_model_hash TEXT NOT NULL,
                    blockchain_tx_hash TEXT,
                    blockchain_block INTEGER,
                    verified_hash_match INTEGER NOT NULL,
                    model_json TEXT NOT NULL,
                    adopted_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS patient_consents (
                    patient_id INTEGER PRIMARY KEY,
                    research_consent INTEGER NOT NULL DEFAULT 0,
                    record_sharing_consent INTEGER NOT NULL DEFAULT 0,
                    consent_version TEXT NOT NULL DEFAULT '1.0',
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS break_glass_events (
                    event_uuid TEXT PRIMARY KEY,
                    doctor_id INTEGER NOT NULL,
                    doctor_name TEXT NOT NULL,
                    patient_id INTEGER NOT NULL,
                    hospital_id TEXT NOT NULL,
                    justification TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS patient_consent_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    patient_id INTEGER NOT NULL,
                    research_consent INTEGER NOT NULL,
                    record_sharing_consent INTEGER NOT NULL,
                    consent_version TEXT NOT NULL,
                    purpose TEXT NOT NULL,
                    action TEXT NOT NULL,
                    hospital_id TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS legal_holds (
                    target_uuid TEXT PRIMARY KEY,
                    target_type TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    set_by INTEGER,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS deletion_requests (
                    request_uuid TEXT PRIMARY KEY,
                    patient_id INTEGER NOT NULL,
                    target_type TEXT NOT NULL,
                    target_uuid TEXT NOT NULL,
                    reason TEXT,
                    status TEXT NOT NULL,
                    policy_note TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ehr_outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    record_uuid TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    chain_key TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    doctor_chain_id TEXT,
                    hospital_id TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL DEFAULT 5,
                    last_error TEXT,
                    tx_hash TEXT,
                    block_number INTEGER,
                    next_retry_at REAL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_ehr_outbox_status_retry
                    ON ehr_outbox (status, next_retry_at);
                CREATE TABLE IF NOT EXISTS fhir_imports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    patient_id INTEGER NOT NULL,
                    bundle_fingerprint TEXT NOT NULL,
                    bundle_id TEXT,
                    record_uuid TEXT NOT NULL,
                    source_patient_name TEXT,
                    observations_json TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE (patient_id, bundle_fingerprint)
                );
            """)
            # Safe schema migration for existing SQLite hospital DBs
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(privacy_budget_log);").fetchall()}
            if "rdp_vector_json" not in cols:
                conn.execute("ALTER TABLE privacy_budget_log ADD COLUMN rdp_vector_json TEXT;")
            if "target_epsilon" not in cols:
                conn.execute("ALTER TABLE privacy_budget_log ADD COLUMN target_epsilon REAL;")

            # Phase 17E: Patient report review & training eligibility lifecycle columns (additive!)
            rcols = {r["name"] for r in conn.execute("PRAGMA table_info(patient_reports);").fetchall()}
            for col_def in (
                ("review_status", "TEXT DEFAULT 'PENDING_DOCTOR_REVIEW'"),
                ("eligibility_status", "TEXT DEFAULT 'LABEL_PENDING'"),
                ("structured_features_json", "TEXT"),
                ("confirmed_target", "INTEGER"),
                ("reviewed_by_doctor_id", "TEXT"),
                ("reviewed_by_name", "TEXT"),
                ("review_notes", "TEXT"),
                ("reviewed_at", "TEXT"),
                ("consent_version_at_review", "TEXT"),
                ("provenance_ehr_uuid", "TEXT"),
            ):
                if col_def[0] not in rcols:
                    conn.execute(f"ALTER TABLE patient_reports ADD COLUMN {col_def[0]} {col_def[1]};")

            # Phase 17E: Patient-level provenance & deduplication on local_training_samples
            scols = {r["name"] for r in conn.execute("PRAGMA table_info(local_training_samples);").fetchall()}
            for col_def in (
                ("patient_id", "INTEGER"),
                ("source_report_uuid", "TEXT"),
                ("consent_version", "TEXT"),
            ):
                if col_def[0] not in scols:
                    conn.execute(f"ALTER TABLE local_training_samples ADD COLUMN {col_def[0]} {col_def[1]};")

            # Phase 17H: Independent hospital model selection, decision status & rollback tracking
            mcols = {r["name"] for r in conn.execute("PRAGMA table_info(adopted_global_models);").fetchall()}
            for col_def in (
                ("decision_status", "TEXT DEFAULT 'ACCEPTED'"),
                ("decision_reason", "TEXT"),
                ("policy_json", "TEXT"),
                ("is_active", "INTEGER DEFAULT 0"),
                ("decided_by", "TEXT"),
            ):
                if col_def[0] not in mcols:
                    conn.execute(f"ALTER TABLE adopted_global_models ADD COLUMN {col_def[0]} {col_def[1]};")
            # Seed real clinical cohort ONCE per isolated hospital DB (zero fabricated rows)
            cnt = conn.execute("SELECT COUNT(*) AS c FROM local_training_samples;").fetchone()["c"]
            if not self.site.hospital and cnt == 0:
                real_rows = load_real_cohort_for_hospital(hid)
                now = datetime.datetime.now(datetime.timezone.utc).isoformat()
                if real_rows:
                    conn.executemany(
                        "INSERT INTO local_training_samples (source, raw_features_json, target, created_at) VALUES (?, ?, ?, ?);",
                        [(r.get("source", hid), json.dumps(r), int(r["target"]), now) for r in real_rows],
                    )
            conn.commit()
        finally:
            conn.close()
        return path

    # ==========================================
    # EHR RECORDS (CREATE, UPDATE, LIST, VERSIONING)
    # ==========================================
    def _row_to_ehr(self, row: sqlite3.Row) -> Dict[str, Any]:
        hid = row["hospital_id"]
        dec_name = self.key_manager.decrypt_field(hid, row["patient_name"] or "", "patient_name")
        dec_diag = self.key_manager.decrypt_field(hid, row["diagnosis"] or "", "diagnosis")
        dec_metrics_raw = self.key_manager.decrypt_field(hid, row["clinical_metrics_json"] or "{}", "clinical_metrics")
        return {
            "record_uuid": row["record_uuid"],
            "patient_id": row["patient_id"],
            "doctor_id": row["doctor_id"],
            "patient_name": dec_name,
            "doctor_name": row["doctor_name"],
            "doctor_specialty": row["doctor_specialty"],
            "doctor_license": row["doctor_license"],
            "hospital_id": hid,
            "hospital_name": row["hospital_name"],
            "diagnosis": dec_diag,
            "clinical_metrics": json.loads(dec_metrics_raw or "{}"),
            "record_hash": row["record_hash"],
            "blockchain_tx_hash": row["blockchain_tx_hash"],
            "qr_code_url": row["qr_code_url"],
            "version": row["version"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def save_ehr(self, hospital_id: str, record: Dict[str, Any], change_note: str = "Initial record", *, connection=None) -> Dict[str, Any]:
        if connection is None:
            self.ensure_hospital_db(hospital_id)
        now = record.get("created_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()
        enc_name = self.key_manager.encrypt_field(hospital_id, str(record.get("patient_name") or ""), "patient_name")
        enc_diag = self.key_manager.encrypt_field(hospital_id, str(record["diagnosis"]), "diagnosis")
        enc_metrics = self.key_manager.encrypt_field(hospital_id, json.dumps(record.get("clinical_metrics") or {}), "clinical_metrics")
        conn = connection if connection is not None else self._connect(hospital_id)
        try:
            conn.execute("""
                INSERT INTO ehr_records (
                    record_uuid, patient_id, doctor_id, patient_name, doctor_name,
                    doctor_specialty, doctor_license, hospital_id, hospital_name,
                    diagnosis, clinical_metrics_json, record_hash, blockchain_tx_hash,
                    qr_code_url, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?);
            """, (
                record["record_uuid"], int(record["patient_id"]), int(record["doctor_id"]),
                enc_name, record.get("doctor_name"),
                record.get("doctor_specialty", "General Medicine"), record.get("doctor_license"),
                hospital_id, record.get("hospital_name", hospital_id),
                enc_diag, enc_metrics,
                record["record_hash"], record.get("blockchain_tx_hash"),
                record.get("qr_code_url"), now, now,
            ))
            conn.execute("""
                INSERT INTO ehr_versions (
                    record_uuid, version, diagnosis, clinical_metrics_json, record_hash,
                    blockchain_tx_hash, updated_by_doctor_id, updated_by_name, change_note, created_at
                ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                record["record_uuid"], enc_diag, enc_metrics,
                record["record_hash"], record.get("blockchain_tx_hash"),
                int(record["doctor_id"]), record.get("doctor_name"), change_note, now,
            ))
            if connection is None:
                conn.commit()
        finally:
            if connection is None:
                conn.close()
        record["version"] = 1
        record["updated_at"] = now
        return record

    def update_ehr(self, hospital_id: str, record_uuid: str, diagnosis: str,
                   clinical_metrics: Dict[str, Any], new_hash: str, tx_hash: str,
                   qr_url: str, updated_by_id: int, updated_by_name: str,
                   change_note: str = "Updated by attending clinician", expected_version: Optional[int] = None, *, connection=None) -> Optional[Dict[str, Any]]:
        if connection is None:
            self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = connection if connection is not None else self._connect(hospital_id)
        try:
            if connection is None:
                conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("SELECT * FROM ehr_records WHERE record_uuid = ?;", (record_uuid,)).fetchone()
            if not existing or (expected_version is not None and existing["version"] != expected_version):
                return None
            if self.site.hospital:
                if expected_version is None:
                    raise ValueError("Specify the version being corrected.")
                change_note = self.key_manager.encrypt_field(hospital_id, change_note, "change_note")
            new_ver = int(existing["version"] or 1) + 1
            enc_diag = self.key_manager.encrypt_field(hospital_id, str(diagnosis), "diagnosis")
            enc_metrics = self.key_manager.encrypt_field(hospital_id, json.dumps(clinical_metrics), "clinical_metrics")
            conn.execute("""
                UPDATE ehr_records
                SET diagnosis = ?, clinical_metrics_json = ?, record_hash = ?,
                    blockchain_tx_hash = ?, qr_code_url = ?, version = ?, updated_at = ?
                WHERE record_uuid = ?;
            """, (enc_diag, enc_metrics, new_hash, tx_hash, qr_url, new_ver, now, record_uuid))
            conn.execute("""
                INSERT INTO ehr_versions (
                    record_uuid, version, diagnosis, clinical_metrics_json, record_hash,
                    blockchain_tx_hash, updated_by_doctor_id, updated_by_name, change_note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                record_uuid, new_ver, enc_diag, enc_metrics, new_hash,
                tx_hash, updated_by_id, updated_by_name, change_note, now,
            ))
            if connection is None:
                conn.commit()
            updated = conn.execute("SELECT * FROM ehr_records WHERE record_uuid = ?;", (record_uuid,)).fetchone()
            return self._row_to_ehr(updated)
        finally:
            if connection is None:
                conn.close()

    def list_hospital_ids(self) -> List[str]:
        if not os.path.isdir(self.root_dir):
            return []
        ids: List[str] = []
        for name in sorted(os.listdir(self.root_dir)):
            if name.endswith(".db"):
                ids.append(name[:-3])
        return ids

    def _row_to_outbox(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "id": int(row["id"]),
            "idempotency_key": row["idempotency_key"],
            "record_uuid": row["record_uuid"],
            "version": int(row["version"]),
            "chain_key": row["chain_key"],
            "record_hash": row["record_hash"],
            "doctor_chain_id": row["doctor_chain_id"],
            "hospital_id": row["hospital_id"],
            "status": row["status"],
            "attempts": int(row["attempts"] or 0),
            "max_attempts": int(row["max_attempts"] or 5),
            "last_error": row["last_error"],
            "tx_hash": row["tx_hash"],
            "block_number": row["block_number"],
            "next_retry_at": row["next_retry_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def save_ehr_with_outbox(
        self,
        hospital_id: str,
        record: Dict[str, Any],
        doctor_chain_id: str,
        idempotency_key: Optional[str] = None,
        change_note: str = "Initial record",
    ) -> Tuple[Dict[str, Any], Dict[str, Any], bool]:
        """Atomically writes EHR v1 + version history + ehr_outbox entry. Returns (record, outbox, replayed)."""
        self.ensure_hospital_db(hospital_id)
        now = record.get("created_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()
        idem = str(idempotency_key or f"create:{record['record_uuid']}:v1").strip()[:128]
        enc_name = self.key_manager.encrypt_field(hospital_id, str(record.get("patient_name") or ""), "patient_name")
        enc_diag = self.key_manager.encrypt_field(hospital_id, str(record["diagnosis"]), "diagnosis")
        enc_metrics = self.key_manager.encrypt_field(hospital_id, json.dumps(record.get("clinical_metrics") or {}), "clinical_metrics")
        conn = self._connect(hospital_id)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            existing_ob = conn.execute("SELECT * FROM ehr_outbox WHERE idempotency_key = ?;", (idem,)).fetchone()
            if existing_ob:
                rec_row = conn.execute("SELECT * FROM ehr_records WHERE record_uuid = ?;", (existing_ob["record_uuid"],)).fetchone()
                conn.rollback()
                rec_dict = self._row_to_ehr(rec_row) if rec_row else dict(record)
                return rec_dict, self._row_to_outbox(existing_ob), True
            conn.execute("""
                INSERT INTO ehr_records (
                    record_uuid, patient_id, doctor_id, patient_name, doctor_name,
                    doctor_specialty, doctor_license, hospital_id, hospital_name,
                    diagnosis, clinical_metrics_json, record_hash, blockchain_tx_hash,
                    qr_code_url, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?);
            """, (
                record["record_uuid"], int(record["patient_id"]), int(record["doctor_id"]),
                enc_name, record.get("doctor_name"),
                record.get("doctor_specialty", "General Medicine"), record.get("doctor_license"),
                hospital_id, record.get("hospital_name", hospital_id),
                enc_diag, enc_metrics,
                record["record_hash"], None,
                record.get("qr_code_url"), now, now,
            ))
            conn.execute("""
                INSERT INTO ehr_versions (
                    record_uuid, version, diagnosis, clinical_metrics_json, record_hash,
                    blockchain_tx_hash, updated_by_doctor_id, updated_by_name, change_note, created_at
                ) VALUES (?, 1, ?, ?, ?, NULL, ?, ?, ?, ?);
            """, (
                record["record_uuid"], enc_diag, enc_metrics,
                record["record_hash"], int(record["doctor_id"]), record.get("doctor_name"), change_note, now,
            ))
            cur = conn.execute("""
                INSERT INTO ehr_outbox (
                    idempotency_key, record_uuid, version, chain_key, record_hash,
                    doctor_chain_id, hospital_id, status, attempts, max_attempts,
                    next_retry_at, created_at, updated_at
                ) VALUES (?, ?, 1, ?, ?, ?, ?, 'PENDING', 0, 5, ?, ?, ?);
            """, (
                idem, record["record_uuid"], record["record_uuid"], record["record_hash"],
                doctor_chain_id, hospital_id, time.time(), now, now,
            ))
            ob_row = conn.execute("SELECT * FROM ehr_outbox WHERE id = ?;", (cur.lastrowid,)).fetchone()
            conn.commit()
            saved = dict(record, version=1, updated_at=now, blockchain_tx_hash=None, on_chain=False)
            return saved, self._row_to_outbox(ob_row), False
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def update_ehr_with_outbox(
        self,
        hospital_id: str,
        record_uuid: str,
        diagnosis: str,
        clinical_metrics: Dict[str, Any],
        new_hash: str,
        qr_url: Optional[str],
        updated_by_id: int,
        updated_by_name: str,
        doctor_chain_id: str,
        idempotency_key: Optional[str] = None,
        change_note: str = "Updated by attending clinician",
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], bool]:
        """Atomically writes EHR vN+1 + version history + ehr_outbox entry. Returns (record, outbox, replayed)."""
        self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if idempotency_key:
                idem = str(idempotency_key).strip()[:128]
                existing_ob = conn.execute("SELECT * FROM ehr_outbox WHERE idempotency_key = ?;", (idem,)).fetchone()
                if existing_ob:
                    rec_row = conn.execute("SELECT * FROM ehr_records WHERE record_uuid = ?;", (existing_ob["record_uuid"],)).fetchone()
                    conn.rollback()
                    return (self._row_to_ehr(rec_row) if rec_row else None), self._row_to_outbox(existing_ob), True
            existing = conn.execute("SELECT * FROM ehr_records WHERE record_uuid = ?;", (record_uuid,)).fetchone()
            if not existing:
                conn.rollback()
                return None, None, False
            new_ver = int(existing["version"] or 1) + 1
            chain_key = f"{record_uuid}-V{new_ver}"
            idem = str(idempotency_key or f"update:{record_uuid}:v{new_ver}").strip()[:128]
            enc_diag = self.key_manager.encrypt_field(hospital_id, str(diagnosis), "diagnosis")
            enc_metrics = self.key_manager.encrypt_field(hospital_id, json.dumps(clinical_metrics), "clinical_metrics")
            conn.execute("""
                UPDATE ehr_records
                SET diagnosis = ?, clinical_metrics_json = ?, record_hash = ?,
                    blockchain_tx_hash = NULL, qr_code_url = ?, version = ?, updated_at = ?
                WHERE record_uuid = ?;
            """, (enc_diag, enc_metrics, new_hash, qr_url, new_ver, now, record_uuid))
            conn.execute("""
                INSERT INTO ehr_versions (
                    record_uuid, version, diagnosis, clinical_metrics_json, record_hash,
                    blockchain_tx_hash, updated_by_doctor_id, updated_by_name, change_note, created_at
                ) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?);
            """, (
                record_uuid, new_ver, enc_diag, enc_metrics, new_hash,
                updated_by_id, updated_by_name, change_note, now,
            ))
            cur = conn.execute("""
                INSERT INTO ehr_outbox (
                    idempotency_key, record_uuid, version, chain_key, record_hash,
                    doctor_chain_id, hospital_id, status, attempts, max_attempts,
                    next_retry_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', 0, 5, ?, ?, ?);
            """, (
                idem, record_uuid, new_ver, chain_key, new_hash,
                doctor_chain_id, hospital_id, time.time(), now, now,
            ))
            ob_row = conn.execute("SELECT * FROM ehr_outbox WHERE id = ?;", (cur.lastrowid,)).fetchone()
            updated_row = conn.execute("SELECT * FROM ehr_records WHERE record_uuid = ?;", (record_uuid,)).fetchone()
            conn.commit()
            updated = self._row_to_ehr(updated_row)
            updated["on_chain"] = False
            return updated, self._row_to_outbox(ob_row), False
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def claim_outbox_entries(
        self,
        hospital_id: str,
        limit: int = 10,
        only_outbox_id: Optional[int] = None,
    ) -> List[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        now = time.time()
        conn = self._connect(hospital_id)
        try:
            if only_outbox_id is not None:
                rows = conn.execute(
                    "SELECT * FROM ehr_outbox WHERE id = ? AND status IN ('PENDING', 'FAILED');",
                    (int(only_outbox_id),),
                ).fetchall()
            else:
                rows = conn.execute("""
                    SELECT * FROM ehr_outbox
                    WHERE status IN ('PENDING', 'FAILED')
                      AND (next_retry_at IS NULL OR next_retry_at <= ?)
                    ORDER BY id ASC LIMIT ?;
                """, (now, int(limit))).fetchall()
            return [self._row_to_outbox(r) for r in rows]
        finally:
            conn.close()

    def mark_outbox_result(
        self,
        hospital_id: str,
        outbox_id: int,
        status: str,
        attempts: int,
        tx_hash: Optional[str] = None,
        block_number: Optional[int] = None,
        last_error: Optional[str] = None,
        next_retry_at: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute("SELECT * FROM ehr_outbox WHERE id = ?;", (int(outbox_id),)).fetchone()
            if not row:
                conn.rollback()
                return None
            conn.execute("""
                UPDATE ehr_outbox
                SET status = ?, attempts = ?, tx_hash = ?, block_number = ?,
                    last_error = ?, next_retry_at = ?, updated_at = ?
                WHERE id = ?;
            """, (status, int(attempts), tx_hash, block_number, last_error, next_retry_at, now_iso, int(outbox_id)))
            if status == "ANCHORED" and tx_hash:
                conn.execute(
                    "UPDATE ehr_records SET blockchain_tx_hash = ? WHERE record_uuid = ? AND version = ?;",
                    (tx_hash, row["record_uuid"], int(row["version"])),
                )
                conn.execute(
                    "UPDATE ehr_versions SET blockchain_tx_hash = ? WHERE record_uuid = ? AND version = ?;",
                    (tx_hash, row["record_uuid"], int(row["version"])),
                )
            conn.commit()
            updated = conn.execute("SELECT * FROM ehr_outbox WHERE id = ?;", (int(outbox_id),)).fetchone()
            return self._row_to_outbox(updated) if updated else None
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def list_outbox_entries(self, hospital_id: str, status: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            if status:
                rows = conn.execute(
                    "SELECT * FROM ehr_outbox WHERE status = ? ORDER BY id DESC LIMIT ?;",
                    (str(status).upper(), int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM ehr_outbox ORDER BY id DESC LIMIT ?;",
                    (int(limit),),
                ).fetchall()
            return [self._row_to_outbox(r) for r in rows]
        finally:
            conn.close()

    def reset_outbox_entry_for_retry(self, hospital_id: str, outbox_id: int) -> Optional[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        try:
            conn.execute("""
                UPDATE ehr_outbox
                SET status = 'PENDING', next_retry_at = ?, updated_at = ?
                WHERE id = ? AND status IN ('FAILED', 'EXHAUSTED');
            """, (time.time(), now_iso, int(outbox_id)))
            conn.commit()
            row = conn.execute("SELECT * FROM ehr_outbox WHERE id = ?;", (int(outbox_id),)).fetchone()
            return self._row_to_outbox(row) if row else None
        finally:
            conn.close()

    def save_ehr_with_fhir_import(
        self,
        hospital_id: str,
        record: Dict[str, Any],
        bundle_fingerprint: str,
        bundle_id: str,
        source_patient_name: str,
        observations: List[Dict[str, Any]],
        change_note: str = "Imported from HL7 FHIR R4 Bundle",
    ) -> Tuple[Dict[str, Any], bool]:
        """Atomically imports a validated FHIR Bundle once per (patient_id, bundle_fingerprint)."""
        self.ensure_hospital_db(hospital_id)
        now = record.get("created_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()
        enc_name = self.key_manager.encrypt_field(hospital_id, str(record.get("patient_name") or ""), "patient_name")
        enc_diag = self.key_manager.encrypt_field(hospital_id, str(record["diagnosis"]), "diagnosis")
        enc_metrics = self.key_manager.encrypt_field(hospital_id, json.dumps(record.get("clinical_metrics") or {}), "clinical_metrics")
        enc_obs = self.key_manager.encrypt_field(hospital_id, json.dumps(observations or []), "fhir_observations")
        conn = self._connect(hospital_id)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            dup = conn.execute(
                "SELECT record_uuid FROM fhir_imports WHERE patient_id = ? AND bundle_fingerprint = ?;",
                (int(record["patient_id"]), str(bundle_fingerprint)),
            ).fetchone()
            if dup:
                existing = conn.execute("SELECT * FROM ehr_records WHERE record_uuid = ?;", (dup["record_uuid"],)).fetchone()
                conn.rollback()
                if existing:
                    return self._row_to_ehr(existing), True
            conn.execute("""
                INSERT INTO ehr_records (
                    record_uuid, patient_id, doctor_id, patient_name, doctor_name,
                    doctor_specialty, doctor_license, hospital_id, hospital_name,
                    diagnosis, clinical_metrics_json, record_hash, blockchain_tx_hash,
                    qr_code_url, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, 1, ?, ?);
            """, (
                record["record_uuid"], int(record["patient_id"]), int(record["doctor_id"]),
                enc_name, record.get("doctor_name"),
                record.get("doctor_specialty", "General Medicine"), record.get("doctor_license"),
                hospital_id, record.get("hospital_name", hospital_id),
                enc_diag, enc_metrics, record["record_hash"], now, now,
            ))
            conn.execute("""
                INSERT INTO ehr_versions (
                    record_uuid, version, diagnosis, clinical_metrics_json, record_hash,
                    blockchain_tx_hash, updated_by_doctor_id, updated_by_name, change_note, created_at
                ) VALUES (?, 1, ?, ?, ?, NULL, ?, ?, ?, ?);
            """, (
                record["record_uuid"], enc_diag, enc_metrics,
                record["record_hash"], int(record["doctor_id"]), record.get("doctor_name"), change_note, now,
            ))
            conn.execute("""
                INSERT INTO fhir_imports (
                    patient_id, bundle_fingerprint, bundle_id, record_uuid,
                    source_patient_name, observations_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?);
            """, (
                int(record["patient_id"]), str(bundle_fingerprint), str(bundle_id or ""),
                record["record_uuid"], str(source_patient_name or ""), enc_obs, now,
            ))
            conn.commit()
            return dict(record, version=1, updated_at=now, observations_count=len(observations or [])), False
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def get_ehr(self, hospital_id: str, record_uuid: str) -> Optional[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            row = conn.execute("SELECT * FROM ehr_records WHERE record_uuid = ?;", (record_uuid,)).fetchone()
            return self._row_to_ehr(row) if row else None
        finally:
            conn.close()

    def list_ehrs(self, hospital_id: str, patient_id: Optional[int] = None) -> List[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            if patient_id is not None:
                rows = conn.execute("SELECT * FROM ehr_records WHERE patient_id = ? ORDER BY updated_at DESC;", (int(patient_id),)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM ehr_records ORDER BY updated_at DESC;").fetchall()
            return [self._row_to_ehr(r) for r in rows]
        finally:
            conn.close()

    def get_ehr_versions(self, hospital_id: str, record_uuid: str) -> List[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            rows = conn.execute(
                "SELECT version, diagnosis, record_hash, blockchain_tx_hash, updated_by_name, change_note, created_at FROM ehr_versions WHERE record_uuid = ? ORDER BY version DESC;",
                (record_uuid,)
            ).fetchall()
            return [
                {**dict(r), "diagnosis": self.key_manager.decrypt_field(hospital_id, r["diagnosis"] or "", "diagnosis"),
                 "change_note": self.key_manager.decrypt_field(hospital_id, r["change_note"], "change_note")
                 if self.site.hospital else r["change_note"]}
                for r in rows
            ]
        finally:
            conn.close()

    # ==========================================
    # PATIENT PROFILE MANAGEMENT
    # ==========================================
    def get_patient_profile(self, hospital_id: str, patient_id: int) -> Dict[str, Any]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            row = conn.execute("SELECT * FROM patient_profiles WHERE patient_id = ?;", (int(patient_id),)).fetchone()
            if row:
                d = dict(row)
                for fn in ("full_name", "phone", "date_of_birth", "blood_group", "allergies", "emergency_contact", "address"):
                    d[fn] = self.key_manager.decrypt_field(hospital_id, d.get(fn) or "", f"profile.{fn}")
                return d
            return {
                "patient_id": int(patient_id), "full_name": "", "phone": "",
                "date_of_birth": "", "blood_group": "", "allergies": "",
                "emergency_contact": "", "address": "", "updated_at": "",
            }
        finally:
            conn.close()

    def save_patient_profile(self, hospital_id: str, patient_id: int, profile: Dict[str, Any]) -> Dict[str, Any]:
        self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        ef = lambda fn, lim: self.key_manager.encrypt_field(hospital_id, str(profile.get(fn, ""))[:lim], f"profile.{fn}")
        conn = self._connect(hospital_id)
        try:
            conn.execute("""
                INSERT INTO patient_profiles (
                    patient_id, full_name, phone, date_of_birth, blood_group,
                    allergies, emergency_contact, address, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(patient_id) DO UPDATE SET
                    full_name = excluded.full_name,
                    phone = excluded.phone,
                    date_of_birth = excluded.date_of_birth,
                    blood_group = excluded.blood_group,
                    allergies = excluded.allergies,
                    emergency_contact = excluded.emergency_contact,
                    address = excluded.address,
                    updated_at = excluded.updated_at;
            """, (
                int(patient_id),
                ef("full_name", 100),
                ef("phone", 40),
                ef("date_of_birth", 20),
                ef("blood_group", 10),
                ef("allergies", 250),
                ef("emergency_contact", 120),
                ef("address", 250),
                now,
            ))
            conn.commit()
            return self.get_patient_profile(hospital_id, patient_id)
        finally:
            conn.close()

    # ==========================================
    # PATIENT MEDICAL REPORT / DOCUMENT UPLOADS
    # ==========================================
    def save_report(self, hospital_id: str, report_uuid: str, patient_id: int,
                    original_filename: str, content_bytes: bytes, content_type: str,
                    report_type: str, notes: str, uploaded_by: int,
                    blockchain_tx_hash: Optional[str] = None, *, delivery=None) -> Dict[str, Any]:
        self.ensure_hospital_db(hospital_id)
        if len(content_bytes) > MAX_REPORT_BYTES:
            raise ValueError("File exceeds the 5 MB limit.")
        ext = os.path.splitext(original_filename or "")[1].lower()
        if ext not in ALLOWED_REPORT_EXTS:
            raise ValueError(f"Unsupported file type '{ext}'. Allowed: {', '.join(sorted(ALLOWED_REPORT_EXTS))}")
        _validate_file_magic(ext, content_bytes)
        _validate_file_structure(ext, content_bytes)
        scan = scan_document_bytes(content_bytes, ext=ext)
        if not scan.get("clean"):
            quarantine_file(
                self.quarantine_dir(hospital_id), report_uuid, content_bytes,
                reason=str(scan.get("signature") or scan.get("detail")),
                key_manager=self.key_manager, hospital_id=hospital_id,
            )
            raise MalwareDetectedError(f"Document quarantined due to suspicious content ({scan.get('signature')}).")

        if ext in (".png", ".jpg", ".jpeg"):
            content_bytes = strip_image_metadata(content_bytes, ext)

        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(original_filename))[:120]
        stored_name = f"{_safe_id(report_uuid)}{ext}.enc"
        dest = os.path.join(self.uploads_dir(hospital_id), stored_name)
        encrypted_blob = _encrypt_report_bytes(hospital_id, content_bytes, km=self.key_manager, report_uuid=report_uuid)
        file_hash = "0x" + hashlib.sha256(content_bytes).hexdigest()
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        created_file = False
        try:
            conn.execute("BEGIN IMMEDIATE")
            if delivery:
                (request_key, fingerprint), doctor_ref, (chain, contract) = delivery
                if doctor_ref:
                    clinical_journal.check_consent(conn, patient_id, uploaded_by, bool(self.site.hospital))
                prior = conn.execute("SELECT * FROM clinical_writes WHERE request_key=?", (request_key,)).fetchone()
                if prior:
                    if prior["operation"] != "report" or prior["request_digest"] != fingerprint:
                        raise clinical_journal.WriteConflict("This key was already used for a different write.")
                    existing = conn.execute("SELECT * FROM patient_reports WHERE report_uuid=? AND patient_id=?",
                                            (prior["record_uuid"], patient_id)).fetchone()
                    if not existing:
                        raise clinical_journal.WriteConflict("The original report is no longer available.")
                    return {**{k: existing[k] for k in ("report_uuid","patient_id","hospital_id","original_filename",
                              "content_type","size_bytes","file_hash","blockchain_tx_hash","report_type","created_at")},
                            "notes": notes, "replayed": True, "encrypted_at_rest": True}
            # Allocate a fresh name exclusively. SQLite visibility follows a durable file write.
            with open(dest, "xb") as f:
                created_file = True
                f.write(encrypted_blob)
                f.flush()
                os.fsync(f.fileno())
            conn.execute("""
                INSERT INTO patient_reports (
                    report_uuid, patient_id, hospital_id, original_filename, stored_filename,
                    content_type, size_bytes, file_hash, blockchain_tx_hash, report_type,
                    notes, uploaded_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                report_uuid, int(patient_id), hospital_id, safe_name, stored_name,
                content_type or "application/octet-stream", len(content_bytes), file_hash,
                blockchain_tx_hash, str(report_type or "Lab Report")[:60],
                self.key_manager.encrypt_field(hospital_id, str(notes or "")[:300], "report.notes"),
                int(uploaded_by), now,
            ))
            if delivery:
                state = "local" if not doctor_ref else ("queued" if chain and contract else "review")
                conn.execute("""INSERT INTO clinical_writes
                    (record_uuid,version,operation,actor_id,request_key,request_digest,record_hash,hospital_id,
                     doctor_ref,chain_id,contract,state,reason,created)
                    VALUES(?,1,'report',?,?,?,?,?,?,?,?,?,?,strftime('%s','now'))""",
                    (report_uuid, uploaded_by, request_key, fingerprint, file_hash, hospital_id, doctor_ref,
                     chain, contract, state, "missing_target" if state == "review" else None))
            clinical_journal.event(conn, "report_saved", report_uuid, 1, uploaded_by, file_hash)
            conn.commit()
        except Exception:
            if conn.in_transaction:
                conn.rollback()
                if created_file:
                    os.unlink(dest)
            raise
        finally:
            conn.close()
        return {
            "report_uuid": report_uuid, "patient_id": int(patient_id), "hospital_id": hospital_id,
            "original_filename": safe_name, "content_type": content_type, "size_bytes": len(content_bytes),
            "file_hash": file_hash, "blockchain_tx_hash": blockchain_tx_hash,
            "encrypted_at_rest": True, "cipher": "AES-256-GCM-ENVELOPE-V2",
            "scan_engine": scan.get("engine"),
            "report_type": report_type, "notes": notes, "created_at": now,
        }

    def list_reports(self, hospital_id: str, patient_id: Optional[int] = None,
                     review_status: Optional[str] = None) -> List[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            clauses = []
            params: List[Any] = []
            if patient_id is not None:
                clauses.append("patient_id = ?")
                params.append(int(patient_id))
            if review_status:
                clauses.append("review_status = ?")
                params.append(str(review_status).strip().upper())
            where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
            rows = conn.execute(
                f"SELECT * FROM patient_reports {where} ORDER BY created_at DESC;",
                tuple(params),
            ).fetchall()
            out = []
            for r in rows:
                d = {k: r[k] for k in ("report_uuid", "patient_id", "hospital_id", "original_filename", "content_type", "size_bytes", "file_hash", "blockchain_tx_hash", "report_type", "created_at")}
                d["notes"] = self.key_manager.decrypt_field(hospital_id, r["notes"] or "", "report.notes")
                d["encrypted_at_rest"] = str(r["stored_filename"]).endswith(".enc")
                d["review_status"] = r["review_status"] or "PENDING_DOCTOR_REVIEW"
                d["eligibility_status"] = r["eligibility_status"] or "LABEL_PENDING"
                d["confirmed_target"] = r["confirmed_target"]
                d["reviewed_by_doctor_id"] = r["reviewed_by_doctor_id"]
                d["reviewed_by_name"] = r["reviewed_by_name"]
                d["reviewed_at"] = r["reviewed_at"]
                d["provenance_ehr_uuid"] = r["provenance_ehr_uuid"]
                d["review_notes"] = self.key_manager.decrypt_field(hospital_id, r["review_notes"] or "", "report.notes") if r["review_notes"] else ""
                raw_sf = r["structured_features_json"]
                if raw_sf:
                    try:
                        d["structured_features"] = json.loads(
                            self.key_manager.decrypt_field(hospital_id, raw_sf, "report.features")
                        )
                    except Exception:
                        d["structured_features"] = None
                else:
                    d["structured_features"] = None
                out.append(d)
            return out
        finally:
            conn.close()

    @staticmethod
    def validate_cardio_features(features: Dict[str, Any]) -> Dict[str, Any]:
        """Strict canonical 13-feature cardiovascular schema validation (never manufactures defaults)."""
        specs = {
            "age": (1.0, 120.0, False),
            "sex": (0.0, 1.0, True),
            "cp": (0.0, 4.0, True),
            "trestbps": (50.0, 300.0, False),
            "chol": (50.0, 800.0, False),
            "fbs": (0.0, 1.0, True),
            "restecg": (0.0, 2.0, True),
            "thalach": (40.0, 260.0, False),
            "exang": (0.0, 1.0, True),
            "oldpeak": (0.0, 12.0, False),
            "slope": (0.0, 3.0, True),
            "ca": (0.0, 4.0, True),
            "thal": (0.0, 7.0, True),
        }
        cleaned: Dict[str, float] = {}
        missing: List[str] = []
        errors: List[str] = []
        for k, (lo, hi, is_int) in specs.items():
            val = features.get(k)
            if val is None or str(val).strip() == "":
                missing.append(k)
                continue
            try:
                num = float(val)
            except (TypeError, ValueError):
                errors.append(f"{k}: invalid numeric value")
                continue
            if num < lo or num > hi:
                errors.append(f"{k}: value {num} outside valid clinical range [{lo}, {hi}]")
                continue
            cleaned[k] = float(int(round(num))) if is_int else round(num, 3)
        return {
            "valid": len(missing) == 0 and len(errors) == 0,
            "complete": len(missing) == 0,
            "cleaned": cleaned,
            "missing_fields": missing,
            "errors": errors,
        }

    def review_patient_report(
        self, hospital_id: str, report_uuid: str,
        doctor_id: str, doctor_name: str,
        structured_features: Optional[Dict[str, Any]] = None,
        confirmed_target: Optional[int] = None,
        review_notes: str = "",
        mark_under_review: bool = False,
        provenance_ehr_uuid: Optional[str] = None,
        reviewer_user_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Phase 17E: Doctor reviews an encrypted report, saves validated features & confirmed outcome."""
        self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM patient_reports WHERE report_uuid = ?;", (report_uuid,)).fetchone()
            if not row:
                raise ValueError(f"Report '{report_uuid}' not found in hospital {hospital_id}.")
            pid = int(row["patient_id"])
            if reviewer_user_id:
                clinical_journal.check_consent(conn, pid, reviewer_user_id, bool(self.site.hospital))
            if mark_under_review and not structured_features and confirmed_target is None:
                conn.execute(
                    "UPDATE patient_reports SET review_status = 'UNDER_REVIEW', reviewed_by_doctor_id = ?, reviewed_by_name = ?, reviewed_at = ? WHERE report_uuid = ?;",
                    (str(doctor_id), str(doctor_name), now, report_uuid),
                )
                conn.commit()
                return {"report_uuid": report_uuid, "review_status": "UNDER_REVIEW", "eligibility_status": row["eligibility_status"] or "LABEL_PENDING"}

            feat_check = self.validate_cardio_features(structured_features or {})
            if feat_check["errors"]:
                raise ValueError("Invalid clinical feature values: " + "; ".join(feat_check["errors"]))
            if confirmed_target is not None and int(confirmed_target) not in (0, 1):
                raise ValueError("confirmed_target must be strictly 0, 1, or None (never AI prediction).")

            c_row = conn.execute(
                "SELECT research_consent, consent_version FROM patient_consents WHERE patient_id = ?;", (pid,)
            ).fetchone()
            has_consent = bool(c_row and int(c_row["research_consent"]) == 1)
            c_ver = str(c_row["consent_version"]) if c_row else "0.0"

            if not feat_check["complete"] or confirmed_target is None:
                elig = "LABEL_PENDING"
            elif not has_consent:
                elig = "EXCLUDED"
            else:
                elig = "ELIGIBLE"

            enc_sf = self.key_manager.encrypt_field(hospital_id, json.dumps(feat_check["cleaned"]), "report.features")
            enc_notes = self.key_manager.encrypt_field(hospital_id, str(review_notes or "")[:500], "report.notes")
            conn.execute("""
                UPDATE patient_reports
                SET review_status = 'REVIEWED', eligibility_status = ?, structured_features_json = ?,
                    confirmed_target = ?, reviewed_by_doctor_id = ?, reviewed_by_name = ?,
                    review_notes = ?, reviewed_at = ?, consent_version_at_review = ?, provenance_ehr_uuid = ?
                WHERE report_uuid = ?;
            """, (
                elig, enc_sf, None if confirmed_target is None else int(confirmed_target),
                str(doctor_id), str(doctor_name), enc_notes, now, c_ver, provenance_ehr_uuid, report_uuid,
            ))
            if reviewer_user_id:
                conn.execute("""UPDATE clinical_writes SET actor_id=?,doctor_ref=?,
                                state=CASE WHEN chain_id IS NULL THEN 'review' ELSE 'queued' END,
                                reason=CASE WHEN chain_id IS NULL THEN 'missing_target' ELSE NULL END
                                WHERE record_uuid=? AND operation='report' AND state='local'""",
                             (reviewer_user_id, doctor_id, report_uuid))
                clinical_journal.event(conn, "report_reviewed", report_uuid, 1, reviewer_user_id, row["file_hash"])
            conn.commit()
            return {
                "report_uuid": report_uuid,
                "patient_id": pid,
                "review_status": "REVIEWED",
                "eligibility_status": elig,
                "missing_fields": feat_check["missing_fields"],
                "confirmed_target": None if confirmed_target is None else int(confirmed_target),
                "has_research_consent": has_consent,
                "consent_version": c_ver,
                "reviewed_at": now,
            }
        finally:
            conn.close()

    def get_report_bytes(self, hospital_id: str, report_uuid: str) -> Optional[Tuple[Dict[str, Any], bytes]]:
        """Reads and decrypts an uploaded report STRICTLY in memory using per-hospital envelope KMS."""
        found = self.get_report_file(hospital_id, report_uuid)
        if not found:
            return None
        meta, file_path = found
        with open(file_path, "rb") as f:
            stored = f.read()
        plaintext = _decrypt_report_bytes(hospital_id, stored, km=self.key_manager, report_uuid=report_uuid)
        meta["notes"] = self.key_manager.decrypt_field(hospital_id, meta.get("notes") or "", "report.notes")
        return meta, plaintext

    def set_legal_hold(self, hospital_id: str, target_uuid: str, target_type: str, active: bool, reason: str, set_by: int = 0) -> Dict[str, Any]:
        self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        try:
            conn.execute("""
                INSERT INTO legal_holds (target_uuid, target_type, reason, active, set_by, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(target_uuid) DO UPDATE SET active = excluded.active, reason = excluded.reason, set_by = excluded.set_by, updated_at = excluded.updated_at;
            """, (target_uuid, target_type, str(reason)[:300], 1 if active else 0, int(set_by), now))
            conn.commit()
        finally:
            conn.close()
        return {"target_uuid": target_uuid, "target_type": target_type, "active": bool(active), "reason": reason, "updated_at": now}

    def is_under_legal_hold(self, hospital_id: str, target_uuid: str) -> bool:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            row = conn.execute("SELECT active FROM legal_holds WHERE target_uuid = ?;", (target_uuid,)).fetchone()
            return bool(row and int(row["active"]) == 1)
        finally:
            conn.close()

    def create_deletion_request(self, hospital_id: str, request_uuid: str, patient_id: int,
                                target_type: str, target_uuid: str, reason: str = "") -> Dict[str, Any]:
        self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        held = self.is_under_legal_hold(hospital_id, target_uuid)
        status = "BLOCKED_LEGAL_HOLD" if held else "PENDING_POLICY_REVIEW"
        note = "Subject to active legal hold; cannot be erased." if held else f"Standard {DEFAULT_RETENTION_DAYS}-day retention policy applies."
        conn = self._connect(hospital_id)
        try:
            conn.execute("""
                INSERT INTO deletion_requests (request_uuid, patient_id, target_type, target_uuid, reason, status, policy_note, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """, (request_uuid, int(patient_id), target_type, target_uuid, str(reason)[:300], status, note, now))
            conn.commit()
        finally:
            conn.close()
        return {"request_uuid": request_uuid, "patient_id": int(patient_id), "target_type": target_type, "target_uuid": target_uuid, "status": status, "policy_note": note, "created_at": now}

    def delete_report(self, hospital_id: str, report_uuid: str, *, actor=None) -> Optional[Dict[str, Any]]:
        """Removes encrypted report file and DB row unless protected by an active legal hold."""
        if self.is_under_legal_hold(hospital_id, report_uuid):
            raise PermissionError("Report is under an active legal hold and cannot be deleted.")
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM patient_reports WHERE report_uuid = ?;", (report_uuid,)).fetchone()
            if not row:
                return None
            meta = dict(row)
            if actor and actor["role"] == "doctor":
                clinical_journal.check_consent(conn, row["patient_id"], actor["id"], bool(self.site.hospital))
            if conn.execute("SELECT 1 FROM legal_holds WHERE target_uuid=? AND active=1", (report_uuid,)).fetchone():
                raise PermissionError("Report is under legal hold.")
            if conn.execute("SELECT 1 FROM clinical_writes WHERE record_uuid=? AND state='running'",
                            (report_uuid,)).fetchone():
                raise PermissionError("Report synchronization in progress. Retry later.")
            file_path = os.path.join(self.uploads_dir(hospital_id), os.path.basename(row["stored_filename"]))
            conn.execute("DELETE FROM patient_reports WHERE report_uuid = ?;", (report_uuid,))
            conn.execute("""UPDATE clinical_writes SET state='deleted',lease=NULL
                            WHERE record_uuid=? AND operation='report'""", (report_uuid,))
            clinical_journal.event(conn, "report_deleted", report_uuid, 1, actor["id"] if actor else 0, meta["file_hash"])
            conn.commit()
        finally:
            conn.close()
        if os.path.isfile(file_path):
            try:
                os.unlink(file_path)
            except OSError:
                pass
        return meta

    def get_report_file(self, hospital_id: str, report_uuid: str) -> Optional[Tuple[Dict[str, Any], str]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            row = conn.execute("SELECT * FROM patient_reports WHERE report_uuid = ?;", (report_uuid,)).fetchone()
            if not row:
                return None
            file_path = os.path.join(self.uploads_dir(hospital_id), os.path.basename(row["stored_filename"]))
            if not os.path.isfile(file_path):
                return None
            return dict(row), file_path
        finally:
            conn.close()

    # ==========================================
    # REAL LOCAL HOSPITAL TRAINING DATA (ZERO MOCK DATA)
    # ==========================================
    def load_local_training_matrix(self, hospital_id: str) -> Tuple[List[List[float]], List[int], Dict[str, int]]:
        """
        Loads strictly real patient data from THIS hospital's isolated DB:
        - real cohort rows from `local_training_samples`
        - plus any doctor-entered EHR records that include an explicit binary `target` / `diagnosis_label`
        Returns (X, y, counts_breakdown).
        """
        self.ensure_hospital_db(hospital_id)
        X: List[List[float]] = []
        y: List[int] = []
        cohort_count = 0
        ehr_labeled_count = 0
        conn = self._connect(hospital_id)
        try:
            for row in conn.execute("SELECT raw_features_json, target FROM local_training_samples;"):
                raw = json.loads(row["raw_features_json"])
                vec = encode_clinical_record(raw)
                if vec is not None:
                    X.append(vec)
                    y.append(int(row["target"]))
                    cohort_count += 1
            for row in conn.execute("SELECT patient_id, clinical_metrics_json FROM ehr_records;"):
                dec_metrics = self.key_manager.decrypt_field(hospital_id, row["clinical_metrics_json"] or "{}", "clinical_metrics")
                metrics = json.loads(dec_metrics or "{}")
                if "target" in metrics and str(metrics["target"]) in ("0", "1"):
                    # Enforce explicit patient research consent before using any patient EHR in local training!
                    c_row = conn.execute(
                        "SELECT research_consent FROM patient_consents WHERE patient_id = ?;",
                        (int(row["patient_id"]),),
                    ).fetchone()
                    if not c_row or int(c_row["research_consent"]) != 1:
                        continue
                    vec = encode_clinical_record(metrics)
                    if vec is not None:
                        X.append(vec)
                        y.append(int(metrics["target"]))
                        ehr_labeled_count += 1
            # Phase 17E: Include reviewed, complete, confirmed-outcome, consented patient reports (deduped!)
            report_labeled_count = 0
            seen_report_uuids = set()
            for row in conn.execute(
                "SELECT report_uuid, patient_id, structured_features_json, confirmed_target "
                "FROM patient_reports WHERE review_status = 'REVIEWED' AND confirmed_target IN (0, 1);"
            ):
                if row["report_uuid"] in seen_report_uuids:
                    continue
                c_row = conn.execute(
                    "SELECT research_consent FROM patient_consents WHERE patient_id = ?;",
                    (int(row["patient_id"]),),
                ).fetchone()
                if not c_row or int(c_row["research_consent"]) != 1:
                    continue
                raw_sf = row["structured_features_json"]
                if not raw_sf:
                    continue
                try:
                    sf = json.loads(self.key_manager.decrypt_field(hospital_id, raw_sf, "report.features"))
                except Exception:
                    continue
                vec = encode_clinical_record(sf)
                if vec is not None:
                    seen_report_uuids.add(row["report_uuid"])
                    X.append(vec)
                    y.append(int(row["confirmed_target"]))
                    report_labeled_count += 1
        finally:
            conn.close()
        return X, y, {
            "cohort_samples": cohort_count,
            "labeled_ehr_samples": ehr_labeled_count,
            "labeled_report_samples": report_labeled_count,
            "total": len(y),
        }

    def tamper_ehr(self, hospital_id: str, record_uuid: str, altered_diagnosis: str = "ALTERED: Unauthorized Tampering Detected") -> bool:
        """Demo helper: mutates diagnosis in SQLite WITHOUT updating blockchain hash."""
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            cur = conn.execute("UPDATE ehr_records SET diagnosis = ? WHERE record_uuid = ?;", (altered_diagnosis, record_uuid))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def record_privacy_spend(self, hospital_id: str, round_label: str, epsilon_spent: float,
                             noise_multiplier: float, steps: int, delta: float = 1e-5,
                             rdp_vector: Optional[List[float]] = None,
                             target_epsilon: Optional[float] = None,
                             max_epsilon_budget: Optional[float] = None) -> Dict[str, Any]:
        """
        Persists per-round RDP vector inside THIS hospital's DB for true cumulative DP accounting.
        Uses BEGIN IMMEDIATE so simultaneous training jobs cannot overspend `max_epsilon_budget`.
        """
        import numpy as _np
        self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if rdp_vector is None:
            rdp_vec = compute_step_rdp_vector(float(noise_multiplier), int(steps)).tolist()
        else:
            rdp_vec = [float(x) for x in rdp_vector]
        step_eps = epsilon_from_rdp_vector(rdp_vec, float(delta))
        conn = self._connect(hospital_id)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            if max_epsilon_budget is not None:
                prev_rows = conn.execute(
                    "SELECT noise_multiplier, steps, rdp_vector_json FROM privacy_budget_log ORDER BY id ASC;"
                ).fetchall()
                summed = _np.zeros_like(RDP_ORDERS, dtype=_np.float64)
                for pr in prev_rows:
                    if pr["rdp_vector_json"]:
                        pv = _np.asarray(json.loads(pr["rdp_vector_json"]), dtype=_np.float64)
                        if pv.shape == RDP_ORDERS.shape:
                            summed += pv
                            continue
                    summed += compute_step_rdp_vector(float(pr["noise_multiplier"]), int(pr["steps"]))
                projected_eps = epsilon_from_rdp_vector(summed + _np.asarray(rdp_vec, dtype=_np.float64), float(delta))
                if projected_eps > float(max_epsilon_budget):
                    conn.rollback()
                    raise PermissionError(
                        f"Privacy budget exhausted for {hospital_id}: projected Îµ={projected_eps:.4f} exceeds max_epsilon_budget={float(max_epsilon_budget):.4f}."
                    )
            conn.execute(
                "INSERT INTO privacy_budget_log (round_label, epsilon_spent, noise_multiplier, steps, delta, rdp_vector_json, target_epsilon, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                (
                    round_label, float(step_eps), float(noise_multiplier), int(steps),
                    float(delta), json.dumps(rdp_vec),
                    float(target_epsilon) if target_epsilon is not None else None, now,
                ),
            )
            conn.commit()
        finally:
            conn.close()
        return self.get_privacy_budget_summary(hospital_id)

    def get_privacy_budget_summary(self, hospital_id: str) -> Dict[str, Any]:
        """Sums persisted per-round RDP vectors across ALL hospital runs and converts to (eps, delta)-DP."""
        import numpy as _np
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            rows = conn.execute(
                "SELECT epsilon_spent, noise_multiplier, steps, delta, rdp_vector_json, target_epsilon FROM privacy_budget_log ORDER BY id ASC;"
            ).fetchall()
            if not rows:
                return {
                    "hospital_id": hospital_id, "runs": 0, "total_steps": 0,
                    "target_epsilon_latest": None, "achieved_epsilon_latest": 0.0,
                    "cumulative_achieved_epsilon_rdp": 0.0, "cumulative_epsilon_basic": 0.0,
                    "delta": 1e-5,
                    "accounting_note": "No DP training runs recorded yet for this hospital.",
                }
            summed_rdp = _np.zeros_like(RDP_ORDERS, dtype=_np.float64)
            total_steps = 0
            basic_sum = 0.0
            delta = float(rows[-1]["delta"] or 1e-5)
            for r in rows:
                total_steps += int(r["steps"] or 0)
                basic_sum += float(r["epsilon_spent"] or 0.0)
                if r["rdp_vector_json"]:
                    vec = _np.asarray(json.loads(r["rdp_vector_json"]), dtype=_np.float64)
                    if vec.shape == RDP_ORDERS.shape:
                        summed_rdp += vec
                        continue
                summed_rdp += compute_step_rdp_vector(float(r["noise_multiplier"]), int(r["steps"]))
            cum_rdp_eps = epsilon_from_rdp_vector(summed_rdp, delta)
            return {
                "hospital_id": hospital_id,
                "runs": len(rows),
                "total_steps": total_steps,
                "target_epsilon_latest": float(rows[-1]["target_epsilon"]) if rows[-1]["target_epsilon"] is not None else None,
                "achieved_epsilon_latest": round(float(rows[-1]["epsilon_spent"]), 4),
                "cumulative_achieved_epsilon_rdp": round(float(cum_rdp_eps), 4),
                "cumulative_epsilon_basic": round(float(basic_sum), 4),
                "delta": delta,
                "accounting_note": "Exact Gaussian RDP sequential composition over persisted per-run RDP vectors (tighter than naive epsilon summation).",
            }
        finally:
            conn.close()

    def get_dataset_eligibility_stats(self, hospital_id: str) -> Dict[str, Any]:
        """Returns real hospital-level dataset eligibility statistics (Phase 16D)."""
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            total_reports = int(conn.execute("SELECT COUNT(*) FROM patient_reports;").fetchone()[0])
            ehr_rows = conn.execute("SELECT patient_id, clinical_metrics_json FROM ehr_records;").fetchall()
            imported_cnt = int(conn.execute("SELECT COUNT(*) FROM local_training_samples;").fetchone()[0])
            consented_pids = {
                int(r["patient_id"])
                for r in conn.execute("SELECT patient_id FROM patient_consents WHERE research_consent = 1;").fetchall()
            }
            labeled_ehr = 0
            eligible_ehr = 0
            exclusions: Dict[str, int] = {"missing_consent": 0, "missing_label_or_features": 0}
            for row in ehr_rows:
                raw_m = self.key_manager.decrypt_field(hospital_id, row["clinical_metrics_json"] or "{}", "clinical_metrics")
                try:
                    m = json.loads(raw_m)
                except Exception:
                    m = {}
                has_label = m.get("target") in (0, 1, "0", "1")
                if not has_label or encode_clinical_record(m) is None:
                    exclusions["missing_label_or_features"] += 1
                    continue
                labeled_ehr += 1
                if int(row["patient_id"]) not in consented_pids:
                    exclusions["missing_consent"] += 1
                    continue
                eligible_ehr += 1
            return {
                "hospital_id": hospital_id,
                "total_uploaded_reports": total_reports,
                "total_ehr_records": len(ehr_rows),
                "labeled_ehr_records": labeled_ehr,
                "consented_patients": len(consented_pids),
                "eligible_ehr_records": eligible_ehr,
                "imported_deidentified_samples": imported_cnt,
                "total_training_eligible": eligible_ehr + imported_cnt,
                "excluded_ehr_records": len(ehr_rows) - eligible_ehr,
                "exclusion_reasons": exclusions,
            }
        finally:
            conn.close()

    def evaluate_and_promote_candidate_model(
        self, hospital_id: str, round_number: int, expected_hash: str,
        candidate_vec, x_val, y_val,
        blockchain_tx_hash: Optional[str] = None,
        blockchain_block: Optional[int] = None,
        min_val_samples: int = 10,
        max_accuracy_drop_pct: float = 5.0,
    ) -> Dict[str, Any]:
        """
        Phase 16G safe candidate lifecycle:
        verify hash & dims -> evaluate locally -> compare vs active model -> promote ONLY if ACCEPTED.
        Returns explicit decision: ACCEPTED | REJECTED | INSUFFICIENT_EVIDENCE | QUARANTINED.
        """
        import numpy as _np
        from common import NUM_PARAMS, evaluate_parameters, hash_parameters

        vec = _np.asarray(candidate_vec, dtype=_np.float64).reshape(-1)
        if vec.shape != (NUM_PARAMS,) or not _np.all(_np.isfinite(vec)):
            self.save_adopted_global_model(
                hospital_id, round_number, "INVALID_DIM_OR_NAN",
                {"decision": "QUARANTINED", "reason": "Bad dimensions or NaN/Inf"},
                blockchain_tx_hash, blockchain_block, verified_hash_match=False,
            )
            return {"decision": "QUARANTINED", "adopted": False, "reason": "Invalid dimensions or non-finite parameters."}

        actual_hash = hash_parameters(vec)
        if not expected_hash or actual_hash.lower() != expected_hash.lower():
            self.save_adopted_global_model(
                hospital_id, round_number, actual_hash,
                {"decision": "REJECTED", "reason": "Hash mismatch"},
                blockchain_tx_hash, blockchain_block, verified_hash_match=False,
            )
            return {"decision": "REJECTED", "adopted": False, "reason": "Global model SHA-256 hash mismatch."}

        if len(y_val) < int(min_val_samples) or len(set(_np.asarray(y_val).tolist())) < 2:
            return {"decision": "INSUFFICIENT_EVIDENCE", "adopted": False, "reason": f"Need >= {min_val_samples} labeled validation samples across both classes (got {len(y_val)})."}

        cand_metrics = evaluate_parameters(x_val, y_val, vec)
        active = self.get_latest_adopted_global_model(hospital_id)
        if active and active.get("model", {}).get("coefficients"):
            prev_vec = _np.asarray(active["model"]["coefficients"] + [active["model"].get("intercept", 0.0)], dtype=_np.float64)
            prev_metrics = evaluate_parameters(x_val, y_val, prev_vec)
            if cand_metrics["accuracy"] + float(max_accuracy_drop_pct) < prev_metrics["accuracy"]:
                return {
                    "decision": "REJECTED",
                    "adopted": False,
                    "reason": f"Candidate regressed accuracy from {prev_metrics['accuracy']}% to {cand_metrics['accuracy']}% (> {max_accuracy_drop_pct}% drop tolerance).",
                    "candidate_metrics": cand_metrics,
                    "active_metrics": prev_metrics,
                }

        payload = {
            "coefficients": vec[:-1].tolist(),
            "intercept": float(vec[-1]),
            "decision": "ACCEPTED",
            "local_eval_metrics": cand_metrics,
            "parent_model_hash": active["global_model_hash"] if active else None,
        }
        self.save_adopted_global_model(
            hospital_id, round_number, actual_hash, payload,
            blockchain_tx_hash=blockchain_tx_hash, blockchain_block=blockchain_block,
            verified_hash_match=True,
        )
        return {
            "decision": "ACCEPTED",
            "adopted": True,
            "global_model_hash": actual_hash,
            "candidate_metrics": cand_metrics,
        }

    def save_adopted_global_model(self, hospital_id: str, round_number: int, global_model_hash: str,
                                  model_payload: Dict[str, Any], blockchain_tx_hash: Optional[str] = None,
                                  blockchain_block: Optional[int] = None, verified_hash_match: bool = True,
                                  decision_status: Optional[str] = None, decision_reason: str = "",
                                  policy: Optional[Dict[str, Any]] = None, decided_by: str = "hospital-policy",
                                  set_active: Optional[bool] = None) -> int:
        """Persists a candidate evaluation or adopted global model inside THIS hospital's local database."""
        self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        status = decision_status or model_payload.get("decision") or ("ACCEPTED" if verified_hash_match else "REJECTED")
        activate = (status == "ACCEPTED" and bool(verified_hash_match)) if set_active is None else bool(set_active)
        conn = self._connect(hospital_id)
        try:
            if activate:
                conn.execute("UPDATE adopted_global_models SET is_active = 0 WHERE is_active = 1;")
            cur = conn.execute(
                "INSERT INTO adopted_global_models ("
                "round_number, global_model_hash, blockchain_tx_hash, blockchain_block, "
                "verified_hash_match, model_json, adopted_at, decision_status, decision_reason, "
                "policy_json, is_active, decided_by"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);",
                (
                    int(round_number), str(global_model_hash), blockchain_tx_hash, blockchain_block,
                    1 if verified_hash_match else 0, json.dumps(model_payload), now,
                    status, str(decision_reason or model_payload.get("reason") or ""),
                    json.dumps(policy or {}), 1 if activate else 0, str(decided_by),
                ),
            )
            conn.commit()
            return int(cur.lastrowid)
        finally:
            conn.close()

    def get_latest_adopted_global_model(self, hospital_id: str) -> Optional[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            row = conn.execute(
                "SELECT id, round_number, global_model_hash, blockchain_tx_hash, blockchain_block, "
                "verified_hash_match, adopted_at, model_json, decision_status, decision_reason, is_active "
                "FROM adopted_global_models WHERE verified_hash_match = 1 AND is_active = 1 ORDER BY id DESC LIMIT 1;"
            ).fetchone()
            if not row:
                row = conn.execute(
                    "SELECT id, round_number, global_model_hash, blockchain_tx_hash, blockchain_block, "
                    "verified_hash_match, adopted_at, model_json, decision_status, decision_reason, is_active "
                    "FROM adopted_global_models WHERE verified_hash_match = 1 AND COALESCE(decision_status, 'ACCEPTED') = 'ACCEPTED' ORDER BY id DESC LIMIT 1;"
                ).fetchone()
            if not row:
                return None
            return {
                "id": row["id"],
                "round_number": row["round_number"],
                "global_model_hash": row["global_model_hash"],
                "blockchain_tx_hash": row["blockchain_tx_hash"],
                "blockchain_block": row["blockchain_block"],
                "verified_hash_match": bool(row["verified_hash_match"]),
                "decision_status": row["decision_status"] or "ACCEPTED",
                "decision_reason": row["decision_reason"] or "",
                "is_active": bool(row["is_active"]),
                "adopted_at": row["adopted_at"],
                "model": json.loads(row["model_json"]),
            }
        finally:
            conn.close()

    def list_hospital_models(self, hospital_id: str) -> List[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            rows = conn.execute(
                "SELECT id, round_number, global_model_hash, blockchain_tx_hash, blockchain_block, "
                "verified_hash_match, adopted_at, decision_status, decision_reason, is_active, decided_by, model_json "
                "FROM adopted_global_models ORDER BY id DESC;"
            ).fetchall()
            out = []
            for r in rows:
                payload = json.loads(r["model_json"] or "{}")
                out.append({
                    "id": r["id"],
                    "round_number": r["round_number"],
                    "global_model_hash": r["global_model_hash"],
                    "blockchain_tx_hash": r["blockchain_tx_hash"],
                    "blockchain_block": r["blockchain_block"],
                    "verified_hash_match": bool(r["verified_hash_match"]),
                    "decision_status": r["decision_status"] or ("ACCEPTED" if r["verified_hash_match"] else "REJECTED"),
                    "decision_reason": r["decision_reason"] or payload.get("reason", ""),
                    "is_active": bool(r["is_active"]),
                    "decided_by": r["decided_by"] or "hospital-policy",
                    "local_eval_metrics": payload.get("local_eval_metrics"),
                    "adopted_at": r["adopted_at"],
                })
            return out
        finally:
            conn.close()

    def select_active_hospital_model(self, hospital_id: str, model_id: int, actor_id: str, reason: str = "Authorized rollback") -> Dict[str, Any]:
        """Switches THIS hospital's active model to a previously verified ACCEPTED version (rollback)."""
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            row = conn.execute("SELECT * FROM adopted_global_models WHERE id = ?;", (int(model_id),)).fetchone()
            if not row:
                raise ValueError(f"Model record #{model_id} not found for {hospital_id}.")
            if int(row["verified_hash_match"]) != 1 or (row["decision_status"] or "ACCEPTED") not in ("ACCEPTED", "ROLLED_BACK"):
                raise PermissionError(f"Cannot activate unverified or rejected model #{model_id} (status={row['decision_status']}).")
            conn.execute("UPDATE adopted_global_models SET is_active = 0 WHERE is_active = 1;")
            conn.execute(
                "UPDATE adopted_global_models SET is_active = 1, decision_reason = ?, decided_by = ? WHERE id = ?;",
                (f"{reason} (activated by {actor_id})", str(actor_id), int(model_id)),
            )
            conn.commit()
            return self.get_latest_adopted_global_model(hospital_id)
        finally:
            conn.close()

    def predict_with_hospital_model(self, hospital_id: str, features: Dict[str, Any]) -> Dict[str, Any]:
        """Runs inference using strictly THIS hospital's currently active verified model."""
        import numpy as _np
        active = self.get_latest_adopted_global_model(hospital_id)
        if not active or not active.get("model", {}).get("coefficients"):
            raise LookupError(f"No verified active global model adopted yet for hospital '{hospital_id}'.")
        vec = encode_clinical_record(features)
        if vec is None:
            raise ValueError("Invalid or incomplete cardiovascular feature payload.")
        coeffs = _np.asarray(active["model"]["coefficients"], dtype=_np.float64)
        intercept = float(active["model"].get("intercept", 0.0))
        logit = float(_np.dot(_np.asarray(vec, dtype=_np.float64), coeffs) + intercept)
        prob = float(1.0 / (1.0 + _np.exp(-max(-30.0, min(30.0, logit)))))
        return {
            "hospital_id": hospital_id,
            "model_id": active["id"],
            "model_round": active["round_number"],
            "model_hash": active["global_model_hash"],
            "risk_probability": round(prob, 4),
            "risk_percent": round(prob * 100.0, 2),
            "risk_tier": "HIGH" if prob >= 0.7 else ("MODERATE" if prob >= 0.4 else "LOW"),
        }

    # ==========================================
    # PATIENT CONSENT & BREAK-GLASS EMERGENCY ACCESS
    # ==========================================
    def get_patient_consent(self, hospital_id: str, patient_id: int) -> Dict[str, Any]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            row = conn.execute("SELECT * FROM patient_consents WHERE patient_id = ?;", (int(patient_id),)).fetchone()
            if row:
                return {
                    "patient_id": int(row["patient_id"]),
                    "research_consent": bool(row["research_consent"]),
                    "record_sharing_consent": bool(row["record_sharing_consent"]),
                    "consent_version": row["consent_version"],
                    "updated_at": row["updated_at"],
                }
            return {
                "patient_id": int(patient_id),
                "research_consent": False,
                "record_sharing_consent": False,
                "consent_version": "1.0",
                "updated_at": None,
            }
        finally:
            conn.close()

    def set_patient_consent(self, hospital_id: str, patient_id: int,
                            research_consent: bool, record_sharing_consent: bool,
                            consent_version: str = "1.0", purpose: str = "federated-cardiovascular-research") -> Dict[str, Any]:
        self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        action = "GRANTED" if research_consent else "WITHDRAWN"
        conn = self._connect(hospital_id)
        try:
            conn.execute("""
                INSERT INTO patient_consents (patient_id, research_consent, record_sharing_consent, consent_version, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(patient_id) DO UPDATE SET
                    research_consent = excluded.research_consent,
                    record_sharing_consent = excluded.record_sharing_consent,
                    consent_version = excluded.consent_version,
                    updated_at = excluded.updated_at;
            """, (int(patient_id), 1 if research_consent else 0, 1 if record_sharing_consent else 0, str(consent_version)[:20], now))
            conn.execute("""
                INSERT INTO patient_consent_history (
                    patient_id, research_consent, record_sharing_consent, consent_version,
                    purpose, action, hospital_id, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """, (int(patient_id), 1 if research_consent else 0, 1 if record_sharing_consent else 0, str(consent_version)[:20], str(purpose)[:120], action, hospital_id, now))
            clinical_journal.event(conn, "consent", patient_id, 0, patient_id, f"research={int(research_consent)},sharing={int(record_sharing_consent)}")
            conn.commit()
            return self.get_patient_consent(hospital_id, patient_id)
        finally:
            conn.close()

    def get_patient_consent_history(self, hospital_id: str, patient_id: int) -> List[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            rows = conn.execute(
                "SELECT consent_version, purpose, action, research_consent, record_sharing_consent, recorded_at FROM patient_consent_history WHERE patient_id = ? ORDER BY id DESC;",
                (int(patient_id),),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def filter_sharing_restricted_patients(self, hospital_id: str, doctor_id: int, patient_id=None, candidates=()) -> set:
        """
        Option A record-sharing consent enforcement:
        Returns patient_ids in `hospital_id` that explicitly set `record_sharing_consent = 0`
        AND are NOT accessible to `doctor_id` as their treating doctor (authored an EHR)
        or via an active non-expired break-glass grant.
        """
        self.ensure_hospital_db(hospital_id)
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        try:
            revoked = {
                int(r["patient_id"])
                for r in conn.execute("SELECT patient_id FROM patient_consents WHERE record_sharing_consent = 0;").fetchall()
            }
            if self.site.hospital:
                # Site accounts start private. Absence of a consent row is not a grant.
                if candidates:
                    granted = {int(r[0]) for r in conn.execute(
                        "SELECT patient_id FROM patient_consents WHERE record_sharing_consent=1")}
                    revoked.update(set(candidates) - granted)
                revoked.update(int(r[0]) for r in conn.execute("""
                    SELECT patient_id FROM (
                        SELECT patient_id FROM patient_profiles UNION SELECT patient_id FROM patient_reports
                        UNION SELECT patient_id FROM ehr_records UNION SELECT ? AS patient_id
                    ) WHERE patient_id IS NOT NULL AND patient_id NOT IN (
                        SELECT patient_id FROM patient_consents WHERE record_sharing_consent=1
                    )
                """, (patient_id,)))
            if not revoked:
                return set()
            treating = {
                int(r["patient_id"])
                for r in conn.execute("SELECT DISTINCT patient_id FROM ehr_records WHERE doctor_id = ?;", (int(doctor_id),)).fetchall()
            }
            bg = {
                int(r["patient_id"])
                for r in conn.execute(
                    "SELECT patient_id FROM break_glass_events WHERE doctor_id = ? AND expires_at > ?;",
                    (int(doctor_id), now_iso),
                ).fetchall()
            }
            return revoked - treating - bg
        finally:
            conn.close()

    def doctor_can_access_patient(self, hospital_id: str, doctor_id: int, patient_id: int) -> bool:
        """Returns False iff Option A blocks `doctor_id` from reading `patient_id`'s records/reports."""
        return int(patient_id) not in self.filter_sharing_restricted_patients(hospital_id, int(doctor_id), int(patient_id))

    def log_break_glass_access(self, hospital_id: str, event_uuid: str, doctor_id: int,
                               doctor_name: str, patient_id: int, justification: str,
                               ttl_minutes: int = 30) -> Dict[str, Any]:
        clean_just = str(justification or "").strip()
        if len(clean_just) < 15:
            raise ValueError("Break-glass emergency access requires a clinical justification of at least 15 characters.")
        self.ensure_hospital_db(hospital_id)
        now_dt = datetime.datetime.now(datetime.timezone.utc)
        exp_dt = now_dt + datetime.timedelta(minutes=max(5, min(60, int(ttl_minutes))))
        conn = self._connect(hospital_id)
        try:
            conn.execute("""
                INSERT INTO break_glass_events (event_uuid, doctor_id, doctor_name, patient_id, hospital_id, justification, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """, (event_uuid, int(doctor_id), str(doctor_name)[:100], int(patient_id), hospital_id, clean_just[:400], exp_dt.isoformat(), now_dt.isoformat()))
            clinical_journal.event(conn, "break_glass", patient_id, 0, doctor_id, event_uuid)
            conn.commit()
        finally:
            conn.close()
        return {
            "event_uuid": event_uuid, "doctor_id": int(doctor_id), "doctor_name": doctor_name,
            "patient_id": int(patient_id), "hospital_id": hospital_id,
            "justification": clean_just[:400], "expires_at": exp_dt.isoformat(),
            "created_at": now_dt.isoformat(),
        }

    def list_break_glass_events(self, hospital_id: str) -> List[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            rows = conn.execute("SELECT * FROM break_glass_events ORDER BY created_at DESC LIMIT 100;").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_database_stats(self, hospital_id: str) -> Dict[str, Any]:
        path = self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            return {
                "hospital_id": hospital_id,
                "db_file": os.path.basename(path),
                "isolated": True,
                "ehr_count": conn.execute("SELECT COUNT(*) AS c FROM ehr_records;").fetchone()["c"],
                "reports_count": conn.execute("SELECT COUNT(*) AS c FROM patient_reports;").fetchone()["c"],
                "training_samples": conn.execute("SELECT COUNT(*) AS c FROM local_training_samples;").fetchone()["c"],
                "size_kb": round(os.path.getsize(path) / 1024, 1),
            }
        finally:
            conn.close()


hospital_db_manager = HospitalDatabaseManager()
