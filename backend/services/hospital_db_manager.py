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
from typing import Any, Dict, List, Optional, Tuple

_fl_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "fl_core"))
if _fl_dir not in sys.path:
    sys.path.insert(0, _fl_dir)

from common import HOSPITAL_TO_UCI_COHORT, encode_clinical_record, load_real_cohort_for_hospital

DATA_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "hospitals"))
ALLOWED_REPORT_EXTS = {".pdf", ".png", ".jpg", ".jpeg", ".txt", ".csv"}
MAX_REPORT_BYTES = 5 * 1024 * 1024  # 5 MB


def _safe_id(hospital_id: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_-]", "", str(hospital_id or "").strip())
    if not clean:
        raise ValueError("Invalid hospital_id")
    return clean


class HospitalDatabaseManager:
    def __init__(self, root_dir: str = DATA_ROOT):
        self.root_dir = root_dir
        os.makedirs(self.root_dir, exist_ok=True)
        # Bootstrap isolated DB files for the 4 known hospitals
        for hid in HOSPITAL_TO_UCI_COHORT:
            self.ensure_hospital_db(hid)

    def db_path(self, hospital_id: str) -> str:
        return os.path.join(self.root_dir, f"{_safe_id(hospital_id)}.db")

    def uploads_dir(self, hospital_id: str) -> str:
        d = os.path.join(self.root_dir, f"{_safe_id(hospital_id)}_uploads")
        os.makedirs(d, exist_ok=True)
        return d

    def _connect(self, hospital_id: str) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path(hospital_id))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def ensure_hospital_db(self, hospital_id: str) -> str:
        hid = _safe_id(hospital_id)
        path = self.db_path(hid)
        conn = self._connect(hid)
        try:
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
            """)
            # Seed real clinical cohort ONCE per isolated hospital DB (zero fabricated rows)
            cnt = conn.execute("SELECT COUNT(*) AS c FROM local_training_samples;").fetchone()["c"]
            if cnt == 0:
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
        return {
            "record_uuid": row["record_uuid"],
            "patient_id": row["patient_id"],
            "doctor_id": row["doctor_id"],
            "patient_name": row["patient_name"],
            "doctor_name": row["doctor_name"],
            "doctor_specialty": row["doctor_specialty"],
            "doctor_license": row["doctor_license"],
            "hospital_id": row["hospital_id"],
            "hospital_name": row["hospital_name"],
            "diagnosis": row["diagnosis"],
            "clinical_metrics": json.loads(row["clinical_metrics_json"] or "{}"),
            "record_hash": row["record_hash"],
            "blockchain_tx_hash": row["blockchain_tx_hash"],
            "qr_code_url": row["qr_code_url"],
            "version": row["version"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def save_ehr(self, hospital_id: str, record: Dict[str, Any], change_note: str = "Initial record") -> Dict[str, Any]:
        self.ensure_hospital_db(hospital_id)
        now = record.get("created_at") or datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        try:
            conn.execute("""
                INSERT INTO ehr_records (
                    record_uuid, patient_id, doctor_id, patient_name, doctor_name,
                    doctor_specialty, doctor_license, hospital_id, hospital_name,
                    diagnosis, clinical_metrics_json, record_hash, blockchain_tx_hash,
                    qr_code_url, version, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                ON CONFLICT(record_uuid) DO UPDATE SET
                    diagnosis = excluded.diagnosis,
                    clinical_metrics_json = excluded.clinical_metrics_json,
                    record_hash = excluded.record_hash,
                    blockchain_tx_hash = excluded.blockchain_tx_hash,
                    qr_code_url = excluded.qr_code_url,
                    updated_at = excluded.updated_at;
            """, (
                record["record_uuid"], int(record["patient_id"]), int(record["doctor_id"]),
                record.get("patient_name"), record.get("doctor_name"),
                record.get("doctor_specialty", "General Medicine"), record.get("doctor_license"),
                hospital_id, record.get("hospital_name", hospital_id),
                record["diagnosis"], json.dumps(record.get("clinical_metrics") or {}),
                record["record_hash"], record.get("blockchain_tx_hash"),
                record.get("qr_code_url"), now, now,
            ))
            conn.execute("""
                INSERT INTO ehr_versions (
                    record_uuid, version, diagnosis, clinical_metrics_json, record_hash,
                    blockchain_tx_hash, updated_by_doctor_id, updated_by_name, change_note, created_at
                ) VALUES (?, 1, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                record["record_uuid"], record["diagnosis"], json.dumps(record.get("clinical_metrics") or {}),
                record["record_hash"], record.get("blockchain_tx_hash"),
                int(record["doctor_id"]), record.get("doctor_name"), change_note, now,
            ))
            conn.commit()
        finally:
            conn.close()
        record["version"] = 1
        record["updated_at"] = now
        return record

    def update_ehr(self, hospital_id: str, record_uuid: str, diagnosis: str,
                   clinical_metrics: Dict[str, Any], new_hash: str, tx_hash: str,
                   qr_url: str, updated_by_id: int, updated_by_name: str,
                   change_note: str = "Updated by attending clinician") -> Optional[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        try:
            existing = conn.execute("SELECT * FROM ehr_records WHERE record_uuid = ?;", (record_uuid,)).fetchone()
            if not existing:
                return None
            new_ver = int(existing["version"] or 1) + 1
            conn.execute("""
                UPDATE ehr_records
                SET diagnosis = ?, clinical_metrics_json = ?, record_hash = ?,
                    blockchain_tx_hash = ?, qr_code_url = ?, version = ?, updated_at = ?
                WHERE record_uuid = ?;
            """, (diagnosis, json.dumps(clinical_metrics), new_hash, tx_hash, qr_url, new_ver, now, record_uuid))
            conn.execute("""
                INSERT INTO ehr_versions (
                    record_uuid, version, diagnosis, clinical_metrics_json, record_hash,
                    blockchain_tx_hash, updated_by_doctor_id, updated_by_name, change_note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                record_uuid, new_ver, diagnosis, json.dumps(clinical_metrics), new_hash,
                tx_hash, updated_by_id, updated_by_name, change_note, now,
            ))
            conn.commit()
            updated = conn.execute("SELECT * FROM ehr_records WHERE record_uuid = ?;", (record_uuid,)).fetchone()
            return self._row_to_ehr(updated)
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
            return [dict(r) for r in rows]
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
                return dict(row)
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
                str(profile.get("full_name", ""))[:100],
                str(profile.get("phone", ""))[:40],
                str(profile.get("date_of_birth", ""))[:20],
                str(profile.get("blood_group", ""))[:10],
                str(profile.get("allergies", ""))[:250],
                str(profile.get("emergency_contact", ""))[:120],
                str(profile.get("address", ""))[:250],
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
                    blockchain_tx_hash: Optional[str] = None) -> Dict[str, Any]:
        self.ensure_hospital_db(hospital_id)
        if len(content_bytes) > MAX_REPORT_BYTES:
            raise ValueError("File exceeds the 5 MB limit.")
        ext = os.path.splitext(original_filename or "")[1].lower()
        if ext not in ALLOWED_REPORT_EXTS:
            raise ValueError(f"Unsupported file type '{ext}'. Allowed: {', '.join(sorted(ALLOWED_REPORT_EXTS))}")
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(original_filename))[:120]
        stored_name = f"{_safe_id(report_uuid)}{ext}"
        dest = os.path.join(self.uploads_dir(hospital_id), stored_name)
        with open(dest, "wb") as f:
            f.write(content_bytes)
        file_hash = "0x" + hashlib.sha256(content_bytes).hexdigest()
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        try:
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
                str(notes or "")[:300], int(uploaded_by), now,
            ))
            conn.commit()
        finally:
            conn.close()
        return {
            "report_uuid": report_uuid, "patient_id": int(patient_id), "hospital_id": hospital_id,
            "original_filename": safe_name, "content_type": content_type, "size_bytes": len(content_bytes),
            "file_hash": file_hash, "blockchain_tx_hash": blockchain_tx_hash,
            "report_type": report_type, "notes": notes, "created_at": now,
        }

    def list_reports(self, hospital_id: str, patient_id: Optional[int] = None) -> List[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            if patient_id is not None:
                rows = conn.execute("SELECT * FROM patient_reports WHERE patient_id = ? ORDER BY created_at DESC;", (int(patient_id),)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM patient_reports ORDER BY created_at DESC;").fetchall()
            return [
                {k: r[k] for k in ("report_uuid", "patient_id", "hospital_id", "original_filename", "content_type", "size_bytes", "file_hash", "blockchain_tx_hash", "report_type", "notes", "created_at")}
                for r in rows
            ]
        finally:
            conn.close()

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
            for row in conn.execute("SELECT clinical_metrics_json FROM ehr_records;"):
                metrics = json.loads(row["clinical_metrics_json"] or "{}")
                if "target" in metrics and str(metrics["target"]) in ("0", "1"):
                    vec = encode_clinical_record(metrics)
                    if vec is not None:
                        X.append(vec)
                        y.append(int(metrics["target"]))
                        ehr_labeled_count += 1
        finally:
            conn.close()
        return X, y, {"cohort_samples": cohort_count, "labeled_ehr_samples": ehr_labeled_count, "total": len(y)}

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
                             noise_multiplier: float, steps: int, delta: float = 1e-5) -> Dict[str, Any]:
        """Persists cumulative DP privacy accounting per hospital (never resets on server restart)."""
        self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        try:
            conn.execute(
                "INSERT INTO privacy_budget_log (round_label, epsilon_spent, noise_multiplier, steps, delta, created_at) VALUES (?, ?, ?, ?, ?, ?);",
                (round_label, float(epsilon_spent), float(noise_multiplier), int(steps), float(delta), now),
            )
            conn.commit()
        finally:
            conn.close()
        return self.get_privacy_budget_summary(hospital_id)

    def get_privacy_budget_summary(self, hospital_id: str) -> Dict[str, Any]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            row = conn.execute(
                "SELECT COUNT(*) AS runs, COALESCE(SUM(steps), 0) AS total_steps, COALESCE(SUM(epsilon_spent), 0.0) AS cumulative_epsilon FROM privacy_budget_log;"
            ).fetchone()
            return {
                "hospital_id": hospital_id,
                "runs": int(row["runs"]),
                "total_steps": int(row["total_steps"]),
                "cumulative_epsilon_basic": round(float(row["cumulative_epsilon"]), 4),
                "accounting_note": "Basic sequential composition across persisted hospital runs (upper bound). Individual runs use Gaussian RDP.",
            }
        finally:
            conn.close()

    def save_adopted_global_model(self, hospital_id: str, round_number: int, global_model_hash: str,
                                  model_payload: Dict[str, Any], blockchain_tx_hash: Optional[str] = None,
                                  blockchain_block: Optional[int] = None, verified_hash_match: bool = True) -> None:
        """Persists the redistributed global model inside THIS hospital's local database."""
        self.ensure_hospital_db(hospital_id)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self._connect(hospital_id)
        try:
            conn.execute(
                "INSERT INTO adopted_global_models (round_number, global_model_hash, blockchain_tx_hash, blockchain_block, verified_hash_match, model_json, adopted_at) VALUES (?, ?, ?, ?, ?, ?, ?);",
                (int(round_number), str(global_model_hash), blockchain_tx_hash, blockchain_block, 1 if verified_hash_match else 0, json.dumps(model_payload), now),
            )
            conn.commit()
        finally:
            conn.close()

    def get_latest_adopted_global_model(self, hospital_id: str) -> Optional[Dict[str, Any]]:
        self.ensure_hospital_db(hospital_id)
        conn = self._connect(hospital_id)
        try:
            row = conn.execute(
                "SELECT round_number, global_model_hash, blockchain_tx_hash, blockchain_block, verified_hash_match, adopted_at, model_json FROM adopted_global_models ORDER BY id DESC LIMIT 1;"
            ).fetchone()
            if not row:
                return None
            return {
                "round_number": row["round_number"],
                "global_model_hash": row["global_model_hash"],
                "blockchain_tx_hash": row["blockchain_tx_hash"],
                "blockchain_block": row["blockchain_block"],
                "verified_hash_match": bool(row["verified_hash_match"]),
                "adopted_at": row["adopted_at"],
                "model": json.loads(row["model_json"]),
            }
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
