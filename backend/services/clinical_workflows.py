"""
SecureHealth Chain - Phase 4 Clinical Workflows Service
Hospital-isolated Appointments, e-Prescriptions, and Laboratory Orders.

Design guarantees:
- All tables live strictly inside each hospital's own SQLite database via
  `HospitalDatabaseManager._connect(hospital_id)` (zero cross-hospital leakage).
- Every mutation appends a hash-chained `clinical_events` entry inside the SAME
  SQLite transaction (`clinical_journal.event()`).
- Strict state machines prevent invalid or backwards transitions.
- Appointments guard against double-booking the same doctor at the same slot.
- Prescriptions carry a canonical SHA-256 `rx_hash` (tamper-verified on read)
  and check recorded patient allergies (requiring explicit clinician override).
- Laboratory orders track lifecycle (`ORDERED` -> `SAMPLE_COLLECTED` ->
  `IN_PROGRESS` -> `COMPLETED`) and emit a `lab_critical_result` audit event
  whenever `abnormal_flag == "CRITICAL"`.
"""

import datetime
import hashlib
import json
import os
import re
import uuid
from contextlib import closing
from typing import Any, Dict, List, Optional, Set, Tuple

from services import clinical_journal

VISIT_TYPES = (
    "Consultation",
    "Follow-up",
    "Cardiology",
    "Lab Review",
    "Telehealth",
    "Emergency",
)

APPOINTMENT_STATUSES = (
    "SCHEDULED",
    "CONFIRMED",
    "CHECKED_IN",
    "COMPLETED",
    "CANCELLED",
    "NO_SHOW",
)

VALID_APPOINTMENT_TRANSITIONS: Dict[str, Set[str]] = {
    "SCHEDULED": {"CONFIRMED", "CHECKED_IN", "CANCELLED", "NO_SHOW"},
    "CONFIRMED": {"CHECKED_IN", "COMPLETED", "CANCELLED", "NO_SHOW"},
    "CHECKED_IN": {"COMPLETED", "CANCELLED"},
    "COMPLETED": set(),
    "CANCELLED": set(),
    "NO_SHOW": set(),
}

RX_ROUTES = (
    "Oral",
    "IV",
    "IM",
    "Subcutaneous",
    "Topical",
    "Inhaled",
    "Sublingual",
)

VALID_RX_TRANSITIONS: Dict[str, Set[str]] = {
    "ACTIVE": {"DISPENSED", "CANCELLED", "COMPLETED"},
    "DISPENSED": {"COMPLETED"},
    "COMPLETED": set(),
    "CANCELLED": set(),
}

LAB_CATEGORIES = (
    "Blood Panel",
    "Lipid Profile",
    "Cardiac Biomarkers",
    "Metabolic / Glucose",
    "ECG / Imaging",
    "Urinalysis",
    "Other",
)

LAB_PRIORITIES = ("ROUTINE", "URGENT", "STAT")
LAB_ABNORMAL_FLAGS = ("NORMAL", "LOW", "HIGH", "CRITICAL")

VALID_LAB_TRANSITIONS: Dict[str, Set[str]] = {
    "ORDERED": {"SAMPLE_COLLECTED", "IN_PROGRESS", "CANCELLED"},
    "SAMPLE_COLLECTED": {"IN_PROGRESS", "CANCELLED"},
    "IN_PROGRESS": {"COMPLETED", "CANCELLED"},
    "COMPLETED": set(),
    "CANCELLED": set(),
}

PHASE4_SCHEMA = """
CREATE TABLE IF NOT EXISTS appointments (
    appointment_uuid TEXT PRIMARY KEY,
    hospital_id TEXT NOT NULL,
    patient_id INTEGER NOT NULL,
    patient_name TEXT NOT NULL,
    doctor_id INTEGER NOT NULL,
    doctor_name TEXT NOT NULL,
    scheduled_at TEXT NOT NULL,
    duration_minutes INTEGER NOT NULL DEFAULT 30,
    visit_type TEXT NOT NULL,
    reason TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'SCHEDULED',
    status_note TEXT DEFAULT '',
    created_by_id INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_appointments_hospital_slot
    ON appointments (hospital_id, doctor_id, scheduled_at);
CREATE INDEX IF NOT EXISTS idx_appointments_patient_slot
    ON appointments (hospital_id, patient_id, scheduled_at);

CREATE TABLE IF NOT EXISTS prescriptions (
    rx_uuid TEXT PRIMARY KEY,
    hospital_id TEXT NOT NULL,
    patient_id INTEGER NOT NULL,
    patient_name TEXT NOT NULL,
    doctor_id INTEGER NOT NULL,
    doctor_name TEXT NOT NULL,
    doctor_license TEXT DEFAULT '',
    ehr_record_uuid TEXT DEFAULT '',
    medication_name TEXT NOT NULL,
    dosage TEXT NOT NULL,
    frequency TEXT NOT NULL,
    route TEXT NOT NULL DEFAULT 'Oral',
    duration_days INTEGER NOT NULL DEFAULT 30,
    quantity INTEGER NOT NULL DEFAULT 30,
    refills_allowed INTEGER NOT NULL DEFAULT 0,
    instructions TEXT DEFAULT '',
    allergy_warning TEXT DEFAULT '',
    allergy_override INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    rx_hash TEXT NOT NULL,
    dispensed_by TEXT DEFAULT '',
    dispensed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_prescriptions_hospital_patient
    ON prescriptions (hospital_id, patient_id);

CREATE TABLE IF NOT EXISTS lab_orders (
    order_uuid TEXT PRIMARY KEY,
    hospital_id TEXT NOT NULL,
    patient_id INTEGER NOT NULL,
    patient_name TEXT NOT NULL,
    ordered_by_doctor_id INTEGER NOT NULL,
    ordered_by_doctor_name TEXT NOT NULL,
    test_code TEXT DEFAULT '',
    test_name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Blood Panel',
    priority TEXT NOT NULL DEFAULT 'ROUTINE',
    clinical_indication TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'ORDERED',
    result_value TEXT DEFAULT '',
    result_unit TEXT DEFAULT '',
    reference_range TEXT DEFAULT '',
    abnormal_flag TEXT DEFAULT '',
    result_notes TEXT DEFAULT '',
    completed_by_id INTEGER,
    completed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_lab_orders_hospital_patient
    ON lab_orders (hospital_id, patient_id);
"""


class ClinicalWorkflowError(Exception):
    """Raised with an explicit HTTP status code for safe API error responses."""

    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.message = message
        self.status_code = int(status_code)


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _parse_iso_slot(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        raise ClinicalWorkflowError("Scheduled date and time are required.", 400)
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ClinicalWorkflowError("Invalid appointment date/time format (expected ISO-8601).", 400) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    dt_utc = dt.astimezone(datetime.timezone.utc)
    # Round to whole minute for consistent double-booking detection.
    return dt_utc.replace(second=0, microsecond=0).isoformat()


def compute_rx_hash(payload: Dict[str, Any]) -> str:
    canonical = {
        "rx_uuid": str(payload.get("rx_uuid") or ""),
        "hospital_id": str(payload.get("hospital_id") or ""),
        "patient_id": int(payload.get("patient_id") or 0),
        "doctor_id": int(payload.get("doctor_id") or 0),
        "medication_name": str(payload.get("medication_name") or "").strip(),
        "dosage": str(payload.get("dosage") or "").strip(),
        "frequency": str(payload.get("frequency") or "").strip(),
        "route": str(payload.get("route") or "").strip(),
        "duration_days": int(payload.get("duration_days") or 0),
        "quantity": int(payload.get("quantity") or 0),
        "refills_allowed": int(payload.get("refills_allowed") or 0),
        "instructions": str(payload.get("instructions") or "").strip(),
        "created_at": str(payload.get("created_at") or ""),
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "0x" + hashlib.sha256(encoded).hexdigest()


# Local reference helper ONLY — NOT a licensed RxNorm / SNOMED drug-interaction database.
_ALLERGY_CLASS_SYNONYMS: Dict[str, Tuple[str, ...]] = {
    "penicillin": ("penicillin", "amoxicillin", "ampicillin", "piperacillin", "augmentin", "cloxacillin"),
    "sulfa": ("sulfa", "sulfamethoxazole", "cotrimoxazole", "sulfadiazine", "bactrim"),
    "nsaid": ("nsaid", "ibuprofen", "naproxen", "diclofenac", "aspirin", "ketorolac", "meloxicam"),
    "cephalosporin": ("cephalosporin", "ceftriaxone", "cefuroxime", "cephalexin", "cefixime"),
    "statin": ("statin", "atorvastatin", "rosuvastatin", "simvastatin", "pravastatin"),
    "ace": ("ace inhibitor", "enalapril", "lisinopril", "ramipril", "captopril"),
}

_HIGH_RISK_RX_PAIRS: Tuple[Tuple[Tuple[str, ...], Tuple[str, ...], str], ...] = (
    (("warfarin",), ("aspirin", "ibuprofen", "naproxen", "diclofenac"), "Increased bleeding risk"),
    (("sildenafil", "tadalafil"), ("nitroglycerin", "isosorbide"), "Severe hypotension risk"),
    (("digoxin",), ("amiodarone",), "Digoxin toxicity risk"),
    (("lisinopril", "enalapril", "ramipril"), ("spironolactone", "potassium"), "Hyperkalemia risk"),
)


def check_allergy_match(medication_name: str, allergies_text: str) -> Optional[str]:
    """Checks direct substring match and common local drug-class cross-reactivity (not RxNorm)."""
    med = str(medication_name or "").strip().lower()
    raw = str(allergies_text or "").strip()
    if not med or not raw:
        return None
    if raw.lower() in {"none", "nkda", "no known drug allergies", "no known allergies", "n/a", "-"}:
        return None
    tokens = [t.strip() for t in re.split(r"[,;\n/|]+", raw) if len(t.strip()) >= 3]
    for tok in tokens:
        tlow = tok.lower()
        if tlow in med or med in tlow:
            return f"Potential allergy match: recorded allergy '{tok}' vs medication '{medication_name}'."
        for cls_name, members in _ALLERGY_CLASS_SYNONYMS.items():
            if any(m in tlow for m in members) and any(m in med for m in members):
                return f"Potential {cls_name} class cross-reactivity: allergy '{tok}' vs '{medication_name}' (local helper)."
    return None


def check_active_interactions(medication_name: str, active_med_names: List[str]) -> Optional[str]:
    """Checks a small local list of high-risk concurrent medication pairs (NOT a full CDS/RxNorm DB)."""
    med = str(medication_name or "").strip().lower()
    if not med or not active_med_names:
        return None
    for existing in active_med_names:
        ex_low = str(existing or "").strip().lower()
        if not ex_low:
            continue
        for grp_a, grp_b, reason in _HIGH_RISK_RX_PAIRS:
            if (any(a in med for a in grp_a) and any(b in ex_low for b in grp_b)) or (
                any(b in med for b in grp_b) and any(a in ex_low for a in grp_a)
            ):
                return f"Potential interaction warning: '{medication_name}' with active '{existing}' ({reason}; local helper)."
    return None


def _row_to_rx(row: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row)
    out["allergy_override"] = bool(out.get("allergy_override"))
    out["hash_valid"] = compute_rx_hash(out) == out.get("rx_hash")
    return out


class ClinicalWorkflowsService:
    """Manages hospital-local Appointments, e-Prescriptions, and Lab Orders."""

    def __init__(self, hospital_db_manager):
        self.db_manager = hospital_db_manager

    def ensure_tables(self, hospital_id: str) -> None:
        self.db_manager.ensure_hospital_db(hospital_id)
        with closing(self.db_manager._connect(hospital_id)) as conn, conn:
            conn.executescript(PHASE4_SCHEMA)

    # ------------------------------------------------------------------
    # Appointments
    # ------------------------------------------------------------------

    def restricted_patients(self, hospital_id, actor):
        """Include patients whose only saved data is a clinical order or an appointment."""
        self.ensure_tables(hospital_id)
        with closing(self.db_manager._connect(hospital_id)) as conn:
            ids = {int(r[0]) for r in conn.execute("""
                SELECT patient_id FROM appointments UNION SELECT patient_id FROM prescriptions
                UNION SELECT patient_id FROM lab_orders""")}
            if actor["role"] in ("pharmacist", "lab_tech"):
                # Staff have no treating-doctor or emergency exception.
                return ids - {int(r[0]) for r in conn.execute(
                    "SELECT patient_id FROM patient_consents WHERE record_sharing_consent=1")}
        return self.db_manager.filter_sharing_restricted_patients(
            hospital_id, int(actor["id"]), candidates=ids)

    def _check_write(self, conn, hospital_id, actor, pid, *roles):
        from .site_scope import ScopeDenied
        role = actor.get("role")
        if role not in roles or actor.get("hospital_id") != hospital_id:
            raise ClinicalWorkflowError("Account cannot perform this action at this hospital.", 403)
        if role == "patient":
            if int(actor["id"]) != int(pid):
                raise ClinicalWorkflowError("You can only modify your own appointments.", 403)
            return
        if role == "doctor":
            try:
                clinical_journal.check_consent(conn, pid, actor["id"], bool(self.db_manager.site.hospital))
                return
            except ScopeDenied:
                pass
        elif actor.get("is_verified") and conn.execute(
                "SELECT 1 FROM patient_consents WHERE patient_id=? AND record_sharing_consent=1", (pid,)).fetchone():
            return
        raise ClinicalWorkflowError("Record sharing is unavailable for this account.", 403)

    def create_appointment(
        self,
        hospital_id: str,
        actor: Dict[str, Any],
        patient_id: int,
        patient_name: str,
        doctor_id: int,
        doctor_name: str,
        scheduled_at: str,
        duration_minutes: int = 30,
        visit_type: str = "Consultation",
        reason: str = "",
    ) -> Dict[str, Any]:
        self.ensure_tables(hospital_id)
        slot_iso = _parse_iso_slot(scheduled_at)
        try:
            dur = int(duration_minutes)
        except (TypeError, ValueError) as exc:
            raise ClinicalWorkflowError("duration_minutes must be a number.", 400) from exc
        if dur < 10 or dur > 180:
            raise ClinicalWorkflowError("duration_minutes must be between 10 and 180.", 400)
        vtype = str(visit_type or "Consultation").strip()
        if vtype not in VISIT_TYPES:
            raise ClinicalWorkflowError(f"Unsupported visit_type. Choose from: {', '.join(VISIT_TYPES)}.", 400)
        clean_reason = str(reason or "").strip()[:500]
        now = _now_iso()
        apt_uuid = f"APT-{uuid.uuid4().hex.upper()}"

        with closing(self.db_manager._connect(hospital_id)) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                self._check_write(conn, hospital_id, actor, patient_id, "doctor", "patient")
                conflict = conn.execute(
                    """
                    SELECT appointment_uuid FROM appointments
                    WHERE hospital_id = ? AND (doctor_id = ? OR patient_id = ?)
                      AND status IN ('SCHEDULED', 'CONFIRMED', 'CHECKED_IN')
                      AND unixepoch(scheduled_at) < unixepoch(?) + ? * 60
                      AND unixepoch(scheduled_at) + duration_minutes * 60 > unixepoch(?)
                    LIMIT 1;
                    """,
                    (hospital_id, int(doctor_id), int(patient_id), slot_iso, dur, slot_iso),
                ).fetchone()
                if conflict:
                    raise ClinicalWorkflowError(
                        "That time overlaps an active appointment for the patient or doctor.",
                        409,
                    )
                conn.execute(
                    """
                    INSERT INTO appointments (
                        appointment_uuid, hospital_id, patient_id, patient_name,
                        doctor_id, doctor_name, scheduled_at, duration_minutes,
                        visit_type, reason, status, status_note, created_by_id,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SCHEDULED', '', ?, ?, ?);
                    """,
                    (
                        apt_uuid, hospital_id, int(patient_id), str(patient_name or "").strip()[:160],
                        int(doctor_id), str(doctor_name or "").strip()[:160], slot_iso, dur,
                        vtype, clean_reason, int(actor["id"]), now, now,
                    ),
                )
                clinical_journal.event(
                    conn, "appointment_created", apt_uuid, 1, int(actor["id"]),
                    f"doctor={int(doctor_id)} patient={int(patient_id)} slot={slot_iso} type={vtype}",
                )
                row = conn.execute(
                    "SELECT * FROM appointments WHERE appointment_uuid = ?;",
                    (apt_uuid,),
                ).fetchone()
                conn.commit()
                return dict(row)
            except Exception:
                conn.rollback()
                raise

    def list_appointments(
        self,
        hospital_id: str,
        patient_id: Optional[int] = None,
        status: Optional[str] = None,
        restricted_patient_ids: Optional[Set[int]] = None,
    ) -> List[Dict[str, Any]]:
        self.ensure_tables(hospital_id)
        clauses = ["hospital_id = ?"]
        params: List[Any] = [hospital_id]
        if patient_id is not None:
            clauses.append("patient_id = ?")
            params.append(int(patient_id))
        if status and status.upper() in APPOINTMENT_STATUSES:
            clauses.append("status = ?")
            params.append(status.upper())
        sql = f"SELECT * FROM appointments WHERE {' AND '.join(clauses)} ORDER BY scheduled_at DESC, created_at DESC;"
        with closing(self.db_manager._connect(hospital_id)) as conn:
            rows = [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]
        if restricted_patient_ids:
            rows = [r for r in rows if int(r["patient_id"]) not in restricted_patient_ids]
        return rows

    def update_appointment_status(
        self,
        hospital_id: str,
        actor: Dict[str, Any],
        appointment_uuid: str,
        new_status: str,
        note: str = "",
    ) -> Dict[str, Any]:
        self.ensure_tables(hospital_id)
        target_status = str(new_status or "").strip().upper()
        if target_status not in APPOINTMENT_STATUSES:
            raise ClinicalWorkflowError(f"Invalid status '{target_status}'.", 400)
        if actor.get("role") == "patient" and target_status != "CANCELLED":
            raise ClinicalWorkflowError("Patients may only cancel their own appointments.", 403)
        clean_note = str(note or "").strip()[:300]
        now = _now_iso()

        with closing(self.db_manager._connect(hospital_id)) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = conn.execute(
                    "SELECT * FROM appointments WHERE hospital_id = ? AND appointment_uuid = ?;",
                    (hospital_id, str(appointment_uuid or "").strip()),
                ).fetchone()
                if not existing:
                    raise ClinicalWorkflowError("Appointment not found in your hospital.", 404)
                self._check_write(conn, hospital_id, actor, existing["patient_id"], "doctor", "patient")
                cur_status = str(existing["status"])
                if target_status not in VALID_APPOINTMENT_TRANSITIONS.get(cur_status, set()):
                    raise ClinicalWorkflowError(
                        f"Cannot transition appointment from {cur_status} to {target_status}.",
                        409,
                    )
                conn.execute(
                    """
                    UPDATE appointments
                    SET status = ?, status_note = ?, updated_at = ?
                    WHERE hospital_id = ? AND appointment_uuid = ?;
                    """,
                    (target_status, clean_note, now, hospital_id, existing["appointment_uuid"]),
                )
                clinical_journal.event(
                    conn, "appointment_status", existing["appointment_uuid"], 1, int(actor["id"]),
                    f"{cur_status}->{target_status}" + (f" note={clean_note[:80]}" if clean_note else ""),
                )
                updated = conn.execute(
                    "SELECT * FROM appointments WHERE appointment_uuid = ?;",
                    (existing["appointment_uuid"],),
                ).fetchone()
                conn.commit()
                return dict(updated)
            except Exception:
                conn.rollback()
                raise

    # ------------------------------------------------------------------
    # e-Prescriptions
    # ------------------------------------------------------------------

    def create_prescription(
        self,
        hospital_id: str,
        doctor: Dict[str, Any],
        patient_id: int,
        patient_name: str,
        medication_name: str,
        dosage: str,
        frequency: str,
        route: str = "Oral",
        duration_days: int = 30,
        quantity: int = 30,
        refills_allowed: int = 0,
        instructions: str = "",
        ehr_record_uuid: str = "",
        patient_allergies: str = "",
        allergy_override: bool = False,
        allergy_override_reason: str = "",
    ) -> Tuple[Dict[str, Any], Optional[str]]:
        self.ensure_tables(hospital_id)
        if type(allergy_override) is not bool or not isinstance(allergy_override_reason, str):
            raise ClinicalWorkflowError("Supply an explicit boolean override and a text justification.", 400)
        med = str(medication_name or "").strip()[:160]
        dose = str(dosage or "").strip()[:80]
        freq = str(frequency or "").strip()[:80]
        rt = str(route or "Oral").strip()
        if not med or not dose or not freq:
            raise ClinicalWorkflowError("Medication name, dosage, and frequency are required.", 400)
        if rt not in RX_ROUTES:
            raise ClinicalWorkflowError(f"Unsupported route. Choose from: {', '.join(RX_ROUTES)}.", 400)
        try:
            dur = int(duration_days)
            qty = int(quantity)
            refills = int(refills_allowed)
        except (TypeError, ValueError) as exc:
            raise ClinicalWorkflowError("duration_days, quantity, and refills_allowed must be integers.", 400) from exc
        if not (1 <= dur <= 365):
            raise ClinicalWorkflowError("duration_days must be between 1 and 365.", 400)
        if not (1 <= qty <= 1000):
            raise ClinicalWorkflowError("quantity must be between 1 and 1000.", 400)
        if not (0 <= refills <= 5):
            raise ClinicalWorkflowError("refills_allowed must be between 0 and 5.", 400)

        with closing(self.db_manager._connect(hospital_id)) as _c:
            active_meds = [
                r[0]
                for r in _c.execute(
                    "SELECT medication_name FROM prescriptions WHERE hospital_id = ? AND patient_id = ? AND status = 'ACTIVE';",
                    (hospital_id, int(patient_id)),
                ).fetchall()
            ]
        from services.drug_safety import evaluate_medication_safety
        safety = evaluate_medication_safety(med, patient_allergies, active_meds)
        warnings_list = list(safety.get("warnings") or [])
        safety_source = str(safety.get("source") or "local_helper")
        if safety_source == "local_helper_fallback" and os.getenv("SHC_ENV", "production").lower() not in (
                "dev", "local", "development", "test", "testing"):
            raise ClinicalWorkflowError("Configured medication review service unavailable. No prescription saved.", 503)
        warning = " ".join(warnings_list) if warnings_list else None
        clean_override_reason = str(allergy_override_reason or "").strip()[:300]
        if warning and not allergy_override:
            raise ClinicalWorkflowError(
                f"{warning} Review safety warnings or resubmit with explicit allergy_override=true and allergy_override_reason.",
                409,
            )
        if warning and allergy_override and len(clean_override_reason) < 8:
            raise ClinicalWorkflowError(
                "A written clinical justification (allergy_override_reason, at least 8 characters) is required to override a safety warning.",
                400,
            )

        now = _now_iso()
        rx_uuid = f"RX-{uuid.uuid4().hex.upper()}"
        clean_instr = str(instructions or "").strip()[:600]
        clean_ehr = str(ehr_record_uuid or "").strip()[:80]
        record = {
            "rx_uuid": rx_uuid,
            "hospital_id": hospital_id,
            "patient_id": int(patient_id),
            "doctor_id": int(doctor["id"]),
            "medication_name": med,
            "dosage": dose,
            "frequency": freq,
            "route": rt,
            "duration_days": dur,
            "quantity": qty,
            "refills_allowed": refills,
            "instructions": clean_instr,
            "created_at": now,
        }
        rx_hash = compute_rx_hash(record)

        with closing(self.db_manager._connect(hospital_id)) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                self._check_write(conn, hospital_id, doctor, patient_id, "doctor")
                if clean_ehr and not conn.execute(
                        "SELECT 1 FROM ehr_records WHERE record_uuid=? AND patient_id=? AND hospital_id=?",
                        (clean_ehr, patient_id, hospital_id)).fetchone():
                    raise ClinicalWorkflowError("The linked record must belong to this patient.", 409)
                latest = [r[0] for r in conn.execute(
                    "SELECT medication_name FROM prescriptions WHERE hospital_id=? AND patient_id=? AND status='ACTIVE'",
                    (hospital_id, int(patient_id)))]
                if sorted(latest) != sorted(active_meds):
                    raise ClinicalWorkflowError("Active prescriptions changed. Review the updated chart.", 409)
                conn.execute(
                    """
                    INSERT INTO prescriptions (
                        rx_uuid, hospital_id, patient_id, patient_name,
                        doctor_id, doctor_name, doctor_license, ehr_record_uuid,
                        medication_name, dosage, frequency, route,
                        duration_days, quantity, refills_allowed, instructions,
                        allergy_warning, allergy_override, status, rx_hash,
                        dispensed_by, dispensed_at, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, '', NULL, ?, ?);
                    """,
                    (
                        rx_uuid, hospital_id, int(patient_id), str(patient_name or "").strip()[:160],
                        int(doctor["id"]), str(doctor.get("name") or "").strip()[:160],
                        str(doctor.get("license_number") or "").strip()[:80], clean_ehr,
                        med, dose, freq, rt, dur, qty, refills, clean_instr,
                        warning or "", 1 if (warning and allergy_override) else 0, rx_hash,
                        now, now,
                    ),
                )
                detail = f"patient={int(patient_id)} med={med[:40]} rx_hash={rx_hash[:18]} safety_source={safety_source}"
                if warning and allergy_override:
                    detail += f" allergy_override=1 reason={clean_override_reason[:120]}"
                clinical_journal.event(conn, "rx_created", rx_uuid, 1, int(doctor["id"]), detail)
                row = conn.execute("SELECT * FROM prescriptions WHERE rx_uuid = ?;", (rx_uuid,)).fetchone()
                conn.commit()
                return dict(_row_to_rx(dict(row)), safety_source=safety_source), warning
            except Exception:
                conn.rollback()
                raise

    def list_prescriptions(
        self,
        hospital_id: str,
        patient_id: Optional[int] = None,
        restricted_patient_ids: Optional[Set[int]] = None,
    ) -> List[Dict[str, Any]]:
        self.ensure_tables(hospital_id)
        clauses = ["hospital_id = ?"]
        params: List[Any] = [hospital_id]
        if patient_id is not None:
            clauses.append("patient_id = ?")
            params.append(int(patient_id))
        sql = f"SELECT * FROM prescriptions WHERE {' AND '.join(clauses)} ORDER BY created_at DESC;"
        with closing(self.db_manager._connect(hospital_id)) as conn:
            rows = [_row_to_rx(dict(r)) for r in conn.execute(sql, tuple(params)).fetchall()]
        if restricted_patient_ids:
            rows = [r for r in rows if int(r["patient_id"]) not in restricted_patient_ids]
        return rows

    def update_prescription_status(
        self,
        hospital_id: str,
        doctor: Dict[str, Any],
        rx_uuid: str,
        new_status: str,
    ) -> Dict[str, Any]:
        self.ensure_tables(hospital_id)
        target_status = str(new_status or "").strip().upper()
        if target_status not in VALID_RX_TRANSITIONS:
            raise ClinicalWorkflowError(f"Invalid prescription status '{target_status}'.", 400)
        now = _now_iso()
        with closing(self.db_manager._connect(hospital_id)) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = conn.execute(
                    "SELECT * FROM prescriptions WHERE hospital_id = ? AND rx_uuid = ?;",
                    (hospital_id, str(rx_uuid or "").strip()),
                ).fetchone()
                if not existing:
                    raise ClinicalWorkflowError("Prescription not found in your hospital.", 404)
                self._check_write(conn, hospital_id, doctor, existing["patient_id"], "doctor", "pharmacist")
                if not _row_to_rx(dict(existing))["hash_valid"]:
                    raise ClinicalWorkflowError("Prescription integrity check failed. Request a review.", 409)
                cur_status = str(existing["status"])
                if target_status not in VALID_RX_TRANSITIONS.get(cur_status, set()):
                    raise ClinicalWorkflowError(
                        f"Cannot transition prescription from {cur_status} to {target_status}.",
                        409,
                    )
                disp_by = str(doctor.get("name") or "") if target_status == "DISPENSED" else str(existing["dispensed_by"] or "")
                disp_at = now if target_status == "DISPENSED" else existing["dispensed_at"]
                conn.execute(
                    """
                    UPDATE prescriptions
                    SET status = ?, dispensed_by = ?, dispensed_at = ?, updated_at = ?
                    WHERE hospital_id = ? AND rx_uuid = ?;
                    """,
                    (target_status, disp_by, disp_at, now, hospital_id, existing["rx_uuid"]),
                )
                clinical_journal.event(
                    conn, "rx_status", existing["rx_uuid"], 1, int(doctor["id"]),
                    f"{cur_status}->{target_status}",
                )
                row = conn.execute("SELECT * FROM prescriptions WHERE rx_uuid = ?;", (existing["rx_uuid"],)).fetchone()
                conn.commit()
                return _row_to_rx(dict(row))
            except Exception:
                conn.rollback()
                raise

    # ------------------------------------------------------------------
    # Laboratory Orders & Results
    # ------------------------------------------------------------------

    def create_lab_order(
        self,
        hospital_id: str,
        doctor: Dict[str, Any],
        patient_id: int,
        patient_name: str,
        test_name: str,
        test_code: str = "",
        category: str = "Blood Panel",
        priority: str = "ROUTINE",
        clinical_indication: str = "",
    ) -> Dict[str, Any]:
        self.ensure_tables(hospital_id)
        tname = str(test_name or "").strip()[:160]
        if not tname:
            raise ClinicalWorkflowError("Test name is required.", 400)
        cat = str(category or "Blood Panel").strip()
        if cat not in LAB_CATEGORIES:
            raise ClinicalWorkflowError(f"Unsupported category. Choose from: {', '.join(LAB_CATEGORIES)}.", 400)
        prio = str(priority or "ROUTINE").strip().upper()
        if prio not in LAB_PRIORITIES:
            raise ClinicalWorkflowError(f"Unsupported priority. Choose from: {', '.join(LAB_PRIORITIES)}.", 400)
        now = _now_iso()
        order_uuid = f"LAB-{uuid.uuid4().hex.upper()}"
        with closing(self.db_manager._connect(hospital_id)) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                self._check_write(conn, hospital_id, doctor, patient_id, "doctor")
                conn.execute(
                    """
                    INSERT INTO lab_orders (
                        order_uuid, hospital_id, patient_id, patient_name,
                        ordered_by_doctor_id, ordered_by_doctor_name, test_code,
                        test_name, category, priority, clinical_indication,
                        status, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ORDERED', ?, ?);
                    """,
                    (
                        order_uuid, hospital_id, int(patient_id), str(patient_name or "").strip()[:160],
                        int(doctor["id"]), str(doctor.get("name") or "").strip()[:160],
                        str(test_code or "").strip()[:40], tname, cat, prio,
                        str(clinical_indication or "").strip()[:500], now, now,
                    ),
                )
                clinical_journal.event(
                    conn, "lab_ordered", order_uuid, 1, int(doctor["id"]),
                    f"patient={int(patient_id)} test={tname[:40]} priority={prio}",
                )
                row = conn.execute("SELECT * FROM lab_orders WHERE order_uuid = ?;", (order_uuid,)).fetchone()
                conn.commit()
                return dict(row)
            except Exception:
                conn.rollback()
                raise

    def list_lab_orders(
        self,
        hospital_id: str,
        patient_id: Optional[int] = None,
        restricted_patient_ids: Optional[Set[int]] = None,
    ) -> List[Dict[str, Any]]:
        self.ensure_tables(hospital_id)
        clauses = ["hospital_id = ?"]
        params: List[Any] = [hospital_id]
        if patient_id is not None:
            clauses.append("patient_id = ?")
            params.append(int(patient_id))
        sql = f"SELECT * FROM lab_orders WHERE {' AND '.join(clauses)} ORDER BY created_at DESC;"
        with closing(self.db_manager._connect(hospital_id)) as conn:
            rows = [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]
        if restricted_patient_ids:
            rows = [r for r in rows if int(r["patient_id"]) not in restricted_patient_ids]
        return rows

    def update_lab_status(
        self,
        hospital_id: str,
        doctor: Dict[str, Any],
        order_uuid: str,
        new_status: str,
    ) -> Dict[str, Any]:
        self.ensure_tables(hospital_id)
        target_status = str(new_status or "").strip().upper()
        if target_status == "COMPLETED":
            raise ClinicalWorkflowError("Use the record-result action to mark a lab order COMPLETED.", 400)
        if target_status not in VALID_LAB_TRANSITIONS:
            raise ClinicalWorkflowError(f"Invalid lab order status '{target_status}'.", 400)
        now = _now_iso()
        with closing(self.db_manager._connect(hospital_id)) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = conn.execute(
                    "SELECT * FROM lab_orders WHERE hospital_id = ? AND order_uuid = ?;",
                    (hospital_id, str(order_uuid or "").strip()),
                ).fetchone()
                if not existing:
                    raise ClinicalWorkflowError("Lab order not found in your hospital.", 404)
                self._check_write(conn, hospital_id, doctor, existing["patient_id"], "doctor", "lab_tech")
                cur_status = str(existing["status"])
                if target_status not in VALID_LAB_TRANSITIONS.get(cur_status, set()):
                    raise ClinicalWorkflowError(
                        f"Cannot transition lab order from {cur_status} to {target_status}.",
                        409,
                    )
                conn.execute(
                    "UPDATE lab_orders SET status = ?, updated_at = ? WHERE hospital_id = ? AND order_uuid = ?;",
                    (target_status, now, hospital_id, existing["order_uuid"]),
                )
                clinical_journal.event(
                    conn, "lab_status", existing["order_uuid"], 1, int(doctor["id"]),
                    f"{cur_status}->{target_status}",
                )
                row = conn.execute("SELECT * FROM lab_orders WHERE order_uuid = ?;", (existing["order_uuid"],)).fetchone()
                conn.commit()
                return dict(row)
            except Exception:
                conn.rollback()
                raise

    def record_lab_result(
        self,
        hospital_id: str,
        doctor: Dict[str, Any],
        order_uuid: str,
        result_value: str,
        result_unit: str = "",
        reference_range: str = "",
        abnormal_flag: str = "NORMAL",
        result_notes: str = "",
    ) -> Tuple[Dict[str, Any], bool]:
        self.ensure_tables(hospital_id)
        val = str(result_value or "").strip()[:120]
        if not val:
            raise ClinicalWorkflowError("result_value is required.", 400)
        flag = str(abnormal_flag or "NORMAL").strip().upper()
        if flag not in LAB_ABNORMAL_FLAGS:
            raise ClinicalWorkflowError(f"Invalid abnormal_flag. Choose from: {', '.join(LAB_ABNORMAL_FLAGS)}.", 400)
        now = _now_iso()
        critical_alert = flag == "CRITICAL"

        with closing(self.db_manager._connect(hospital_id)) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = conn.execute(
                    "SELECT * FROM lab_orders WHERE hospital_id = ? AND order_uuid = ?;",
                    (hospital_id, str(order_uuid or "").strip()),
                ).fetchone()
                if not existing:
                    raise ClinicalWorkflowError("Lab order not found in your hospital.", 404)
                self._check_write(conn, hospital_id, doctor, existing["patient_id"], "doctor", "lab_tech")
                cur_status = str(existing["status"])
                if cur_status in {"COMPLETED", "CANCELLED"}:
                    raise ClinicalWorkflowError(f"Cannot record results on a {cur_status} lab order.", 409)
                conn.execute(
                    """
                    UPDATE lab_orders
                    SET status = 'COMPLETED', result_value = ?, result_unit = ?,
                        reference_range = ?, abnormal_flag = ?, result_notes = ?,
                        completed_by_id = ?, completed_at = ?, updated_at = ?
                    WHERE hospital_id = ? AND order_uuid = ?;
                    """,
                    (
                        val, str(result_unit or "").strip()[:40],
                        str(reference_range or "").strip()[:80], flag,
                        str(result_notes or "").strip()[:500],
                        int(doctor["id"]), now, now, hospital_id, existing["order_uuid"],
                    ),
                )
                evt_kind = "lab_critical_result" if critical_alert else "lab_result_recorded"
                clinical_journal.event(
                    conn, evt_kind, existing["order_uuid"], 1, int(doctor["id"]),
                    f"value={val[:40]} flag={flag}",
                )
                row = conn.execute("SELECT * FROM lab_orders WHERE order_uuid = ?;", (existing["order_uuid"],)).fetchone()
                conn.commit()
                return dict(row), critical_alert
            except Exception:
                conn.rollback()
                raise

    def get_summary(
        self,
        hospital_id: str,
        patient_id: Optional[int] = None,
        restricted_patient_ids: Optional[Set[int]] = None,
        role: str = "doctor",
    ) -> Dict[str, Any]:
        if role == "pharmacist":
            rxs = self.list_prescriptions(hospital_id, restricted_patient_ids=restricted_patient_ids)
            return {"prescriptions_total": len(rxs), "prescriptions_active": sum(r["status"] == "ACTIVE" for r in rxs)}
        if role == "lab_tech":
            labs = self.list_lab_orders(hospital_id, restricted_patient_ids=restricted_patient_ids)
            return {"labs_total": len(labs), "labs_critical": sum(l.get("abnormal_flag") == "CRITICAL" for l in labs),
                    "labs_pending": sum(l["status"] in {"ORDERED", "SAMPLE_COLLECTED", "IN_PROGRESS"} for l in labs)}
        apts = self.list_appointments(hospital_id, patient_id=patient_id, restricted_patient_ids=restricted_patient_ids)
        rxs = self.list_prescriptions(hospital_id, patient_id=patient_id, restricted_patient_ids=restricted_patient_ids)
        labs = self.list_lab_orders(hospital_id, patient_id=patient_id, restricted_patient_ids=restricted_patient_ids)
        return {
            "appointments_total": len(apts),
            "appointments_upcoming": sum(1 for a in apts if a["status"] in {"SCHEDULED", "CONFIRMED", "CHECKED_IN"}),
            "prescriptions_active": sum(1 for r in rxs if r["status"] == "ACTIVE"),
            "prescriptions_total": len(rxs),
            "labs_pending": sum(1 for l in labs if l["status"] in {"ORDERED", "SAMPLE_COLLECTED", "IN_PROGRESS"}),
            "labs_critical": sum(1 for l in labs if l.get("abnormal_flag") == "CRITICAL"),
            "labs_total": len(labs),
        }
