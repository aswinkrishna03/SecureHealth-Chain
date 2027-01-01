"""
SecureHealth Chain - HL7 FHIR R4 Interoperability Service

Provides standards-aligned FHIR R4 Bundle export & clinically hardened import
using real LOINC codes and strict UCUM units (zero fabricated clinical values).

Clinical safety guarantees on import:
- Exactly one Patient resource (or consistent subject.reference across entries)
- Every DiagnosticReport and Observation must resolve to the SAME patient subject
- Strict UCUM unit validation (`http://unitsofmeasure.org`) with exact safe
  conversions only (e.g. mmol/L -> mg/dL for glucose / cholesterol)
- Finite numeric checks and reasonable clinical bounds
- Repeated observations preserved in `observations` (latest timestamped value
  summarized in `clinical_metrics`)
- Incoming Patient name is returned as `source_patient_name` only — callers
  must keep their authoritative local hospital chart name
- Deterministic SHA-256 `bundle_fingerprint` for idempotent re-import handling
"""

import datetime
import hashlib
import json
import math
from typing import Any, Dict, List, Optional, Tuple

UCUM_SYSTEM = "http://unitsofmeasure.org"
LOINC_SYSTEM = "http://loinc.org"

LOINC_MAP = {
    "resting_bp": ("8480-6", "Systolic blood pressure", "mm[Hg]"),
    "trestbps": ("8480-6", "Systolic blood pressure", "mm[Hg]"),
    "cholesterol": ("2093-3", "Cholesterol [Mass/volume] in Serum or Plasma", "mg/dL"),
    "chol": ("2093-3", "Cholesterol [Mass/volume] in Serum or Plasma", "mg/dL"),
    "heart_rate": ("8867-4", "Heart rate", "/min"),
    "thalach": ("8867-4", "Heart rate", "/min"),
    "blood_glucose": ("2345-7", "Glucose [Mass/volume] in Serum or Plasma", "mg/dL"),
    "oxygen_saturation": ("2708-6", "Oxygen saturation in Arterial blood", "%"),
    "age": ("30525-0", "Age", "a"),
    "oldpeak": ("98103-5", "ST depression", "mm"),
}

# field -> (canonical_unit, accepted_conversions: {ucum_code: factor}, min_val, max_val)
FIELD_SPECS: Dict[str, Tuple[str, Dict[str, float], float, float]] = {
    "resting_bp": ("mm[Hg]", {"mm[Hg]": 1.0, "mmHg": 1.0}, 40.0, 320.0),
    "cholesterol": ("mg/dL", {"mg/dL": 1.0, "mmol/L": 38.67}, 40.0, 1200.0),
    "heart_rate": ("/min", {"/min": 1.0, "{beats}/min": 1.0}, 15.0, 300.0),
    "blood_glucose": ("mg/dL", {"mg/dL": 1.0, "mmol/L": 18.0182}, 15.0, 1500.0),
    "oxygen_saturation": ("%", {"%": 1.0}, 30.0, 100.0),
    "age": ("a", {"a": 1.0, "yr": 1.0}, 0.0, 130.0),
    "oldpeak": ("mm", {"mm": 1.0}, -5.0, 15.0),
}

REVERSE_LOINC = {
    "8480-6": "resting_bp",
    "2093-3": "cholesterol",
    "8867-4": "heart_rate",
    "2345-7": "blood_glucose",
    "2708-6": "oxygen_saturation",
    "30525-0": "age",
    "98103-5": "oldpeak",
}


def compute_bundle_fingerprint(bundle: Dict[str, Any]) -> str:
    """Deterministic SHA-256 fingerprint for idempotent FHIR Bundle imports."""
    canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _parse_iso_ts(raw: Any) -> float:
    if not raw or not isinstance(raw, str):
        return 0.0
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.timestamp()
    except ValueError:
        raise ValueError(f"Invalid FHIR timestamp '{raw}'. Expected ISO-8601 format.")


def _canonical_subject_aliases(patient_res: Dict[str, Any], full_url: str) -> set:
    aliases = set()
    pid = str(patient_res.get("id") or "").strip()
    if pid:
        aliases.add(f"Patient/{pid}")
        aliases.add(pid)
    if full_url and str(full_url).strip():
        aliases.add(str(full_url).strip())
    return aliases


def _convert_ucum_value(field: str, code: str, vq: Dict[str, Any]) -> Tuple[float, str, float, str]:
    if "value" not in vq or isinstance(vq["value"], bool):
        raise ValueError(f"Missing numeric valueQuantity.value for LOINC {code}.")
    try:
        raw_val = float(vq["value"])
    except (TypeError, ValueError):
        raise ValueError(f"Invalid numeric value for LOINC {code}.")
    if not math.isfinite(raw_val):
        raise ValueError(f"Non-finite numeric value for LOINC {code}.")

    system = str(vq.get("system") or "").strip()
    unit_code = str(vq.get("code") or vq.get("unit") or "").strip()
    if not unit_code:
        raise ValueError(f"Missing required UCUM unit for LOINC {code} ({field}).")
    if system and system != UCUM_SYSTEM:
        raise ValueError(f"Unsupported unit system '{system}' for LOINC {code}; expected '{UCUM_SYSTEM}'.")

    canonical_unit, conversions, min_val, max_val = FIELD_SPECS[field]
    if unit_code not in conversions:
        accepted = ", ".join(sorted(conversions))
        raise ValueError(f"Incompatible UCUM unit '{unit_code}' for LOINC {code} ({field}); accepted: {accepted}.")

    converted = round(raw_val * conversions[unit_code], 4)
    if converted < min_val or converted > max_val:
        raise ValueError(
            f"Converted value {converted} {canonical_unit} for LOINC {code} ({field}) "
            f"is outside safe bounds [{min_val}, {max_val}]."
        )
    return converted, canonical_unit, raw_val, unit_code


def ehr_to_fhir_bundle(record: Dict[str, Any]) -> Dict[str, Any]:
    """Converts a SecureHealth EHR dict into an HL7 FHIR R4 Bundle."""
    rec_uuid = str(record.get("record_uuid") or "")
    pid = str(record.get("patient_id") or "")
    issued = str(record.get("updated_at") or record.get("created_at") or datetime.datetime.now(datetime.timezone.utc).isoformat())
    metrics = record.get("clinical_metrics") or {}

    patient_res = {
        "resourceType": "Patient",
        "id": f"patient-{pid}",
        "name": [{"text": str(record.get("patient_name") or f"Patient {pid}")}],
        "managingOrganization": {"display": str(record.get("hospital_name") or record.get("hospital_id") or "")},
    }

    obs_entries: List[Dict[str, Any]] = []
    obs_refs: List[Dict[str, str]] = []
    idx = 0
    for key, val in metrics.items():
        if key not in LOINC_MAP or val is None or str(val).strip() == "":
            continue
        try:
            num = float(val)
        except (TypeError, ValueError):
            continue
        if not math.isfinite(num):
            continue
        idx += 1
        code, display, unit = LOINC_MAP[key]
        obs_id = f"{rec_uuid}-obs-{idx}"
        obs_refs.append({"reference": f"Observation/{obs_id}"})
        obs_entries.append({
            "fullUrl": f"urn:uuid:{obs_id}",
            "resource": {
                "resourceType": "Observation",
                "id": obs_id,
                "status": "final",
                "code": {"coding": [{"system": LOINC_SYSTEM, "code": code, "display": display}]},
                "subject": {"reference": f"Patient/patient-{pid}"},
                "effectiveDateTime": issued,
                "valueQuantity": {"value": num, "unit": unit, "system": UCUM_SYSTEM, "code": unit},
            },
        })

    report_res = {
        "resourceType": "DiagnosticReport",
        "id": rec_uuid,
        "status": "final",
        "code": {"text": "Clinical Summary Report"},
        "subject": {"reference": f"Patient/patient-{pid}"},
        "issued": issued,
        "performer": [{"display": str(record.get("doctor_name") or "")}],
        "conclusion": str(record.get("diagnosis") or ""),
        "result": obs_refs,
        "meta": {
            "source": "SecureHealth-Chain",
            "tag": [
                {"system": "urn:securehealth:record-hash", "code": str(record.get("record_hash") or "")},
                {"system": "urn:securehealth:blockchain-tx", "code": str(record.get("blockchain_tx_hash") or "")},
                {"system": "urn:securehealth:hospital-id", "code": str(record.get("hospital_id") or "")},
            ],
        },
    }

    return {
        "resourceType": "Bundle",
        "id": f"bundle-{rec_uuid}",
        "type": "collection",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "entry": [
            {"fullUrl": f"urn:uuid:patient-{pid}", "resource": patient_res},
            {"fullUrl": f"urn:uuid:{rec_uuid}", "resource": report_res},
            *obs_entries,
        ],
    }


def parse_fhir_bundle_to_ehr(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """
    Validates and extracts diagnosis + LOINC-mapped UCUM-checked measurements
    from an HL7 FHIR R4 Bundle. Preserves repeated observations and enforces
    single-patient subject consistency across every clinical resource.
    """
    if not isinstance(bundle, dict) or bundle.get("resourceType") != "Bundle":
        raise ValueError("Payload must be an HL7 FHIR R4 JSON object with resourceType='Bundle'.")
    entries = bundle.get("entry")
    if not isinstance(entries, list) or not entries:
        raise ValueError("FHIR Bundle must contain at least one entry.")

    patient_entries: List[Tuple[Dict[str, Any], str]] = []
    reports: List[Dict[str, Any]] = []
    obs_resources: List[Dict[str, Any]] = []

    for item in entries:
        if not isinstance(item, dict):
            raise ValueError("Each FHIR Bundle entry must be a JSON object.")
        res = item.get("resource")
        if not isinstance(res, dict):
            raise ValueError("Each FHIR Bundle entry must include a resource object.")
        rtype = res.get("resourceType")
        if rtype == "Patient":
            patient_entries.append((res, str(item.get("fullUrl") or "")))
        elif rtype == "DiagnosticReport":
            reports.append(res)
        elif rtype == "Observation":
            obs_resources.append(res)

    if len(patient_entries) > 1:
        raise ValueError("FHIR Bundle contains multiple Patient resources; refusing ambiguous multi-patient import.")

    allowed_subjects: set = set()
    source_patient_name = ""
    if patient_entries:
        pat_res, pat_url = patient_entries[0]
        allowed_subjects = _canonical_subject_aliases(pat_res, pat_url)
        names = pat_res.get("name") or []
        if names and isinstance(names[0], dict):
            source_patient_name = str(names[0].get("text") or "").strip()

    if not reports:
        raise ValueError("FHIR Bundle is missing a DiagnosticReport resource.")

    def _check_subject(res: Dict[str, Any], label: str) -> str:
        subj = res.get("subject")
        ref = str((subj or {}).get("reference") or "").strip() if isinstance(subj, dict) else ""
        if allowed_subjects:
            if not ref:
                raise ValueError(f"{label} is missing required subject.reference matching the Bundle Patient.")
            if ref not in allowed_subjects:
                raise ValueError(
                    f"Subject mismatch in {label}: reference '{ref}' does not match Bundle Patient ({sorted(allowed_subjects)[0]})."
                )
        elif ref:
            allowed_subjects.add(ref)
        return ref

    diagnosis = ""
    source_hash = ""
    issued_at: Optional[str] = None
    for rep in reports:
        _check_subject(rep, "DiagnosticReport")
        conc = str(rep.get("conclusion") or "").strip()
        if conc:
            diagnosis = conc
        if rep.get("issued"):
            _parse_iso_ts(rep["issued"])
            issued_at = str(rep["issued"])
        for tag in ((rep.get("meta") or {}).get("tag") or []):
            if isinstance(tag, dict) and tag.get("system") == "urn:securehealth:record-hash":
                source_hash = str(tag.get("code") or "")

    if not diagnosis:
        raise ValueError("FHIR Bundle is missing a DiagnosticReport.conclusion diagnosis.")

    observations: List[Dict[str, Any]] = []
    latest_by_field: Dict[str, Tuple[float, int, float]] = {}

    for idx, obs in enumerate(obs_resources):
        subject_ref = _check_subject(obs, f"Observation[{idx}]")
        codings = (obs.get("code") or {}).get("coding") or []
        code = next(
            (c.get("code") for c in codings if isinstance(c, dict) and c.get("system") == LOINC_SYSTEM),
            None,
        )
        field = REVERSE_LOINC.get(str(code))
        if not field:
            continue
        vq = obs.get("valueQuantity")
        if not isinstance(vq, dict):
            raise ValueError(f"Observation[{idx}] (LOINC {code}) is missing valueQuantity object.")

        eff_raw = obs.get("effectiveDateTime")
        eff_ts = _parse_iso_ts(eff_raw) if eff_raw is not None else 0.0
        converted, canonical_unit, raw_val, raw_unit = _convert_ucum_value(field, str(code), vq)

        observations.append({
            "observation_id": str(obs.get("id") or f"obs-{idx + 1}"),
            "loinc_code": str(code),
            "field": field,
            "value": converted,
            "unit": canonical_unit,
            "original_value": raw_val,
            "original_unit": raw_unit,
            "subject_reference": subject_ref,
            "effective_date_time": str(eff_raw) if eff_raw is not None else None,
        })

        # Keep latest timestamped measurement as the summary scalar; preserve all repeats in `observations`.
        prev = latest_by_field.get(field)
        if prev is None or (eff_ts, idx) >= (prev[0], prev[1]):
            latest_by_field[field] = (eff_ts, idx, converted)

    clinical_metrics = {field: val for field, (_, _, val) in latest_by_field.items()}

    return {
        "diagnosis": diagnosis,
        "source_patient_name": source_patient_name,
        "patient_name": source_patient_name,  # Backwards compatibility for legacy callers; server keeps local chart name.
        "clinical_metrics": clinical_metrics,
        "observations": observations,
        "issued_at": issued_at,
        "source_record_hash": source_hash,
        "bundle_fingerprint": compute_bundle_fingerprint(bundle),
        "bundle_id": str(bundle.get("id") or ""),
    }
