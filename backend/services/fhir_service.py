"""
SecureHealth Chain - HL7 FHIR R4 Interoperability Service

Provides standards-aligned FHIR R4 Bundle export & import for EHR records
using real LOINC codes (zero fabricated clinical values!).
Supports:
- Patient resource reference
- DiagnosticReport (diagnosis summary & provenance)
- Observation resources for recorded clinical measurements
"""

import datetime
from typing import Any, Dict, List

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

REVERSE_LOINC = {
    "8480-6": "resting_bp",
    "2093-3": "cholesterol",
    "8867-4": "heart_rate",
    "2345-7": "blood_glucose",
    "2708-6": "oxygen_saturation",
    "30525-0": "age",
    "98103-5": "oldpeak",
}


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
                "code": {"coding": [{"system": "http://loinc.org", "code": code, "display": display}]},
                "subject": {"reference": f"Patient/patient-{pid}"},
                "effectiveDateTime": issued,
                "valueQuantity": {"value": num, "unit": unit, "system": "http://unitsofmeasure.org", "code": unit},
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
    """Validates and extracts diagnosis + LOINC-mapped measurements from an HL7 FHIR R4 Bundle."""
    if not isinstance(bundle, dict) or bundle.get("resourceType") != "Bundle":
        raise ValueError("Payload must be an HL7 FHIR R4 JSON object with resourceType='Bundle'.")
    entries = bundle.get("entry")
    if not isinstance(entries, list) or not entries:
        raise ValueError("FHIR Bundle must contain at least one entry.")

    diagnosis = ""
    metrics: Dict[str, float] = {}
    patient_name = ""
    source_hash = ""
    for item in entries:
        res = (item or {}).get("resource") if isinstance(item, dict) else None
        if not isinstance(res, dict):
            continue
        rtype = res.get("resourceType")
        if rtype == "Patient":
            names = res.get("name") or []
            if names and isinstance(names[0], dict):
                patient_name = str(names[0].get("text") or "").strip()
        elif rtype == "DiagnosticReport":
            diagnosis = str(res.get("conclusion") or "").strip()
            for tag in ((res.get("meta") or {}).get("tag") or []):
                if tag.get("system") == "urn:securehealth:record-hash":
                    source_hash = str(tag.get("code") or "")
        elif rtype == "Observation":
            codings = ((res.get("code") or {}).get("coding") or [])
            code = next((c.get("code") for c in codings if c.get("system") == "http://loinc.org"), None)
            field = REVERSE_LOINC.get(str(code))
            vq = res.get("valueQuantity") or {}
            if field and "value" in vq:
                try:
                    metrics[field] = float(vq["value"])
                except (TypeError, ValueError):
                    raise ValueError(f"Invalid numeric value for LOINC {code}.")

    if not diagnosis:
        raise ValueError("FHIR Bundle is missing a DiagnosticReport.conclusion diagnosis.")
    return {
        "diagnosis": diagnosis,
        "patient_name": patient_name,
        "clinical_metrics": metrics,
        "source_record_hash": source_hash,
    }
