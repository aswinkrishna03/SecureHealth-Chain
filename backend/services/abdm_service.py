"""
SecureHealth Chain - Phase 5 ABDM / NRCeS FHIR R4 Interoperability Service

Implements local, standards-aligned ABDM (Ayushman Bharat Digital Mission)
NRCeS FHIR R4 v6.0.0 document bundle generation, strict structural validation,
and ABHA identifier format validation.

HONEST LIMITATION: This module performs LOCAL format and structural validation
only. It does NOT connect to live NHA / ABDM Sandbox APIs, HFR (Health Facility
Registry), or HPR (Healthcare Professionals Registry) — those require official
partner onboarding and client credentials.
"""

import datetime
import os
import re
import uuid
from typing import Any, Dict, List, Optional, Set

from services.fhir_service import LOINC_SYSTEM, UCUM_SYSTEM, compute_bundle_fingerprint, ehr_to_fhir_bundle

NRCES_PROFILE_BASE = "https://nrces.in/ndhm/fhir/r4/StructureDefinition"
ABDM_PROFILE_VERSION = "NRCeS FHIR R4 6.0.0"

SUPPORTED_HI_TYPES = (
    "OPConsultation",
    "Prescription",
    "DiagnosticReport",
    "HealthDocumentRecord",
    "DischargeSummary",
    "ImmunizationRecord",
    "WellnessRecord",
)

_ABHA_NUM_RE = re.compile(r"^[1-9]\d{13}$")
_ABHA_ADDR_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,17}@(abdm|sbx)$")
_V3_INTERP_MAP = {
    "NORMAL": ("N", "Normal"),
    "LOW": ("L", "Low"),
    "HIGH": ("H", "High"),
    "CRITICAL": ("HH", "Critical high"),
}


def get_abdm_status() -> Dict[str, Any]:
    """Honest runtime status of ABDM integration (never claims sandbox connectivity when unset)."""
    client_id = bool(os.getenv("ABDM_CLIENT_ID", "").strip())
    client_secret = bool(os.getenv("ABDM_CLIENT_SECRET", "").strip())
    hfr_id = bool(os.getenv("ABDM_FACILITY_ID", "").strip())
    return {
        "profile_version": ABDM_PROFILE_VERSION,
        "supported_hi_types": list(SUPPORTED_HI_TYPES),
        "sandbox_configured": client_id and client_secret,
        "hfr_facility_configured": hfr_id,
        "external_verification_active": False,
        "mode": "local_profile_validation_only",
    }


def validate_abha_number(raw: str) -> Dict[str, Any]:
    """Validates ABHA 14-digit format locally (does NOT verify ownership against NHA)."""
    cleaned = re.sub(r"[\s-]+", "", str(raw or "").strip())
    if not _ABHA_NUM_RE.match(cleaned):
        return {
            "valid": False,
            "error": "ABHA number must be 14 digits (cannot start with 0), optionally formatted as XX-XXXX-XXXX-XXXX.",
            "external_registry_verified": False,
        }
    formatted = f"{cleaned[0:2]}-{cleaned[2:6]}-{cleaned[6:10]}-{cleaned[10:14]}"
    return {
        "valid": True,
        "normalized": cleaned,
        "formatted": formatted,
        "external_registry_verified": False,
    }


def validate_abha_address(raw: str) -> Dict[str, Any]:
    """Validates ABHA address syntax (`<handle>@abdm` or `<handle>@sbx`) locally."""
    cleaned = str(raw or "").strip().lower()
    if not _ABHA_ADDR_RE.match(cleaned):
        return {
            "valid": False,
            "error": "ABHA address must be 3-18 characters [a-z0-9._-] ending in @abdm or @sbx.",
            "external_registry_verified": False,
        }
    return {
        "valid": True,
        "normalized": cleaned,
        "environment": "sandbox" if cleaned.endswith("@sbx") else "production",
        "external_registry_verified": False,
    }


def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _urn(label: str) -> str:
    return f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'securehealth:' + label)}"


def _base_identities(patient: Dict[str, Any], doctor: Dict[str, Any], hospital: Dict[str, Any], now: str):
    pat_id = str(patient.get("id") or "unknown")
    doc_id = str(doctor.get("id") or "unknown")
    hosp_id = str(hospital.get("hospital_id") or "unknown")

    pat_url = _urn(f"patient:{hosp_id}:{pat_id}")
    doc_url = _urn(f"practitioner:{hosp_id}:{doc_id}")
    org_url = _urn(f"organization:{hosp_id}")

    pat_res = {
        "resourceType": "Patient",
        "id": f"patient-{pat_id}",
        "meta": {"profile": [f"{NRCES_PROFILE_BASE}/Patient"]},
        "name": [{"text": str(patient.get("name") or f"Patient {pat_id}")}],
    }
    if patient.get("abha_number"):
        pat_res["identifier"] = [{
            "system": "https://healthid.ndhm.gov.in",
            "value": str(patient["abha_number"]),
        }]

    doc_res = {
        "resourceType": "Practitioner",
        "id": f"practitioner-{doc_id}",
        "meta": {"profile": [f"{NRCES_PROFILE_BASE}/Practitioner"]},
        "name": [{"text": str(doctor.get("name") or f"Doctor {doc_id}")}],
    }
    if doctor.get("license_number"):
        doc_res["identifier"] = [{
            "system": "https://doctor.ndhm.gov.in",
            "value": str(doctor["license_number"]),
        }]

    org_res = {
        "resourceType": "Organization",
        "id": f"org-{hosp_id}",
        "meta": {"profile": [f"{NRCES_PROFILE_BASE}/Organization"]},
        "name": str(hospital.get("hospital_name") or hosp_id),
        "identifier": [{"system": "https://facility.ndhm.gov.in", "value": hosp_id}],
    }

    return (
        (pat_url, pat_res),
        (doc_url, doc_res),
        (org_url, org_res),
        now,
    )


def _wrap_document_bundle(
    hi_type: str,
    title: str,
    snomed_code: str,
    snomed_display: str,
    bundle_id: str,
    pat_entry,
    doc_entry,
    org_entry,
    section_entries: List[Dict[str, Any]],
    now: str,
    extra_meta_tags: Optional[List[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    pat_url, pat_res = pat_entry
    doc_url, doc_res = doc_entry
    org_url, org_res = org_entry
    comp_url = _urn(f"composition:{bundle_id}")

    comp_res = {
        "resourceType": "Composition",
        "id": f"comp-{bundle_id}",
        "meta": {"profile": [f"{NRCES_PROFILE_BASE}/{hi_type}Record"]},
        "status": "final",
        "type": {
            "coding": [{"system": "http://snomed.info/sct", "code": snomed_code, "display": snomed_display}],
            "text": title,
        },
        "subject": {"reference": pat_url, "display": pat_res["name"][0]["text"]},
        "date": now,
        "author": [{"reference": doc_url, "display": doc_res["name"][0]["text"]}],
        "title": title,
        "custodian": {"reference": org_url},
        "section": [{
            "title": title,
            "entry": [{"reference": e["fullUrl"]} for e in section_entries],
        }],
    }

    bundle: Dict[str, Any] = {
        "resourceType": "Bundle",
        "id": bundle_id,
        "meta": {
            "profile": [f"{NRCES_PROFILE_BASE}/DocumentBundle"],
            "tag": extra_meta_tags or [],
        },
        "identifier": {"system": "urn:securehealth:abdm:bundle", "value": bundle_id},
        "type": "document",
        "timestamp": now,
        "entry": [
            {"fullUrl": comp_url, "resource": comp_res},
            {"fullUrl": pat_url, "resource": pat_res},
            {"fullUrl": doc_url, "resource": doc_res},
            {"fullUrl": org_url, "resource": org_res},
            *section_entries,
        ],
    }
    return bundle


def build_abdm_prescription_bundle(
    patient: Dict[str, Any],
    rx: Dict[str, Any],
    hospital: Dict[str, Any],
    doctor: Dict[str, Any],
) -> Dict[str, Any]:
    """Exports a Phase 4 prescription as an ABDM/NRCeS FHIR R4 Prescription document bundle."""
    now = str(rx.get("created_at") or _now_iso())
    pat_e, doc_e, org_e, _ = _base_identities(patient, doctor, hospital, now)
    rx_uuid = str(rx.get("rx_uuid") or uuid.uuid4().hex)
    med_url = _urn(f"medreq:{rx_uuid}")
    med_res = {
        "resourceType": "MedicationRequest",
        "id": rx_uuid,
        "meta": {"profile": [f"{NRCES_PROFILE_BASE}/MedicationRequest"]},
        "status": "completed" if rx.get("status") in ("DISPENSED", "COMPLETED") else ("cancelled" if rx.get("status") == "CANCELLED" else "active"),
        "intent": "order",
        "medicationCodeableConcept": {"text": f"{rx.get('medication_name', '')} {rx.get('dosage', '')}".strip()},
        "subject": {"reference": pat_e[0]},
        "authoredOn": now,
        "requester": {"reference": doc_e[0]},
        "dosageInstruction": [{
            "text": f"{rx.get('dosage', '')} {rx.get('frequency', '')} ({rx.get('route', 'Oral')}) {rx.get('instructions', '')}".strip(),
            "route": {"text": str(rx.get("route") or "Oral")},
        }],
        "dispenseRequest": {
            "numberOfRepeatsAllowed": int(rx.get("refills_allowed") or 0),
            "quantity": {"value": int(rx.get("quantity") or 1), "unit": "dose"},
            "expectedSupplyDuration": {"value": int(rx.get("duration_days") or 1), "unit": "d", "system": UCUM_SYSTEM, "code": "d"},
        },
    }
    return _wrap_document_bundle(
        hi_type="Prescription",
        title="Prescription record",
        snomed_code="440545006",
        snomed_display="Prescription record",
        bundle_id=f"abdm-rx-{rx_uuid}",
        pat_entry=pat_e,
        doc_entry=doc_e,
        org_entry=org_e,
        section_entries=[{"fullUrl": med_url, "resource": med_res}],
        now=now,
        extra_meta_tags=[{"system": "urn:securehealth:rx-hash", "code": str(rx.get("rx_hash") or "")}],
    )


def build_abdm_diagnostic_report_bundle(
    patient: Dict[str, Any],
    lab_order: Dict[str, Any],
    hospital: Dict[str, Any],
    doctor: Dict[str, Any],
) -> Dict[str, Any]:
    """Exports a Phase 4 lab order/result as an ABDM/NRCeS FHIR R4 DiagnosticReport document bundle."""
    now = str(lab_order.get("completed_at") or lab_order.get("created_at") or _now_iso())
    pat_e, doc_e, org_e, _ = _base_identities(patient, doctor, hospital, now)
    order_uuid = str(lab_order.get("order_uuid") or uuid.uuid4().hex)
    rep_url = _urn(f"diagrep:{order_uuid}")
    section_entries: List[Dict[str, Any]] = []
    obs_refs: List[Dict[str, str]] = []

    if str(lab_order.get("result_value") or "").strip():
        obs_url = _urn(f"labobs:{order_uuid}")
        obs_refs.append({"reference": obs_url})
        coding = {"text": str(lab_order.get("test_name") or "")}
        if str(lab_order.get("test_code") or "").strip():
            coding["coding"] = [{
                "system": LOINC_SYSTEM,
                "code": str(lab_order["test_code"]).strip(),
                "display": str(lab_order.get("test_name") or ""),
            }]
        obs_res: Dict[str, Any] = {
            "resourceType": "Observation",
            "id": f"obs-{order_uuid}",
            "meta": {"profile": [f"{NRCES_PROFILE_BASE}/Observation"]},
            "status": "final" if lab_order.get("status") == "COMPLETED" else "preliminary",
            "code": coding,
            "subject": {"reference": pat_e[0]},
            "effectiveDateTime": now,
            "valueString": f"{lab_order.get('result_value', '')} {lab_order.get('result_unit', '')}".strip(),
        }
        flag = str(lab_order.get("abnormal_flag") or "").upper()
        if flag in _V3_INTERP_MAP:
            code, disp = _V3_INTERP_MAP[flag]
            obs_res["interpretation"] = [{
                "coding": [{"system": "http://terminology.hl7.org/CodeSystem/v3-ObservationInterpretation", "code": code, "display": disp}],
            }]
        if str(lab_order.get("reference_range") or "").strip():
            obs_res["referenceRange"] = [{"text": str(lab_order["reference_range"]).strip()}]
        section_entries.append({"fullUrl": obs_url, "resource": obs_res})

    rep_res = {
        "resourceType": "DiagnosticReport",
        "id": order_uuid,
        "meta": {"profile": [f"{NRCES_PROFILE_BASE}/DiagnosticReportLab"]},
        "status": "final" if lab_order.get("status") == "COMPLETED" else ("cancelled" if lab_order.get("status") == "CANCELLED" else "registered"),
        "code": {"text": str(lab_order.get("test_name") or "Diagnostic Report")},
        "subject": {"reference": pat_e[0]},
        "issued": now,
        "performer": [{"reference": org_e[0]}],
        "result": obs_refs,
        "conclusion": str(lab_order.get("result_notes") or lab_order.get("clinical_indication") or ""),
    }
    section_entries.insert(0, {"fullUrl": rep_url, "resource": rep_res})

    return _wrap_document_bundle(
        hi_type="DiagnosticReport",
        title="Diagnostic Report",
        snomed_code="721981007",
        snomed_display="Diagnostic studies report",
        bundle_id=f"abdm-lab-{order_uuid}",
        pat_entry=pat_e,
        doc_entry=doc_e,
        org_entry=org_e,
        section_entries=section_entries,
        now=now,
    )


def build_abdm_op_consult_bundle(
    ehr_record: Dict[str, Any],
    patient: Dict[str, Any],
    hospital: Dict[str, Any],
    doctor: Dict[str, Any],
) -> Dict[str, Any]:
    """Wraps an EHR record (using `ehr_to_fhir_bundle`) in an ABDM OPConsultation document bundle."""
    raw = ehr_to_fhir_bundle(ehr_record)
    now = str(ehr_record.get("updated_at") or ehr_record.get("created_at") or _now_iso())
    pat_e, doc_e, org_e, _ = _base_identities(patient, doctor, hospital, now)
    rec_uuid = str(ehr_record.get("record_uuid") or uuid.uuid4().hex)

    # Re-bind extracted clinical entries to the ABDM Patient fullUrl.
    clinical_entries: List[Dict[str, Any]] = []
    for entry in raw.get("entry") or []:
        res = dict(entry.get("resource") or {})
        if res.get("resourceType") == "Patient":
            continue
        if "subject" in res:
            res["subject"] = {"reference": pat_e[0]}
        clinical_entries.append({
            "fullUrl": entry.get("fullUrl") or _urn(f"entry:{uuid.uuid4().hex}"),
            "resource": res,
        })

    return _wrap_document_bundle(
        hi_type="OPConsultation",
        title="Consultation note",
        snomed_code="371530004",
        snomed_display="Clinical consultation report",
        bundle_id=f"abdm-op-{rec_uuid}",
        pat_entry=pat_e,
        doc_entry=doc_e,
        org_entry=org_e,
        section_entries=clinical_entries,
        now=now,
        extra_meta_tags=[{"system": "urn:securehealth:record-hash", "code": str(ehr_record.get("record_hash") or "")}],
    )


def validate_abdm_bundle(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """
    Performs strict local structural validation against NRCeS / ABDM FHIR R4 document rules.
    Reports `external_ndhm_verified: False` honestly because no live NHA validator is called.
    """
    errors: List[str] = []
    warnings: List[str] = []
    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "profile_level": "local_structural_abdm_r4",
            "external_ndhm_verified": False,
            "errors": ["Bundle must be a JSON object."],
            "warnings": [],
            "summary": {},
        }

    if bundle.get("resourceType") != "Bundle":
        errors.append("resourceType must be 'Bundle'.")
    if bundle.get("type") != "document":
        errors.append("ABDM document bundles must have type='document'.")
    if not bundle.get("identifier"):
        warnings.append("Bundle.identifier is recommended for ABDM care-context traceability.")

    ts = bundle.get("timestamp")
    if not isinstance(ts, str) or not ts.strip():
        errors.append("Bundle.timestamp is required (ISO-8601).")
    else:
        try:
            datetime.datetime.fromisoformat(ts[:-1] + "+00:00" if ts.endswith("Z") else ts)
        except ValueError:
            errors.append(f"Bundle.timestamp '{ts}' is not valid ISO-8601.")

    entries = bundle.get("entry")
    if not isinstance(entries, list) or not entries:
        errors.append("Bundle.entry must be a non-empty list.")
        return {
            "valid": False,
            "profile_level": "local_structural_abdm_r4",
            "external_ndhm_verified": False,
            "errors": errors,
            "warnings": warnings,
            "summary": {},
        }

    profiles = ((bundle.get("meta") or {}).get("profile") or [])
    if not any("nrces.in/ndhm/fhir/r4" in str(p) for p in profiles):
        warnings.append("Bundle.meta.profile does not declare an NRCeS ABDM R4 profile URL.")

    seen_urls: Set[str] = set()
    ref_targets: Set[str] = set()
    resource_counts: Dict[str, int] = {}
    patient_refs: Set[str] = set()

    first_res = (entries[0].get("resource") or {}) if isinstance(entries[0], dict) else {}
    if first_res.get("resourceType") != "Composition":
        errors.append("First Bundle.entry resource must be a 'Composition'.")

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict) or not isinstance(entry.get("resource"), dict):
            errors.append(f"Bundle.entry[{idx}] must be an object containing a resource object.")
            continue
        furl = str(entry.get("fullUrl") or "").strip()
        if furl:
            if furl in seen_urls:
                errors.append(f"Duplicate Bundle.entry.fullUrl: '{furl}'.")
            seen_urls.add(furl)
            ref_targets.add(furl)
        res = entry["resource"]
        rtype = str(res.get("resourceType") or "").strip()
        if not rtype:
            errors.append(f"Bundle.entry[{idx}].resource is missing resourceType.")
            continue
        resource_counts[rtype] = resource_counts.get(rtype, 0) + 1
        rid = str(res.get("id") or "").strip()
        if rid:
            ref_targets.add(f"{rtype}/{rid}")
        if rtype == "Patient":
            if furl:
                patient_refs.add(furl)
            if rid:
                patient_refs.add(f"Patient/{rid}")

    if resource_counts.get("Patient", 0) != 1:
        errors.append(f"ABDM document bundle must contain exactly 1 Patient resource (found {resource_counts.get('Patient', 0)}).")

    if first_res.get("resourceType") == "Composition":
        for req_field in ("status", "type", "subject", "date", "author", "title"):
            if not first_res.get(req_field):
                errors.append(f"Composition.{req_field} is required.")
        subj_ref = str(((first_res.get("subject") or {}).get("reference")) or "").strip()
        if subj_ref and subj_ref not in ref_targets:
            errors.append(f"Composition.subject reference '{subj_ref}' does not resolve inside Bundle.")
        if subj_ref and patient_refs and subj_ref not in patient_refs:
            errors.append(f"Composition.subject reference '{subj_ref}' does not point to the Bundle Patient.")
        for auth in (first_res.get("author") or []):
            aref = str((auth or {}).get("reference") or "").strip()
            if aref and aref not in ref_targets:
                errors.append(f"Composition.author reference '{aref}' does not resolve inside Bundle.")
        for s_idx, sec in enumerate(first_res.get("section") or []):
            for e_idx, sref in enumerate((sec or {}).get("entry") or []):
                ref = str((sref or {}).get("reference") or "").strip()
                if not ref or ref not in ref_targets:
                    errors.append(f"Composition.section[{s_idx}].entry[{e_idx}] reference '{ref}' does not resolve inside Bundle.")

    # Verify all clinical entries reference the single Patient resource
    for idx, entry in enumerate(entries):
        res = entry.get("resource") if isinstance(entry, dict) else None
        if not isinstance(res, dict):
            continue
        rtype = res.get("resourceType")
        if rtype in {"Observation", "DiagnosticReport", "MedicationRequest"}:
            sref = str(((res.get("subject") or {}).get("reference")) or "").strip()
            if not sref:
                errors.append(f"{rtype} at entry[{idx}] is missing subject.reference.")
            elif patient_refs and sref not in patient_refs:
                errors.append(f"{rtype} at entry[{idx}] subject '{sref}' does not match Bundle Patient.")

    return {
        "valid": len(errors) == 0,
        "profile_level": "local_structural_abdm_r4",
        "external_ndhm_verified": False,
        "errors": errors,
        "warnings": warnings,
        "summary": {
            "bundle_id": str(bundle.get("id") or ""),
            "bundle_fingerprint": compute_bundle_fingerprint(bundle),
            "entry_count": len(entries),
            "resource_counts": resource_counts,
        },
    }


def export_care_context_manifest(hi_type: str, reference_number: str, display: str, bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Builds an offline ABDM Care Context descriptor ready for future NHA Gateway linking."""
    if hi_type not in SUPPORTED_HI_TYPES:
        raise ValueError(f"Unsupported ABDM HI-Type '{hi_type}'.")
    st = get_abdm_status()
    return {
        "referenceNumber": str(reference_number),
        "display": str(display)[:120],
        "hiType": hi_type,
        "bundleFingerprint": compute_bundle_fingerprint(bundle),
        "validation": validate_abdm_bundle(bundle),
        "abdmSandboxConnected": st["sandbox_configured"],
        "externalRegistryVerified": False,
    }
