"""
Phase 5 ABDM / NRCeS FHIR R4 Interoperability Verification Suite
Validates ABHA format rules, NRCeS R4 document bundle builders (Prescription,
DiagnosticReport, OPConsultation), strict structural validation, negative cases,
and honest external verification flags.
"""

import copy
import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND = os.path.join(ROOT, "backend")
for p in (ROOT, BACKEND):
    if p not in sys.path:
        sys.path.insert(0, p)

from services.abdm_service import (
    build_abdm_diagnostic_report_bundle,
    build_abdm_op_consult_bundle,
    build_abdm_prescription_bundle,
    export_care_context_manifest,
    get_abdm_status,
    validate_abha_address,
    validate_abha_number,
    validate_abdm_bundle,
)

PAT = {"id": 42, "name": "Synthetic Patient", "abha_number": "12-3456-7890-1234"}
DOC = {"id": 7, "name": "Dr. Rao", "license_number": "HPR-SYNTH-007"}
HOSP = {"hospital_id": "HOSP-METRO-01", "hospital_name": "MetroHealth Medical Center"}


class Phase5ABDMTests(unittest.TestCase):
    def test_status_honestly_reports_local_mode(self):
        st = get_abdm_status()
        self.assertFalse(st["external_verification_active"])
        self.assertIn("Prescription", st["supported_hi_types"])
        self.assertIn("DiagnosticReport", st["supported_hi_types"])
        self.assertIn("OPConsultation", st["supported_hi_types"])

    def test_abha_validation(self):
        ok_num = validate_abha_number("12-3456-7890-1234")
        self.assertTrue(ok_num["valid"])
        self.assertEqual(ok_num["formatted"], "12-3456-7890-1234")
        self.assertFalse(ok_num["external_registry_verified"])

        self.assertFalse(validate_abha_number("01234567890123")["valid"])
        self.assertFalse(validate_abha_number("12345")["valid"])
        self.assertFalse(validate_abha_number("12-ABCD-7890-1234")["valid"])

        ok_addr = validate_abha_address("Asha.Test@sbx")
        self.assertTrue(ok_addr["valid"])
        self.assertEqual(ok_addr["normalized"], "asha.test@sbx")
        self.assertEqual(ok_addr["environment"], "sandbox")
        self.assertFalse(ok_addr["external_registry_verified"])

        self.assertFalse(validate_abha_address("a@abdm")["valid"])
        self.assertFalse(validate_abha_address("user@gmail.com")["valid"])

    def test_prescription_diagnostic_and_op_bundles_validate(self):
        rx = {
            "rx_uuid": "RX-TEST-001",
            "medication_name": "Atorvastatin",
            "dosage": "20 mg",
            "frequency": "Once daily",
            "route": "Oral",
            "duration_days": 30,
            "quantity": 30,
            "refills_allowed": 1,
            "instructions": "Take at night",
            "status": "ACTIVE",
            "rx_hash": "0x" + "a" * 64,
            "created_at": "2027-01-02T05:00:00+00:00",
        }
        rx_bundle = build_abdm_prescription_bundle(PAT, rx, HOSP, DOC)
        res = validate_abdm_bundle(rx_bundle)
        self.assertTrue(res["valid"], res["errors"])
        self.assertFalse(res["external_ndhm_verified"])
        manifest = export_care_context_manifest("Prescription", rx["rx_uuid"], "Rx Atorvastatin", rx_bundle)
        self.assertFalse(manifest["externalRegistryVerified"])
        self.assertTrue(manifest["validation"]["valid"])

        lab = {
            "order_uuid": "LAB-TEST-001",
            "test_name": "Troponin-I",
            "test_code": "10839-9",
            "status": "COMPLETED",
            "result_value": "0.02",
            "result_unit": "ng/mL",
            "reference_range": "0.00-0.04",
            "abnormal_flag": "NORMAL",
            "result_notes": "Within reference interval",
            "completed_at": "2027-01-02T05:10:00+00:00",
        }
        lab_bundle = build_abdm_diagnostic_report_bundle(PAT, lab, HOSP, DOC)
        lres = validate_abdm_bundle(lab_bundle)
        self.assertTrue(lres["valid"], lres["errors"])

        ehr = {
            "record_uuid": "EHR-TEST-001",
            "patient_id": 42,
            "patient_name": "Synthetic Patient",
            "hospital_id": "HOSP-METRO-01",
            "hospital_name": "MetroHealth Medical Center",
            "doctor_name": "Dr. Rao",
            "diagnosis": "Hypertension follow-up",
            "clinical_metrics": {"resting_bp": 134, "heart_rate": 76, "cholesterol": 195},
            "record_hash": "0x" + "b" * 64,
            "updated_at": "2027-01-02T05:20:00+00:00",
        }
        op_bundle = build_abdm_op_consult_bundle(ehr, PAT, HOSP, DOC)
        ores = validate_abdm_bundle(op_bundle)
        self.assertTrue(ores["valid"], ores["errors"])

    def test_validator_rejects_broken_bundles(self):
        rx_bundle = build_abdm_prescription_bundle(
            PAT,
            {
                "rx_uuid": "RX-NEG-1",
                "medication_name": "Aspirin",
                "dosage": "75 mg",
                "frequency": "Daily",
                "status": "ACTIVE",
                "created_at": "2027-01-02T05:00:00+00:00",
            },
            HOSP,
            DOC,
        )

        # Wrong bundle type
        b1 = copy.deepcopy(rx_bundle)
        b1["type"] = "collection"
        self.assertFalse(validate_abdm_bundle(b1)["valid"])

        # Composition not first
        b2 = copy.deepcopy(rx_bundle)
        b2["entry"][0], b2["entry"][1] = b2["entry"][1], b2["entry"][0]
        self.assertFalse(validate_abdm_bundle(b2)["valid"])

        # Dangling section reference
        b3 = copy.deepcopy(rx_bundle)
        b3["entry"][0]["resource"]["section"][0]["entry"][0]["reference"] = "urn:uuid:does-not-exist"
        self.assertFalse(validate_abdm_bundle(b3)["valid"])

        # Mismatched patient subject on MedicationRequest
        b4 = copy.deepcopy(rx_bundle)
        b4["entry"][4]["resource"]["subject"]["reference"] = "Patient/wrong-patient"
        self.assertFalse(validate_abdm_bundle(b4)["valid"])

        # Duplicate fullUrl
        b5 = copy.deepcopy(rx_bundle)
        b5["entry"][1]["fullUrl"] = b5["entry"][0]["fullUrl"]
        self.assertFalse(validate_abdm_bundle(b5)["valid"])

        # Missing NRCeS profile URL generates warning
        b6 = copy.deepcopy(rx_bundle)
        b6["meta"]["profile"] = []
        r6 = validate_abdm_bundle(b6)
        self.assertTrue(r6["valid"])
        self.assertTrue(len(r6["warnings"]) > 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
