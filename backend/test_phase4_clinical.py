"""
Phase 4 Clinical Workflows Verification Suite
Tests hospital-isolated Appointments, e-Prescriptions, and Lab Orders against
two separate SQLite hospital stores (`HOSP-A` and `HOSP-B`).
"""

import os
import sys
import tempfile
import unittest
from unittest.mock import patch
from contextlib import closing

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND = os.path.join(ROOT, "backend")
for p in (ROOT, BACKEND):
    if p not in sys.path:
        sys.path.insert(0, p)

from services import clinical_journal
from services.clinical_workflows import ClinicalWorkflowError, ClinicalWorkflowsService
from services.hospital_db_manager import HospitalDatabaseManager

DOC_A = {"id": 10, "name": "Dr. Alpha", "role": "doctor", "hospital_id": "HOSP-A", "license_number": "LIC-A1"}
PAT_A = {"id": 20, "name": "Patient One", "role": "patient", "hospital_id": "HOSP-A"}
DOC_B = {"id": 30, "name": "Dr. Beta", "role": "doctor", "hospital_id": "HOSP-B", "license_number": "LIC-B1"}


class Phase4ClinicalWorkflowsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dbm = HospitalDatabaseManager(root_dir=self.tmp.name)
        self.dbm.ensure_hospital_db("HOSP-A")
        self.dbm.ensure_hospital_db("HOSP-B")
        self.svc = ClinicalWorkflowsService(self.dbm)

    def test_configured_provider_failure_and_override_types(self):
        args = ("HOSP-A", DOC_A, 20, "Patient One", "Fixture", "Test", "Test")
        for invalid in ("false", 1, [], None):
            with self.assertRaises(ClinicalWorkflowError):
                self.svc.create_prescription(*args, allergy_override=invalid)
        with patch.dict(os.environ, {"SHC_ENV":"production", "DRUG_INTERACTION_API_URL":"http://example.invalid"}):
            with patch("urllib.request.build_opener") as call:
                with self.assertRaises(ClinicalWorkflowError) as err:
                    self.svc.create_prescription(*args)
                self.assertEqual(err.exception.status_code, 503)
                call.assert_not_called()
        self.assertEqual(self.svc.list_prescriptions("HOSP-A"), [])

    def test_staff_consent_and_tampered_order(self):
        args = ("HOSP-A", DOC_A, 20, "Patient One", "Fixture", "Test", "Test")
        rx, _ = self.svc.create_prescription(*args)
        staff = dict(id=70, role="pharmacist", hospital_id="HOSP-A", is_verified=True, name="Staff")
        with self.assertRaises(ClinicalWorkflowError) as err:
            self.svc.update_prescription_status("HOSP-A", staff, rx["rx_uuid"], "DISPENSED")
        self.assertEqual(err.exception.status_code, 403)
        self.dbm.set_patient_consent("HOSP-A", 20, False, True)
        with closing(self.dbm._connect("HOSP-A")) as conn, conn:
            conn.execute("UPDATE prescriptions SET dosage='changed'")
        with self.assertRaises(ClinicalWorkflowError) as err:
            self.svc.update_prescription_status("HOSP-A", staff, rx["rx_uuid"], "DISPENSED")
        self.assertEqual(err.exception.status_code, 409)
        self.assertEqual(self.svc.list_prescriptions("HOSP-A")[0]["status"], "ACTIVE")

    def test_overlapping_slots_and_back_to_back_visits(self):
        def book(patient, doctor, start, minutes=30):
            return self.svc.create_appointment("HOSP-A", dict(PAT_A, id=patient), patient, "Fixture",
                                               doctor, "Clinician", start, minutes)
        first = book(20, 10, "2027-02-01T23:45:00Z")
        for pid, did, start in ((21, 10, "2027-02-02T00:05:00Z"),
                                (20, 11, "2027-02-02T05:30:00+05:30"),
                                (21, 10, "2027-02-01T23:30:00Z")):
            with self.assertRaises(ClinicalWorkflowError) as err:
                book(pid, did, start)
            self.assertEqual(err.exception.status_code, 409)
        book(20, 10, "2027-02-02T00:15:00Z")
        self.svc.update_appointment_status("HOSP-A", PAT_A, first["appointment_uuid"], "CANCELLED")
        book(20, 10, "2027-02-01T23:45:00Z")

    def test_appointments_double_booking_roles_and_isolation(self):
        apt = self.svc.create_appointment(
            "HOSP-A", PAT_A, PAT_A["id"], PAT_A["name"],
            DOC_A["id"], DOC_A["name"], "2027-02-01T10:30:00Z", 30, "Cardiology", "Follow-up",
        )
        self.assertEqual(apt["status"], "SCHEDULED")
        self.assertTrue(apt["appointment_uuid"].startswith("APT-"))

        # Same doctor & slot rejected (409)
        with self.assertRaises(ClinicalWorkflowError) as ctx:
            self.svc.create_appointment(
                "HOSP-A", DOC_A, 99, "Second Patient",
                DOC_A["id"], DOC_A["name"], "2027-02-01T10:30:00Z", 30, "Consultation",
            )
        self.assertEqual(ctx.exception.status_code, 409)

        # Hospital B cannot see Hospital A appointment
        self.assertEqual(self.svc.list_appointments("HOSP-B"), [])

        # Patient cannot confirm (403)
        with self.assertRaises(ClinicalWorkflowError) as ctx:
            self.svc.update_appointment_status("HOSP-A", PAT_A, apt["appointment_uuid"], "CONFIRMED")
        self.assertEqual(ctx.exception.status_code, 403)

        # Doctor transitions SCHEDULED -> CONFIRMED -> CHECKED_IN -> COMPLETED
        for st in ("CONFIRMED", "CHECKED_IN", "COMPLETED"):
            apt = self.svc.update_appointment_status("HOSP-A", DOC_A, apt["appointment_uuid"], st)
            self.assertEqual(apt["status"], st)

        # Cannot revert COMPLETED -> CANCELLED (409)
        with self.assertRaises(ClinicalWorkflowError) as ctx:
            self.svc.update_appointment_status("HOSP-A", DOC_A, apt["appointment_uuid"], "CANCELLED")
        self.assertEqual(ctx.exception.status_code, 409)

        # Freed/cancelled slot allows rebooking
        apt2 = self.svc.create_appointment(
            "HOSP-A", PAT_A, PAT_A["id"], PAT_A["name"],
            DOC_A["id"], DOC_A["name"], "2027-02-02T11:00:00Z", 30, "Follow-up",
        )
        self.svc.update_appointment_status("HOSP-A", PAT_A, apt2["appointment_uuid"], "CANCELLED", "Rescheduling")
        apt3 = self.svc.create_appointment(
            "HOSP-A", DOC_A, PAT_A["id"], PAT_A["name"],
            DOC_A["id"], DOC_A["name"], "2027-02-02T11:00:00Z", 30, "Follow-up",
        )
        self.assertEqual(apt3["status"], "SCHEDULED")

    def test_prescriptions_allergy_gate_hash_and_tamper_detection(self):
        # Allergy conflict without override rejected (409)
        with self.assertRaises(ClinicalWorkflowError) as ctx:
            self.svc.create_prescription(
                "HOSP-A", DOC_A, PAT_A["id"], PAT_A["name"],
                "Amoxicillin Clavulanate", "500 mg", "Twice daily",
                patient_allergies="Penicillin, Amoxicillin",
                allergy_override=False,
            )
        self.assertEqual(ctx.exception.status_code, 409)

        # Override without written justification rejected (400)
        with self.assertRaises(ClinicalWorkflowError) as ctx:
            self.svc.create_prescription(
                "HOSP-A", DOC_A, PAT_A["id"], PAT_A["name"],
                "Amoxicillin Clavulanate", "500 mg", "Twice daily",
                patient_allergies="Penicillin, Amoxicillin",
                allergy_override=True,
                allergy_override_reason="ok",
            )
        self.assertEqual(ctx.exception.status_code, 400)

        # Explicit override with clinical reason succeeds and records warning + reason in audit chain
        rx, warning = self.svc.create_prescription(
            "HOSP-A", DOC_A, PAT_A["id"], PAT_A["name"],
            "Amoxicillin Clavulanate", "500 mg", "Twice daily",
            patient_allergies="Penicillin, Amoxicillin",
            allergy_override=True,
            allergy_override_reason="Mild childhood intolerance; cleared by allergy consult",
        )
        self.assertIsNotNone(warning)
        self.assertTrue(rx["allergy_override"])
        self.assertTrue(rx["hash_valid"])
        with closing(self.dbm._connect("HOSP-A")) as conn:
            details = [r[0] for r in conn.execute("SELECT detail FROM clinical_events WHERE event='rx_created';").fetchall()]
            self.assertTrue(any("allergy_override=1" in d and "allergy consult" in d and "safety_source=" in d for d in details))

        # Hospital B cannot see HOSP-A Rx
        self.assertEqual(self.svc.list_prescriptions("HOSP-B"), [])

        # Status progression ACTIVE -> DISPENSED -> COMPLETED
        rx = self.svc.update_prescription_status("HOSP-A", DOC_A, rx["rx_uuid"], "DISPENSED")
        self.assertEqual(rx["status"], "DISPENSED")
        rx = self.svc.update_prescription_status("HOSP-A", DOC_A, rx["rx_uuid"], "COMPLETED")
        self.assertEqual(rx["status"], "COMPLETED")

        # Tampering with dosage flips hash_valid to False
        with closing(self.dbm._connect("HOSP-A")) as conn, conn:
            conn.execute("UPDATE prescriptions SET dosage = '9999 mg' WHERE rx_uuid = ?;", (rx["rx_uuid"],))
        loaded = self.svc.list_prescriptions("HOSP-A", patient_id=PAT_A["id"])[0]
        self.assertFalse(loaded["hash_valid"])

    def test_cross_reactivity_and_active_interaction_warnings(self):
        # Drug-class cross-reactivity: allergy 'Penicillin' blocks 'Ampicillin'
        with self.assertRaises(ClinicalWorkflowError) as ctx:
            self.svc.create_prescription(
                "HOSP-A", DOC_A, PAT_A["id"], PAT_A["name"],
                "Ampicillin", "500 mg", "Every 6 hours",
                patient_allergies="Penicillin",
                allergy_override=False,
            )
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertIn("cross-reactivity", ctx.exception.message.lower())

        # Concurrent high-risk pair: active Warfarin warns on Aspirin
        self.svc.create_prescription(
            "HOSP-A", DOC_A, PAT_A["id"], PAT_A["name"],
            "Warfarin", "5 mg", "Once daily",
        )
        with self.assertRaises(ClinicalWorkflowError) as ctx:
            self.svc.create_prescription(
                "HOSP-A", DOC_A, PAT_A["id"], PAT_A["name"],
                "Aspirin", "81 mg", "Once daily",
            )
        self.assertEqual(ctx.exception.status_code, 409)
        self.assertIn("interaction", ctx.exception.message.lower())

    def test_lab_orders_critical_alert_and_audit_chain(self):
        order = self.svc.create_lab_order(
            "HOSP-A", DOC_A, PAT_A["id"], PAT_A["name"],
            "Troponin-I", "10839-9", "Cardiac Biomarkers", "STAT", "Acute chest pain",
        )
        self.assertEqual(order["status"], "ORDERED")
        order = self.svc.update_lab_status("HOSP-A", DOC_A, order["order_uuid"], "SAMPLE_COLLECTED")
        order = self.svc.update_lab_status("HOSP-A", DOC_A, order["order_uuid"], "IN_PROGRESS")

        # Cannot jump straight to COMPLETED via status endpoint
        with self.assertRaises(ClinicalWorkflowError):
            self.svc.update_lab_status("HOSP-A", DOC_A, order["order_uuid"], "COMPLETED")

        done, critical = self.svc.record_lab_result(
            "HOSP-A", DOC_A, order["order_uuid"],
            "1.85", "ng/mL", "0.00-0.04", "CRITICAL", "Immediate cardiology alert",
        )
        self.assertTrue(critical)
        self.assertEqual(done["status"], "COMPLETED")

        # Completed result cannot be overwritten
        with self.assertRaises(ClinicalWorkflowError) as ctx:
            self.svc.record_lab_result("HOSP-A", DOC_A, order["order_uuid"], "0.01", "ng/mL", "0.00-0.04", "NORMAL")
        self.assertEqual(ctx.exception.status_code, 409)

        # Hospital B isolated
        self.assertEqual(self.svc.list_lab_orders("HOSP-B"), [])

        # Summary reflects critical lab count & consent filter hides restricted patients
        summary = self.svc.get_summary("HOSP-A")
        self.assertEqual(summary["labs_critical"], 1)
        filtered = self.svc.get_summary("HOSP-A", restricted_patient_ids={PAT_A["id"]})
        self.assertEqual(filtered["labs_total"], 0)

        # Audit chain stays valid and includes lab_critical_result
        with closing(self.dbm._connect("HOSP-A")) as conn:
            self.assertTrue(clinical_journal.verify_events(conn))
            kinds = [r[0] for r in conn.execute("SELECT event FROM clinical_events;").fetchall()]
            self.assertIn("lab_critical_result", kinds)


if __name__ == "__main__":
    unittest.main(verbosity=2)
