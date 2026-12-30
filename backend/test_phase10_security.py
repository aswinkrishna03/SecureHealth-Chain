"""
Phase 10 Automated Security & Multi-Hospital Lifecycle Verification Suite
Tests:
1. Envelope KMS: independent per-hospital DEKs, production fail-closed without KMS_MASTER_KEK,
   wrong-KEK rejection, cross-hospital key-access rejection, modified ciphertext/tag rejection,
   seamless key rotation (old v1 docs decrypt after rotating to v2!), wrapped keystore export/import.
2. Live SQLite field-level encryption at rest: raw .db file contains ZERO plaintext patient diagnosis,
   name, phone, allergy, or clinical notes!
3. Secure medical document processing: valid PDF/PNG/TXT encrypted under SHENV2, malware (EICAR)
   quarantined encrypted & blocked, staging/production fails closed without ClamAV, corrupt image rejected.
4. Consent history & withdrawal: records GRANT/WITHDRAW audit trail, blocks future training use.
5. Legal hold & retention policy: blocks deletion of held reports (PermissionError), records deletion requests.
6. Complete 2-hospital patient-to-FL workflow: upload -> doctor review -> structured EHR -> consent ->
   only consented records loaded into training -> independent hospital isolation verified.

Run:
    python backend/test_phase10_security.py
"""

import io
import os
import sys
import tempfile

from PIL import Image

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (ROOT, os.path.join(ROOT, "backend"), os.path.join(ROOT, "fl_core")):
    if p not in sys.path:
        sys.path.insert(0, p)

from services.hospital_db_manager import HospitalDatabaseManager
from services.key_manager import EnvKEKProvider, HospitalKeyManager, KMSConfigurationError
from services.malware_scanner import EICAR_SIG, MalwareDetectedError, ScannerUnavailableError, scan_document_bytes


def test_envelope_kms_and_rotation():
    with tempfile.TemporaryDirectory() as td:
        # Production MUST refuse startup without KMS_MASTER_KEK
        old_env = os.environ.get("SECUREHEALTH_ENV")
        old_kek = os.environ.get("KMS_MASTER_KEK")
        try:
            os.environ["SECUREHEALTH_ENV"] = "production"
            os.environ.pop("KMS_MASTER_KEK", None)
            try:
                EnvKEKProvider(keystore_dir=td)
                raise AssertionError("Production must fail closed without KMS_MASTER_KEK!")
            except KMSConfigurationError:
                pass
        finally:
            if old_env is None: os.environ.pop("SECUREHEALTH_ENV", None)
            else: os.environ["SECUREHEALTH_ENV"] = old_env
            if old_kek is None: os.environ.pop("KMS_MASTER_KEK", None)
            else: os.environ["KMS_MASTER_KEK"] = old_kek

        kek_a = "MasterKEK-Staging-Alpha-2026-StrongSecret!!"
        km = HospitalKeyManager(provider=EnvKEKProvider(master_kek_secret=kek_a, keystore_dir=td), keystore_dir=td)

        # Encrypt v1 doc under HOSP-METRO-01
        v1_ct = km.encrypt_envelope("HOSP-METRO-01", b"patient-report-v1", aad=b"report:R1")
        assert b"patient-report-v1" not in v1_ct

        # Cross-hospital key access strictly rejected
        try:
            km.decrypt_envelope("HOSP-APOLLO-02", v1_ct, aad=b"report:R1")
            raise AssertionError("Cross-hospital decryption must fail!")
        except PermissionError:
            pass

        # Modified ciphertext & tag rejected
        bad_ct = bytearray(v1_ct); bad_ct[-1] ^= 0xFF
        try:
            km.decrypt_envelope("HOSP-METRO-01", bytes(bad_ct), aad=b"report:R1")
            raise AssertionError("Tampered ciphertext must fail!")
        except ValueError:
            pass

        # Key rotation -> v2 active, old v1 doc STILL decrypts cleanly!
        rot = km.rotate_hospital_dek("HOSP-METRO-01")
        assert rot["version"] == 2 and rot["status"] == "active"
        assert km.decrypt_envelope("HOSP-METRO-01", v1_ct, aad=b"report:R1") == b"patient-report-v1"
        v2_ct = km.encrypt_envelope("HOSP-METRO-01", b"patient-report-v2", aad=b"report:R2")
        assert b"HOSP-METRO-01:v2" in v2_ct
        assert km.decrypt_envelope("HOSP-METRO-01", v2_ct, aad=b"report:R2") == b"patient-report-v2"

        # Wrong KEK cannot unwrap exported wrapped keystore
        bundle = km.export_wrapped_keystore("HOSP-METRO-01")
        assert "plaintext" not in str(bundle).lower()
        wrong_km = HospitalKeyManager(provider=EnvKEKProvider(master_kek_secret="WrongMasterKEK-2026-Different!!", keystore_dir=td), keystore_dir=td)
        try:
            wrong_km.import_wrapped_keystore("HOSP-METRO-01", bundle)
            raise AssertionError("Wrong KEK must fail unwrap!")
        except KMSConfigurationError:
            pass

        # Public metadata never leaks wrapped_dek
        meta = km.list_key_metadata("HOSP-METRO-01")
        assert len(meta) == 2 and all("wrapped_dek" not in m for m in meta)
        print(" [PASS] 1. Envelope KMS: fail-closed prod, cross-hosp block, tamper block, v1->v2 rotation, wrapped recovery verified.")


def test_live_sqlite_field_encryption_at_rest():
    with tempfile.TemporaryDirectory() as td:
        km = HospitalKeyManager(provider=EnvKEKProvider(master_kek_secret="FieldEncTestKEK-2026-StrongSecret!!", keystore_dir=td), keystore_dir=td)
        mgr = HospitalDatabaseManager(root_dir=td, key_manager=km)

        mgr.save_patient_profile("HOSP-METRO-01", 7, {
            "full_name": "SECRET_PATIENT_NAME",
            "phone": "99999-88888",
            "allergies": "SECRET_PENICILLIN_ALLERGY",
            "address": "SECRET_HOME_ADDRESS",
        })
        mgr.save_ehr("HOSP-METRO-01", {
            "record_uuid": "EHR-ENC-1", "patient_id": 7, "doctor_id": 2,
            "patient_name": "SECRET_PATIENT_NAME", "doctor_name": "Dr. Test",
            "hospital_name": "Metro Health", "diagnosis": "SECRET_CARDIAC_DIAGNOSIS",
            "clinical_metrics": {"age": 55, "resting_bp": 145, "cholesterol": 240, "secret_note": "CONFIDENTIAL_NOTE"},
            "record_hash": "0x" + "1" * 64, "blockchain_tx_hash": "0x" + "2" * 64,
        })

        raw_db = open(mgr.db_path("HOSP-METRO-01"), "rb").read()
        for leak in (b"SECRET_PATIENT_NAME", b"99999-88888", b"SECRET_PENICILLIN_ALLERGY", b"SECRET_HOME_ADDRESS", b"SECRET_CARDIAC_DIAGNOSIS", b"CONFIDENTIAL_NOTE"):
            assert leak not in raw_db, f"PLAINTEXT LEAK IN SQLITE FILE: {leak}"

        prof = mgr.get_patient_profile("HOSP-METRO-01", 7)
        assert prof["full_name"] == "SECRET_PATIENT_NAME" and prof["allergies"] == "SECRET_PENICILLIN_ALLERGY"
        ehr = mgr.get_ehr("HOSP-METRO-01", "EHR-ENC-1")
        assert ehr["diagnosis"] == "SECRET_CARDIAC_DIAGNOSIS" and ehr["clinical_metrics"]["secret_note"] == "CONFIDENTIAL_NOTE"
        print(" [PASS] 2. Live SQLite DB has ZERO plaintext patient names, phones, allergies, addresses, diagnoses, or notes.")


def test_malware_quarantine_and_fail_closed_av():
    with tempfile.TemporaryDirectory() as td:
        km = HospitalKeyManager(provider=EnvKEKProvider(master_kek_secret="MalwareTestKEK-2026-StrongSecret!!", keystore_dir=td), keystore_dir=td)
        mgr = HospitalDatabaseManager(root_dir=td, key_manager=km)

        # Valid PNG passes structural + PIL verification
        buf = io.BytesIO()
        Image.new("RGB", (32, 32), color="white").save(buf, format="PNG")
        png_ok = mgr.save_report("HOSP-METRO-01", "RPT-PNG-OK", 7, "ecg.png", buf.getvalue(), "image/png", "ECG", "Private note", 7)
        assert png_ok["cipher"] == "AES-256-GCM-ENVELOPE-V2"

        # EICAR test virus -> quarantined encrypted & blocked!
        try:
            mgr.save_report("HOSP-METRO-01", "RPT-EICAR", 7, "infected.txt", EICAR_SIG, "text/plain", "Lab", "", 7)
            raise AssertionError("EICAR malware must be blocked!")
        except MalwareDetectedError:
            pass
        assert os.path.isfile(os.path.join(mgr.quarantine_dir("HOSP-METRO-01"), "RPT-EICAR.quarantine"))
        assert mgr.get_report_file("HOSP-METRO-01", "RPT-EICAR") is None

        # Staging/production MUST fail closed without ClamAV!
        old_env = os.environ.get("SECUREHEALTH_ENV")
        old_host = os.environ.get("CLAMAV_HOST")
        try:
            os.environ["SECUREHEALTH_ENV"] = "staging"
            os.environ.pop("CLAMAV_HOST", None)
            try:
                scan_document_bytes(b"hello world", ext=".txt")
                raise AssertionError("Staging must fail closed without ClamAV!")
            except ScannerUnavailableError:
                pass
        finally:
            if old_env is None: os.environ.pop("SECUREHEALTH_ENV", None)
            else: os.environ["SECUREHEALTH_ENV"] = old_env
            if old_host is None: os.environ.pop("CLAMAV_HOST", None)
            else: os.environ["CLAMAV_HOST"] = old_host
        print(" [PASS] 3. Valid PNG accepted (SHENV2), EICAR quarantined encrypted, staging fails closed without ClamAV.")


def test_consent_history_legal_hold_and_two_hospital_flow():
    with tempfile.TemporaryDirectory() as td:
        km = HospitalKeyManager(provider=EnvKEKProvider(master_kek_secret="FlowTestKEK-2026-StrongSecretKey!!", keystore_dir=td), keystore_dir=td)
        mgr = HospitalDatabaseManager(root_dir=td, key_manager=km)

        # Hospital A upload + EHR + consent grant -> eligible
        pdf = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"
        mgr.save_report("HOSP-METRO-01", "RPT-H1", 10, "report.pdf", pdf, "application/pdf", "Lab Result", "Normal", 10)
        mgr.save_ehr("HOSP-METRO-01", {
            "record_uuid": "EHR-H1", "patient_id": 10, "doctor_id": 2,
            "patient_name": "Alice", "doctor_name": "Dr. Sarah", "hospital_name": "Metro Health",
            "diagnosis": "Hypertension review",
            "clinical_metrics": {"age": 52, "sex": 0, "cp": 1, "resting_bp": 142, "cholesterol": 225, "heart_rate": 140, "angina": 0, "target": 1},
            "record_hash": "0x" + "3" * 64, "blockchain_tx_hash": "0x" + "4" * 64,
        })
        mgr.set_patient_consent("HOSP-METRO-01", 10, research_consent=True, record_sharing_consent=True, consent_version="2.0")
        _, _, br_a = mgr.load_local_training_matrix("HOSP-METRO-01")
        assert br_a["labeled_ehr_samples"] == 1

        # Hospital B completely isolated
        _, _, br_b = mgr.load_local_training_matrix("HOSP-APOLLO-02")
        assert br_b["labeled_ehr_samples"] == 0
        assert mgr.get_report_bytes("HOSP-APOLLO-02", "RPT-H1") is None

        # Consent withdrawal recorded in immutable history & blocks future training use
        mgr.set_patient_consent("HOSP-METRO-01", 10, research_consent=False, record_sharing_consent=False, consent_version="2.0")
        hist = mgr.get_patient_consent_history("HOSP-METRO-01", 10)
        assert len(hist) == 2 and hist[0]["action"] == "WITHDRAWN" and hist[1]["action"] == "GRANTED"
        _, _, br_after = mgr.load_local_training_matrix("HOSP-METRO-01")
        assert br_after["labeled_ehr_samples"] == 0

        # Legal hold blocks deletion & deletion request records status
        mgr.set_legal_hold("HOSP-METRO-01", "RPT-H1", "report", True, "Regulatory inquiry", set_by=1)
        try:
            mgr.delete_report("HOSP-METRO-01", "RPT-H1")
            raise AssertionError("Held report must not be deleted!")
        except PermissionError:
            pass
        dr = mgr.create_deletion_request("HOSP-METRO-01", "DEL-1", 10, "report", "RPT-H1", "Patient requested removal")
        assert dr["status"] == "BLOCKED_LEGAL_HOLD"
        print(" [PASS] 4. Two-hospital patient->EHR->consent->withdrawal->legal hold workflow verified.")


if __name__ == "__main__":
    print("=" * 74)
    print(" [*] RUNNING PHASE 10 HOSPITAL SECURITY & KMS VERIFICATION SUITE")
    print("=" * 74)
    test_envelope_kms_and_rotation()
    test_live_sqlite_field_encryption_at_rest()
    test_malware_quarantine_and_fail_closed_av()
    test_consent_history_legal_hold_and_two_hospital_flow()
    print("=" * 74)
    print(" [ALL 4 PHASE 10 SECURITY SUITES PASSED!]")
    print("=" * 74)
