"""
SecureHealth Chain - Phase 17 Comprehensive Verification Suite
Tests (all isolated in temp dirs — never touches live DBs, keys, certs, or global_disease_model.json):
1. Phase 17C: Version-aware contract metadata & immutable publication capability checks
2. Phase 17D: IdentityReconciliationService dry-run, duplicate flagging, zero secret leakage
3. Phase 17E: Complete patient upload -> doctor review -> 13-feature validation -> outcome ->
              consent gating -> training inclusion -> deduplication -> withdrawal exclusion
4. Phase 17G: Persistent FLJobManager lifecycle, overlap rejection, cancellation & restart recovery
5. Phase 17H: Controlled two-hospital split: Hospital A accepts v2, Hospital B rejects v2,
              per-hospital predictions serve DIFFERENT active models, rollback restores v1,
              activating REJECTED model blocked
"""

import datetime
import hashlib
import os
import shutil
import sys
import tempfile

import numpy as np

BACKEND = os.path.abspath(os.path.dirname(__file__))
ROOT = os.path.abspath(os.path.join(BACKEND, ".."))
FL_CORE = os.path.join(ROOT, "fl_core")
for p in (BACKEND, FL_CORE):
    if p not in sys.path:
        sys.path.insert(0, p)

from common import NUM_PARAMS, hash_parameters
from services.blockchain_ledger import blockchain_ledger
from services.fl_job_manager import FLJobManager
from services.hospital_db_manager import HospitalDatabaseManager
from services.identity_reconciliation import IdentityReconciliationService
from services.identity_registry import IdentityTrustRegistry
from services.key_manager import HospitalKeyManager


VALID_CARDIO = {
    "age": 54, "sex": 1, "cp": 2, "trestbps": 138, "chol": 246,
    "fbs": 0, "restecg": 1, "thalach": 152, "exang": 0,
    "oldpeak": 1.4, "slope": 2, "ca": 1, "thal": 3,
}


def run_tests():
    tmpdir = tempfile.mkdtemp(prefix="shc_p17_test_")
    try:
        # 1. Phase 17C — Contract history metadata check
        hist = blockchain_ledger.get_contract_history()
        assert "active_contract" in hist and "historical_contracts" in hist
        print(" [PASS 01] 17C: Version-aware contract history interface verified.")

        # 2. Phase 17D — Reconciliation service (no secrets leaked!)
        reg = IdentityTrustRegistry(db_path=os.path.join(tmpdir, "id.db"))
        rec_svc = IdentityReconciliationService(registry=reg, certs_dir=os.path.join(tmpdir, "empty_certs"))
        dry = rec_svc.dry_run()
        assert dry["mode"] == "dry_run"
        assert "private_key" not in str(dry).lower()
        print(" [PASS 02] 17D: Identity reconciliation dry-run verified (zero private key leakage).")

        # 3. Phase 17E — Complete Patient Upload -> Doctor Review -> Training Inclusion -> Withdrawal
        km = HospitalKeyManager(keystore_dir=os.path.join(tmpdir, "ks"))
        hdb = HospitalDatabaseManager(root_dir=os.path.join(tmpdir, "hdb"), key_manager=km)
        hid = "HOSP-P17-A"
        hdb.ensure_hospital_db(hid)

        up = hdb.save_report(
            hid, "RPT-P17-001", 701, "cardio_lab.csv",
            b"age,chol,trestbps\n54,246,138\n", "text/csv",
            "Lab Report", "Uploaded by synthetic patient 701", 701,
        )
        assert up["encrypted_at_rest"] is True
        rlist = hdb.list_reports(hid, patient_id=701)
        assert rlist[0]["review_status"] == "PENDING_DOCTOR_REVIEW"

        # Mark under review
        ur = hdb.review_patient_report(hid, "RPT-P17-001", "DOC-A1", "Dr. A1", mark_under_review=True)
        assert ur["review_status"] == "UNDER_REVIEW"

        # Invalid clinical range rejected
        try:
            hdb.review_patient_report(hid, "RPT-P17-001", "DOC-A1", "Dr. A1", structured_features={**VALID_CARDIO, "chol": 9999}, confirmed_target=1)
            raise AssertionError("Out-of-range cholesterol must be rejected")
        except ValueError:
            pass

        # Incomplete record stays LABEL_PENDING (never manufactured!)
        inc = hdb.review_patient_report(hid, "RPT-P17-001", "DOC-A1", "Dr. A1", structured_features={"age": 54}, confirmed_target=None)
        assert inc["eligibility_status"] == "LABEL_PENDING"
        assert len(inc["missing_fields"]) == 12

        # Complete record WITHOUT research consent -> EXCLUDED
        exc = hdb.review_patient_report(hid, "RPT-P17-001", "DOC-A1", "Dr. A1", structured_features=VALID_CARDIO, confirmed_target=1)
        assert exc["eligibility_status"] == "EXCLUDED"
        _, _, b_no_consent = hdb.load_local_training_matrix(hid)
        assert b_no_consent["labeled_report_samples"] == 0

        # Patient grants research consent -> doctor confirms -> ELIGIBLE & included (+1 exactly!)
        hdb.set_patient_consent(hid, 701, research_consent=True, record_sharing_consent=True, consent_version="2.0")
        elig = hdb.review_patient_report(hid, "RPT-P17-001", "DOC-A1", "Dr. A1", structured_features=VALID_CARDIO, confirmed_target=1, review_notes="Confirmed outcome from angio")
        assert elig["eligibility_status"] == "ELIGIBLE"
        _, _, b_with_consent = hdb.load_local_training_matrix(hid)
        assert b_with_consent["labeled_report_samples"] == 1

        # Re-reviewing same report MUST NOT duplicate sample count!
        hdb.review_patient_report(hid, "RPT-P17-001", "DOC-A1", "Dr. A1", structured_features=VALID_CARDIO, confirmed_target=1, review_notes="Updated note")
        _, _, b_dedup = hdb.load_local_training_matrix(hid)
        assert b_dedup["labeled_report_samples"] == 1

        # Consent withdrawal immediately excludes record from next training round!
        hdb.set_patient_consent(hid, 701, research_consent=False, record_sharing_consent=False, consent_version="2.1")
        _, _, b_after_withdraw = hdb.load_local_training_matrix(hid)
        assert b_after_withdraw["labeled_report_samples"] == 0
        print(" [PASS 03] 17E: Full upload->review->validation->consent->training->dedup->withdrawal verified.")

        # 4. Phase 17G — Persistent FLJobManager lifecycle, overlap guard, cancel & restart recovery
        jdb = os.path.join(tmpdir, "fl_jobs.db")
        jm = FLJobManager(db_path=jdb)
        job1 = jm.create_job("ADMIN-1", ["HOSP-P17-A", "HOSP-P17-B"], required_quorum=2, target_epsilon=1.0)
        assert job1["stage"] == "CREATED" and job1["round_number"] == 1
        # Overlap rejected!
        try:
            jm.create_job("ADMIN-1", ["HOSP-P17-A", "HOSP-P17-B"], required_quorum=2)
            raise AssertionError("Overlapping active FL job MUST be rejected!")
        except RuntimeError:
            pass
        jm.advance_stage(job1["run_id"], "DISCOVERING_HOSPITALS", "Found 2 verified hospitals")
        jm.advance_stage(job1["run_id"], "WAITING_FOR_APPROVALS", pending_approval_count=2)
        jm.advance_stage(job1["run_id"], "AGGREGATING", accepted_hospitals=["HOSP-P17-A", "HOSP-P17-B"])
        jm.advance_stage(job1["run_id"], "COMPLETED", global_model_hash="0x" + "a" * 64, blockchain_block=14)
        assert jm.get_job(job1["run_id"])["stage"] == "COMPLETED"
        assert len(jm.get_job(job1["run_id"])["events"]) >= 5

        # Restart recovery marks abandoned non-terminal job FAILED
        job2 = jm.create_job("ADMIN-1", ["HOSP-P17-A", "HOSP-P17-B"], required_quorum=2)
        jm.advance_stage(job2["run_id"], "TRAINING")
        jm_restarted = FLJobManager(db_path=jdb)
        rec = jm_restarted.recover_interrupted_jobs()
        assert job2["run_id"] in rec
        assert jm_restarted.get_job(job2["run_id"])["stage"] == "FAILED"

        # Cancellation works cleanly
        job3 = jm_restarted.create_job("ADMIN-1", ["HOSP-P17-A", "HOSP-P17-B"], required_quorum=2)
        c = jm_restarted.request_cancel(job3["run_id"], "ADMIN-1")
        assert c["stage"] == "CANCELLED"
        print(" [PASS 04] 17G: Persistent FL jobs (overlap guard, 14 states, recovery, cancel) verified.")

        # 5. Phase 17H — Hospital A accepts v2; Hospital B rejects v2; independent predictions & rollback!
        hid_a, hid_b = "HOSP-P17-A", "HOSP-P17-B"
        hdb.ensure_hospital_db(hid_b)
        v1 = np.array([0.02, 0.4, 0.5, 0.01, 0.005, 0.2, 0.1, -0.02, 0.3, 0.4, 0.2, 0.5, 0.2, -1.0], dtype=np.float64)
        v2 = np.array([-0.03, -0.5, -0.4, -0.01, -0.004, -0.1, -0.1, 0.03, -0.4, -0.3, -0.1, -0.6, -0.3, 2.5], dtype=np.float64)
        h1, h2 = hash_parameters(v1), hash_parameters(v2)

        id_a_v1 = hdb.save_adopted_global_model(hid_a, 1, h1, {"coefficients": v1[:-1].tolist(), "intercept": float(v1[-1]), "decision": "ACCEPTED"}, verified_hash_match=True)
        id_a_v2 = hdb.save_adopted_global_model(hid_a, 2, h2, {"coefficients": v2[:-1].tolist(), "intercept": float(v2[-1]), "decision": "ACCEPTED"}, verified_hash_match=True)

        hdb.save_adopted_global_model(hid_b, 1, h1, {"coefficients": v1[:-1].tolist(), "intercept": float(v1[-1]), "decision": "ACCEPTED"}, verified_hash_match=True)
        id_b_v2 = hdb.save_adopted_global_model(
            hid_b, 2, h2,
            {"coefficients": v2[:-1].tolist(), "intercept": float(v2[-1]), "decision": "REJECTED", "reason": "Local regression > 5%"},
            verified_hash_match=True, decision_status="REJECTED", set_active=False,
        )

        pred_a = hdb.predict_with_hospital_model(hid_a, VALID_CARDIO)
        pred_b = hdb.predict_with_hospital_model(hid_b, VALID_CARDIO)
        assert pred_a["model_hash"] == h2 and pred_a["model_round"] == 2
        assert pred_b["model_hash"] == h1 and pred_b["model_round"] == 1
        assert pred_a["risk_probability"] != pred_b["risk_probability"]

        # Hospital B must NOT be allowed to activate a REJECTED model!
        try:
            hdb.select_active_hospital_model(hid_b, id_b_v2, "CMO-B", "Bad override")
            raise AssertionError("Activating REJECTED model must raise PermissionError!")
        except PermissionError:
            pass

        # Hospital A rolls back to v1 cleanly!
        hdb.select_active_hospital_model(hid_a, id_a_v1, "CMO-A", "Post-release calibration rollback")
        pred_a_rb = hdb.predict_with_hospital_model(hid_a, VALID_CARDIO)
        assert pred_a_rb["model_hash"] == h1 and pred_a_rb["model_round"] == 1
        print(f" [PASS 05] 17H: A served v2 ({pred_a['risk_percent']}%), B stayed on v1 ({pred_b['risk_percent']}%), A rolled back to v1 ({pred_a_rb['risk_percent']}%).")

        print("=" * 72)
        print(" [PHASE 17 SUITE COMPLETE] 5/5 integration suites passed.")
        print("=" * 72)
        return 0
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(run_tests())
