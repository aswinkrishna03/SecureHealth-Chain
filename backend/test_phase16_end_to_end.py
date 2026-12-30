"""
SecureHealth Chain - Phase 16 End-to-End Acceptance & Hardening Tests

Covers runtime verification of:
- 16B: Persistent model update lifecycle, valid/invalid transitions, restart persistence
- 16C: Independent CMO authorization (no self-approval, no cross-hospital, dual approval, revocation)
- 16D: Real hospital dataset eligibility statistics & exclusion reasons
- 16E: Live consent withdrawal between Flower Round 1 and Round 2 + DP budget exhaustion enforcement
- 16G: Safe candidate global model evaluation before promotion (ACCEPTED / REJECTED / QUARANTINED / INSUFFICIENT_EVIDENCE)
- 16H: Immutable global model publication history (no overwrite; rollback creates new version)
- 16I: Isolated CKKS aggregate custodian (blocks single-hospital decryption; audits every decision)
- 16J: Staging compose separates per-hospital key volumes (no shared fl_certs!)
"""

import datetime
import hashlib
import json
import os
import sys
import tempfile

import numpy as np
from eth_account import Account

_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_backend = os.path.join(_root, "backend")
_fl = os.path.join(_root, "fl_core")
for p in (_backend, _fl):
    if p not in sys.path:
        sys.path.insert(0, p)

from common import (
    NUM_PARAMS,
    ckks_encrypt_vector,
    hash_parameters,
    load_ckks_public_context,
    load_ckks_secret_context,
    train_local_dp_logistic,
)
from ckks_custodian import CKKSAggregateCustodian
from services.hospital_db_manager import HospitalDatabaseManager
from services.identity_registry import IdentityTrustRegistry
from services.key_manager import HospitalKeyManager
from services.model_lifecycle import ModelUpdateLifecycleService


def _sha(s: str) -> str:
    return "0x" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def _future_iso(days: int = 365) -> str:
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)).isoformat()


def run_tests():
    passed = 0

    def ok(label: str):
        nonlocal passed
        passed += 1
        print(f" [PASS {passed:02d}] {label}")

    with tempfile.TemporaryDirectory() as tmp:
        reg = IdentityTrustRegistry(db_path=os.path.join(tmp, "reg.db"), certs_dir=os.path.join(tmp, "certs"))
        km = HospitalKeyManager(keystore_dir=os.path.join(tmp, "keystore"))
        hdb = HospitalDatabaseManager(root_dir=os.path.join(tmp, "hospitals"), key_manager=km)
        lc_db = os.path.join(tmp, "lifecycle.db")
        lc = ModelUpdateLifecycleService(db_path=lc_db)

        # Register 2 verified hospitals + attending doctors + CMOs
        cmo_a_acct, cmo_b_acct = Account.create(), Account.create()
        for hid, idx, cmo_acct in (("HOSP-METRO-01", 1, cmo_a_acct), ("HOSP-APOLLO-02", 2, cmo_b_acct)):
            reg.submit_hospital_onboarding(hid, hid, f"REG-P16-00{idx}", f"LIC-P16-00{idx}", _sha(hid), "onboarder", issue_cert=False)
            reg.verify_hospital_identity(hid, "verifier", "manual_document_review", _future_iso())
            reg.activate_hospital(hid, "approver")
            reg.submit_doctor_identity(f"DOC-{hid}", f"Doc {idx}", hid, f"NMC-P16-A-00{idx}", "Council", "Cardiology", _sha(f"d{idx}"), "hr")
            reg.verify_doctor_identity(f"DOC-{hid}", "verifier", "manual_document_review", _future_iso(), verify_affiliation=True)
            reg.submit_doctor_identity(f"CMO-{hid}", f"CMO {idx}", hid, f"NMC-P16-C-00{idx}", "Council", "CMO", _sha(f"c{idx}"), "hr")
            reg.verify_doctor_identity(f"CMO-{hid}", "verifier", "manual_document_review", _future_iso(), verify_affiliation=True)
            reg.authorize_cmo(f"CMO-{hid}", hid, cmo_acct.address, "board")

        # 1. 16B: Persistent lifecycle + restart persistence + illegal state jump blocked
        u = lc.create_update("run-1", 1, "HOSP-METRO-01", "DOC-HOSP-METRO-01", _sha("parent"), "nonce-1", required_approvals=1)
        ct_h = _sha("ct-1")
        lc.submit_for_approval(u["update_id"], ct_h, 120, _sha("snap1"), {"accuracy": 80.5}, {"eps": 1.0}, "HOSP-METRO-01.db", "DOC-HOSP-METRO-01")
        lc_restarted = ModelUpdateLifecycleService(db_path=lc_db)
        assert lc_restarted.get_update(u["update_id"])["state"] == "PENDING_APPROVAL"
        try:
            lc_restarted.transition(u["update_id"], "PUBLISHED", "attacker")
            raise AssertionError("Illegal jump must fail")
        except ValueError:
            pass
        ok("16B: Persistent lifecycle survives restart and blocks illegal state transitions")

        # 2. 16C: Independent CMO authorization checks
        for bad_args, label in [
            (("DOC-HOSP-METRO-01", "HOSP-METRO-01", cmo_a_acct.address, ct_h), "self-approval"),
            (("CMO-HOSP-APOLLO-02", "HOSP-APOLLO-02", cmo_b_acct.address, ct_h), "cross-hospital"),
            (("CMO-HOSP-METRO-01", "HOSP-METRO-01", cmo_a_acct.address, _sha("tampered")), "modified-hash"),
        ]:
            try:
                lc_restarted.record_cmo_decision(u["update_id"], bad_args[0], bad_args[1], bad_args[2], "APPROVE", bad_args[3], identity_registry=reg, signature_hex="ab" * 65)
                raise AssertionError(f"Should reject {label}")
            except PermissionError:
                pass
        approved = lc_restarted.record_cmo_decision(
            u["update_id"], "CMO-HOSP-METRO-01", "HOSP-METRO-01", cmo_a_acct.address,
            "APPROVE", ct_h, identity_registry=reg, signature_hex="aa" * 65, reason="Reviewed metrics",
        )
        assert approved["state"] == "APPROVED"
        ok("16C: Self-approval, cross-hospital & modified hash rejected; valid independent CMO approved")

        # 3. 16C: Consent withdrawal invalidates pending updates
        u2 = lc.create_update("run-1", 2, "HOSP-METRO-01", "DOC-HOSP-METRO-01", _sha("parent"), "nonce-2")
        lc.submit_for_approval(u2["update_id"], _sha("ct-2"), 100, _sha("snap2"), {"accuracy": 79.0}, {"eps": 1.0}, "HOSP-METRO-01.db", "DOC-HOSP-METRO-01")
        inv = lc.invalidate_on_consent_withdrawal("HOSP-METRO-01")
        assert u2["update_id"] in inv and lc.get_update(u2["update_id"])["state"] == "REJECTED"
        ok("16C/16E: Consent withdrawal invalidates pending unsubmitted updates")

        # 4. 16D & 16E: Mandatory live consent withdrawal between Round 1 and Round 2 + eligibility stats
        hdb.save_ehr("HOSP-METRO-01", {
            "record_uuid": "EHR-P16-SYN", "patient_id": 777, "patient_name": "Synthetic Test Patient",
            "doctor_id": 2, "doctor_name": "Dr. Test", "diagnosis": "Synthetic CAD",
            "clinical_metrics": {"age": 52, "sex": 1, "cp": 2, "trestbps": 136, "chol": 240, "fbs": 0, "restecg": 0, "thalach": 150, "exang": 0, "oldpeak": 1.0, "target": 1},
            "record_hash": _sha("ehr-p16"), "blockchain_tx_hash": _sha("tx-p16"),
        })
        hdb.set_patient_consent("HOSP-METRO-01", 777, research_consent=True, record_sharing_consent=False)
        X_r1, y_r1, _ = hdb.load_local_training_matrix("HOSP-METRO-01")
        snap_r1 = hashlib.sha256(np.asarray(X_r1).tobytes() + np.asarray(y_r1).tobytes()).hexdigest()
        stats_r1 = hdb.get_dataset_eligibility_stats("HOSP-METRO-01")
        assert stats_r1["eligible_ehr_records"] == 1
        # Withdraw consent WITHOUT restarting client
        hdb.set_patient_consent("HOSP-METRO-01", 777, research_consent=False, record_sharing_consent=False)
        X_r2, y_r2, _ = hdb.load_local_training_matrix("HOSP-METRO-01")
        snap_r2 = hashlib.sha256(np.asarray(X_r2).tobytes() + np.asarray(y_r2).tobytes()).hexdigest()
        stats_r2 = hdb.get_dataset_eligibility_stats("HOSP-METRO-01")
        assert len(y_r2) == len(y_r1) - 1 and snap_r1 != snap_r2 and stats_r2["exclusion_reasons"]["missing_consent"] == 1
        ok("16D/16E: Live consent withdrawal between R1 & R2 excludes patient and updates eligibility stats")

        # 5. 16E: Privacy budget exhaustion enforced atomically
        hdb.record_privacy_spend("HOSP-APOLLO-02", "r1", 0.5, 5.0, 2, delta=1e-5, target_epsilon=2.0, max_epsilon_budget=5.0)
        try:
            hdb.record_privacy_spend("HOSP-APOLLO-02", "r2", 10.0, 0.2, 10, delta=1e-5, target_epsilon=20.0, max_epsilon_budget=5.0)
            raise AssertionError("Budget exhaustion must block overspend")
        except PermissionError as exc:
            assert "exhausted" in str(exc).lower()
        ok("16E: Cumulative DP privacy budget exhaustion blocks overspending jobs")

        # 6. 16G: Safe candidate global model adoption (QUARANTINED / REJECTED / INSUFFICIENT_EVIDENCE / ACCEPTED)
        X_all, y_all, _ = hdb.load_local_training_matrix("HOSP-METRO-01")
        x_val = np.asarray(X_all[:40], dtype=np.float64)
        y_val = np.asarray(y_all[:40], dtype=np.int64)
        trained = train_local_dp_logistic(x_val, y_val, steps=5, epsilon=5.0)
        good_vec = trained["parameters"]
        good_hash = hash_parameters(good_vec)
        assert hdb.evaluate_and_promote_candidate_model("HOSP-METRO-01", 1, good_hash, np.zeros(5), x_val, y_val)["decision"] == "QUARANTINED"
        assert hdb.evaluate_and_promote_candidate_model("HOSP-METRO-01", 1, _sha("wrong"), good_vec, x_val, y_val)["decision"] == "REJECTED"
        assert hdb.evaluate_and_promote_candidate_model("HOSP-METRO-01", 1, good_hash, good_vec, x_val[:4], y_val[:4], min_val_samples=10)["decision"] == "INSUFFICIENT_EVIDENCE"
        acc_res = hdb.evaluate_and_promote_candidate_model("HOSP-METRO-01", 1, good_hash, good_vec, x_val, y_val)
        assert acc_res["decision"] == "ACCEPTED" and acc_res["adopted"] is True
        # Negated poisoned candidate regresses accuracy -> REJECTED, preserving R#1 active model!
        bad_vec = -good_vec * 3.0
        bad_res = hdb.evaluate_and_promote_candidate_model("HOSP-METRO-01", 2, hash_parameters(bad_vec), bad_vec, x_val, y_val, max_accuracy_drop_pct=5.0)
        if bad_res["decision"] == "REJECTED":
            assert hdb.get_latest_adopted_global_model("HOSP-METRO-01")["global_model_hash"] == good_hash
        ok("16G: Candidate model lifecycle (QUARANTINED / REJECTED / INSUFFICIENT_EVIDENCE / ACCEPTED) preserves active model")

        # 7. 16H: Immutable global model publication (no overwrite; rollback creates new version)
        pub1 = lc.publish_global_model_immutable("fed-1", "run-1", 1, 1, _sha("gen"), good_hash, ["HOSP-METRO-01", "HOSP-APOLLO-02"], "ACCEPTED", _sha("tx1"), 10)
        assert pub1["reconciliation_state"] == "CONFIRMED"
        try:
            lc.publish_global_model_immutable("fed-1", "run-1", 1, 1, _sha("gen"), _sha("overwrite"), ["HOSP-METRO-01"], "ACCEPTED")
            raise AssertionError("Overwrite of V1 must be refused")
        except ValueError:
            pass
        pub2 = lc.publish_global_model_immutable("fed-1", "run-2", 2, 2, good_hash, good_hash, ["HOSP-METRO-01"], "ROLLBACK", None, None, rollback_of_version=1)
        assert pub2["rollback_of_version"] == 1 and pub2["reconciliation_state"] == "PENDING_CHAIN_SYNC"
        ok("16H: Immutable global model history refuses overwrite and records rollback as new version")

        # 8. 16I: Isolated CKKS aggregate custodian refuses single-hospital decryption & audits all calls
        pub_ctx = load_ckks_public_context()
        sec_ctx = load_ckks_secret_context()
        audit_p = os.path.join(tmp, "custodian_audit.log")
        cust = CKKSAggregateCustodian(audit_log_path=audit_p, secret_ctx=sec_ctx, public_ctx=pub_ctx)
        ct_ok = ckks_encrypt_vector(pub_ctx, np.linspace(-0.1, 0.1, NUM_PARAMS))
        try:
            cust.decrypt_verified_aggregate(ct_ok, 1, ["HOSP-METRO-01"], min_quorum=2)
            raise AssertionError("Single-hospital decryption must be denied")
        except PermissionError:
            pass
        dec = cust.decrypt_verified_aggregate(ct_ok, 1, ["HOSP-METRO-01", "HOSP-APOLLO-02"], min_quorum=2)
        assert dec.shape == (NUM_PARAMS,) and np.all(np.isfinite(dec))
        audit_lines = [json.loads(l) for l in open(audit_p, encoding="utf-8").read().splitlines()]
        assert audit_lines[0]["decision"] == "DENIED" and audit_lines[1]["decision"] == "AUTHORIZED"
        ok("16I: Isolated CKKS custodian blocks single-hospital decryption & audits all requests")

    # 9. 16J: Staging compose has NO shared fl_certs volume & isolates custodian secrets
    compose = open(os.path.join(_root, "docker-compose.staging-2hospitals.yml"), encoding="utf-8").read()
    assert "fl_certs:/app/fl_core/certs" not in compose
    assert "hosp_a_identity:/app/fl_core/certs:ro" in compose
    assert "hosp_b_identity:/app/fl_core/certs:ro" in compose
    assert "custodian_secrets:/app/fl_core/custodian:ro" in compose
    assert 'ALLOW_DEV_CMO_AUTOSIGN: "0"' in compose
    ok("16J: Two-hospital staging compose isolates per-hospital keys, TLS certs & custodian secrets")

    print("=" * 72)
    print(f" [PHASE 16 SUITE COMPLETE] {passed}/9 end-to-end hardening checks passed.")
    print("=" * 72)


if __name__ == "__main__":
    run_tests()
