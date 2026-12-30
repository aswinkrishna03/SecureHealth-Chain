"""
Automated Verification Suite: Dynamic Hospital Trust, Update Manifests,
Model Quality, Hospital Candidate Acceptance & Multi-Party Clinical Governance.

Covers ALL 15 required scenarios using real SQLite persistence, real ECDSA keys,
real SHA-256 hash-chained audit logs, and real holdout evaluation (zero fakes/mocks).

Run:
    python backend/test_phase11_governance.py
"""

import datetime
import hashlib
import os
import sys
import tempfile

import numpy as np
from eth_account import Account

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (ROOT, os.path.join(ROOT, "backend"), os.path.join(ROOT, "fl_core")):
    if p not in sys.path:
        sys.path.insert(0, p)

import common
from services.governance_service import GovernanceService, sign_manifest


def _make_manifest(hid, doc_id, update_id, rnd, base_ver, base_hash, ct_hash, schema, nonce, ttl_sec=300):
    now = datetime.datetime.now(datetime.timezone.utc)
    return {
        "hospital_id": hid,
        "doctor_id": doc_id,
        "update_id": update_id,
        "round_id": rnd,
        "base_model_version": base_ver,
        "base_model_hash": base_hash,
        "ciphertext_hash": ct_hash,
        "model_schema_version": schema,
        "challenge_nonce": nonce,
        "created_at": now.isoformat(),
        "expires_at": (now + datetime.timedelta(seconds=ttl_sec)).isoformat(),
        "approvals": [],
    }


def run():
    print("=" * 76)
    print(" [*] RUNNING DYNAMIC TRUST, MANIFEST & MULTI-PARTY GOVERNANCE TEST SUITE")
    print("=" * 76)

    with tempfile.TemporaryDirectory() as td:
        gov = GovernanceService(db_path=os.path.join(td, "gov.db"))
        base_hash = "0x" + "1" * 64
        schema = "13f-logreg-v1"

        # 1. More than four hospitals (6 dynamic hospitals!)
        hosp_keys = {}
        for i in range(1, 7):
            hid = f"HOSP-DYN-0{i}"
            node = Account.create()
            cmo = Account.create()
            rev = Account.create()
            hosp_keys[hid] = {"node": node, "cmo": cmo, "rev": rev}
            gov.register_hospital(hid, f"Dynamic Hospital {i}", node.address, cmo.address, activate=(i <= 5))
            gov.register_reviewer(hid, f"{hid}-REV1", "REVIEWER", rev.address)
        assert len(gov.list_hospitals()) == 6
        assert len(gov.list_hospitals(status="ACTIVE")) == 5
        assert len(gov.list_hospitals(status="ONBOARDING")) == 1
        print(" [PASS] 1. Registered 6 dynamic hospitals (no 4-hospital cap); 5 ACTIVE, 1 ONBOARDING.")

        # 2. Configurable quorum policy
        pol = gov.set_quorum_policy(min_participants=3, min_ratio=0.6, max_participants=10, required_approvals_per_update=2)
        assert pol["min_participants"] == 3 and pol["required_approvals_per_update"] == 2
        assert gov.check_quorum(["HOSP-DYN-01", "HOSP-DYN-02"])["quorum_met"] is False
        assert gov.check_quorum(["HOSP-DYN-01", "HOSP-DYN-02", "HOSP-DYN-03"])["quorum_met"] is True
        print(" [PASS] 2. Configurable quorum policy enforced (3/5 active = 60%).")

        # Prepare valid ciphertext bytes
        ct_bytes = b"CKKS_HEADER_" + os.urandom(200)
        ct_hash = "0x" + hashlib.sha256(ct_bytes).hexdigest()
        hk = hosp_keys["HOSP-DYN-01"]

        def build_signed(hid="HOSP-DYN-01", doc_id="DOC-A", upd_id="UPD-1", rnd=1, base_ver=0, bh=base_hash, ch=ct_hash, sc=schema, nonce="n1", ttl=300, signers=None):
            m = _make_manifest(hid, doc_id, upd_id, rnd, base_ver, bh, ch, sc, nonce, ttl)
            if signers is None:
                signers = [(f"{hid}-CMO", hk["cmo"].key.hex()), (f"{hid}-REV1", hk["rev"].key.hex())]
            m["approvals"] = [{"doctor_id": aid, "signature": sign_manifest(pk, m)} for aid, pk in signers]
            return m

        # 3. Unknown hospital rejected
        r = gov.validate_and_record_update_manifest(build_signed(hid="HOSP-GHOST"), 1, 0, base_hash, schema, "n1", record_seen=False)
        assert not r["accepted"] and "Unknown hospital" in r["reason"]

        # 4. Inactive (ONBOARDING / SUSPENDED) hospital rejected
        r = gov.validate_and_record_update_manifest(build_signed(hid="HOSP-DYN-06"), 1, 0, base_hash, schema, "n1", record_seen=False)
        assert not r["accepted"] and "not ACTIVE" in r["reason"]
        gov.set_hospital_status("HOSP-DYN-02", "SUSPENDED", "Unusual update spike")
        r = gov.validate_and_record_update_manifest(build_signed(hid="HOSP-DYN-02"), 1, 0, base_hash, schema, "n1", record_seen=False)
        assert not r["accepted"] and "SUSPENDED" in r["reason"]
        # Appeal & reinstate workflow
        gov.submit_appeal("HOSP-DYN-02", "Root cause remediated; audit attached.")
        gov.resolve_appeal("HOSP-DYN-02", True, "Verified by independent review board.")
        assert gov.get_hospital("HOSP-DYN-02")["status"] == "ACTIVE"
        print(" [PASS] 3-4. Unknown, ONBOARDING, and SUSPENDED hospitals rejected; appeal + reinstatement works.")

        # 5. Old/expired update rejected
        r = gov.validate_and_record_update_manifest(build_signed(ttl=-60), 1, 0, base_hash, schema, "n1", record_seen=False)
        assert not r["accepted"] and "expired" in r["reason"].lower()
        print(" [PASS] 5. Expired/stale updates rejected.")

        # 6. Wrong base-model version & wrong nonce rejected
        r = gov.validate_and_record_update_manifest(build_signed(base_ver=99), 1, 0, base_hash, schema, "n1", record_seen=False)
        assert not r["accepted"] and "base model version" in r["reason"].lower()
        r = gov.validate_and_record_update_manifest(build_signed(nonce="old-nonce"), 1, 0, base_hash, schema, "n1", record_seen=False)
        assert not r["accepted"] and "nonce" in r["reason"].lower()
        print(" [PASS] 6. Wrong base-model version and wrong challenge nonce rejected.")

        # 7. Forged CMO approval rejected
        forged_pk = Account.create().key.hex()
        r = gov.validate_and_record_update_manifest(build_signed(signers=[("HOSP-DYN-01-CMO", forged_pk), ("HOSP-DYN-01-REV1", hk["rev"].key.hex())]), 1, 0, base_hash, schema, "n1", record_seen=False)
        assert not r["accepted"] and "forged" in r["reason"].lower()
        print(" [PASS] 7. Forged CMO approval signature rejected.")

        # 8. CMO self-approval rejected
        r = gov.validate_and_record_update_manifest(build_signed(doc_id="HOSP-DYN-01-CMO"), 1, 0, base_hash, schema, "n1", record_seen=False)
        assert not r["accepted"] and "Self-approval" in r["reason"]
        print(" [PASS] 8. CMO self-approval rejected.")

        # 9. Duplicate signers rejected
        r = gov.validate_and_record_update_manifest(build_signed(signers=[("HOSP-DYN-01-CMO", hk["cmo"].key.hex()), ("HOSP-DYN-01-CMO", hk["cmo"].key.hex())]), 1, 0, base_hash, schema, "n1", record_seen=False)
        assert not r["accepted"] and "Duplicate" in r["reason"]
        print(" [PASS] 9. Duplicate signers rejected.")

        # 10. Malformed/anomalous ciphertext rejected
        r = gov.validate_and_record_update_manifest(build_signed(), 1, 0, base_hash, schema, "n1", ciphertext_bytes=b"tiny", record_seen=False)
        assert not r["accepted"] and "size" in r["reason"].lower()
        r = gov.validate_and_record_update_manifest(build_signed(), 1, 0, base_hash, schema, "n1", ciphertext_bytes=b"X" * 212, record_seen=False)
        assert not r["accepted"] and "mismatch" in r["reason"].lower()
        print(" [PASS] 10. Malformed/tampered ciphertexts rejected without decrypting.")

        # 11. Valid update accepted, replay rejected!
        ok_m = build_signed(upd_id="UPD-VALID-1")
        r = gov.validate_and_record_update_manifest(ok_m, 1, 0, base_hash, schema, "n1", ciphertext_bytes=ct_bytes)
        assert r["accepted"] is True
        r_rep = gov.validate_and_record_update_manifest(ok_m, 1, 0, base_hash, schema, "n1", ciphertext_bytes=ct_bytes)
        assert not r_rep["accepted"] and "Replayed" in r_rep["reason"]
        print(" [PASS] 11. Valid multi-signed update accepted; replay rejected.")

        # 12. Key revocation & rotation
        new_node = Account.create().address
        rotated = gov.revoke_and_rotate_hospital_key("HOSP-DYN-03", new_node, "Scheduled rotation")
        assert rotated["key_version"] == 2 and rotated["node_address"] == new_node
        print(" [PASS] 12. Key revocation and rotation recorded.")

        # 13. Hospital candidate global-model acceptance/rejection + rollback
        rng = np.random.default_rng(42)
        x = rng.normal(0, 1, size=(100, common.NUM_FEATURES))
        x[:, 1] = rng.integers(0, 2, size=100).astype(float)
        good_w = np.zeros(common.NUM_PARAMS); good_w[0] = 2.0
        probs = 1.0 / (1.0 + np.exp(-x @ good_w[:-1]))
        y = (probs >= 0.5).astype(int)

        good_cand = {"round": 2, "coefficients": good_w[:-1].tolist(), "intercept": float(good_w[-1]), "global_model_hash": common.hash_parameters(good_w)}
        d_ok = gov.evaluate_candidate_global_model("HOSP-DYN-01", good_cand, x, y, current_accuracy=85.0)
        assert d_ok["decision"] == "ACCEPTED"

        bad_w = -good_w
        bad_cand = {"round": 3, "coefficients": bad_w[:-1].tolist(), "intercept": float(bad_w[-1]), "global_model_hash": common.hash_parameters(bad_w)}
        d_bad = gov.evaluate_candidate_global_model("HOSP-DYN-01", bad_cand, x, y, current_accuracy=95.0)
        assert d_bad["decision"] == "REJECTED"

        nan_cand = {"round": 4, "coefficients": [float("nan")] * 13, "intercept": 0.0, "global_model_hash": "0x0"}
        assert gov.evaluate_candidate_global_model("HOSP-DYN-01", nan_cand, x, y)["decision"] == "REJECTED"

        # Verified archive + rollback
        arch_dir = os.path.join(td, "arch")
        target = os.path.join(td, "active.json")
        common.archive_global_model(good_cand, archive_dir=arch_dir)
        rb = common.rollback_global_model(2, archive_dir=arch_dir, target_path=target)
        assert rb["verified"] is True and rb["round"] == 2
        print(" [PASS] 13. Good candidate ACCEPTED; poor/NaN candidates REJECTED; verified rollback works.")

        # 14. Independent clinical label review + separation of duties + data quality audit
        try:
            gov.submit_clinical_label_review("HOSP-DYN-01", "EHR-1", "DOC-A", "DOC-A", "CONFIRMED")
            raise AssertionError("Self-review must be rejected!")
        except ValueError:
            pass
        rev_ok = gov.submit_clinical_label_review("HOSP-DYN-01", "EHR-1", "DOC-A", "DOC-B", "CORRECTION_REQUIRED", "Re-check ECG ST segment")
        assert rev_ok["decision"] == "CORRECTION_REQUIRED"
        assert gov.check_separation_of_duties("DOC-A", ["DOC-B", "CMO-1"], "RELEASE-ADMIN") is True
        assert gov.check_separation_of_duties("DOC-A", ["DOC-A", "CMO-1"], "RELEASE-ADMIN") is False
        dq = gov.run_data_quality_audit(x, y)
        assert dq["passed"] is True
        print(" [PASS] 14. Independent label review, separation of duties, and data-quality audit verified.")

        # 15. Hash-chained append-only audit trail integrity
        chain = gov.verify_audit_chain()
        assert chain["valid"] is True and chain["checked"] >= 10
        print(f" [PASS] 15. Hash-chained governance audit trail valid ({chain['checked']} events).")

    print("=" * 76)
    print(" [ALL 15 DYNAMIC TRUST & MULTI-PARTY GOVERNANCE TESTS PASSED!]")
    print("=" * 76)


if __name__ == "__main__":
    run()
