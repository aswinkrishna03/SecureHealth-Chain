"""
Automated Product Platform Verification Suite
Tests:
1. Patient consent persistence & consent-gated inclusion of labeled EHRs in local training
2. Break-glass emergency access (rejects missing/short justification, append-only log, isolation)
3. AES-256-GCM encrypted hospital DB backup & restore (round-trip, wrong key, 1-bit tamper)
4. Extended ML metrics (sensitivity, specificity, Brier calibration, confusion matrix, fairness)
5. Global model archive + SHA-256-verified rollback + corrupted-snapshot refusal

Run:
    python backend/test_product_platform.py
"""

import json
import os
import sqlite3
import sys
import tempfile

import numpy as np

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (ROOT, os.path.join(ROOT, "backend"), os.path.join(ROOT, "fl_core")):
    if p not in sys.path:
        sys.path.insert(0, p)

import common
from services.backup_service import create_encrypted_backup, restore_encrypted_backup
from services.hospital_db_manager import HospitalDatabaseManager


def test_consent_gates_training_ehr_inclusion():
    with tempfile.TemporaryDirectory() as td:
        mgr = HospitalDatabaseManager(root_dir=td)
        base_X, base_y, base_br = mgr.load_local_training_matrix("HOSP-METRO-01")
        # Save a labeled EHR record WITHOUT research consent
        mgr.save_ehr("HOSP-METRO-01", {
            "record_uuid": "EHR-CONSENT-1",
            "patient_id": 99,
            "doctor_id": 2,
            "patient_name": "Test Patient",
            "doctor_name": "Dr. Test",
            "doctor_specialty": "Cardiologist",
            "doctor_license": "MD-TEST",
            "hospital_name": "Metro Health",
            "diagnosis": "Screening",
            "clinical_metrics": {"age": 55, "sex": 1, "cp": 2, "resting_bp": 140, "cholesterol": 230, "heart_rate": 135, "angina": 0, "target": 1},
            "record_hash": "0x" + "1" * 64,
            "blockchain_tx_hash": "0x" + "2" * 64,
            "qr_code_url": "/static/qrcodes/EHR-CONSENT-1.png",
        })
        # Retrying a creation must never replace an existing chart or its history.
        initial = mgr.get_ehr("HOSP-METRO-01", "EHR-CONSENT-1")
        assert initial and initial["diagnosis"] == "Screening"
        try:
            mgr.save_ehr("HOSP-METRO-01", {**initial, "diagnosis": "Duplicate"})
            raise AssertionError("Duplicate record ID was accepted")
        except sqlite3.IntegrityError:
            pass
        assert mgr.get_ehr("HOSP-METRO-01", "EHR-CONSENT-1")["diagnosis"] == "Screening"
        assert len(mgr.get_ehr_versions("HOSP-METRO-01", "EHR-CONSENT-1")) == 1
        _, _, br_no_consent = mgr.load_local_training_matrix("HOSP-METRO-01")
        assert br_no_consent["labeled_ehr_samples"] == base_br["labeled_ehr_samples"], "Unconsented EHR leaked into training!"

        # Grant explicit research consent -> now included
        c = mgr.set_patient_consent("HOSP-METRO-01", 99, research_consent=True, record_sharing_consent=False)
        assert c["research_consent"] is True and c["record_sharing_consent"] is False
        _, _, br_consented = mgr.load_local_training_matrix("HOSP-METRO-01")
        assert br_consented["labeled_ehr_samples"] == base_br["labeled_ehr_samples"] + 1

        # Withdraw consent -> immediately excluded again
        mgr.set_patient_consent("HOSP-METRO-01", 99, research_consent=False, record_sharing_consent=False)
        _, _, br_revoked = mgr.load_local_training_matrix("HOSP-METRO-01")
        assert br_revoked["labeled_ehr_samples"] == base_br["labeled_ehr_samples"]
        print(" [PASS] 1. Patient consent grant/withdraw persists and strictly gates EHR training inclusion.")


def test_break_glass_emergency_access():
    with tempfile.TemporaryDirectory() as td:
        mgr = HospitalDatabaseManager(root_dir=td)
        try:
            mgr.log_break_glass_access("HOSP-METRO-01", "BG-1", 2, "Dr. Sarah", 7, "too short")
            raise AssertionError("Short justification must be rejected!")
        except ValueError:
            pass
        evt = mgr.log_break_glass_access(
            "HOSP-METRO-01", "BG-2", 2, "Dr. Sarah", 7,
            "Unconscious patient admitted to ER with acute chest pain; urgent history review required."
        )
        assert evt["event_uuid"] == "BG-2"
        assert len(mgr.list_break_glass_events("HOSP-METRO-01")) == 1
        assert len(mgr.list_break_glass_events("HOSP-APOLLO-02")) == 0
        print(" [PASS] 2. Break-glass rejects short justifications, logs append-only event, stays hospital-isolated.")


def test_encrypted_backup_and_restore():
    with tempfile.TemporaryDirectory() as td:
        mgr = HospitalDatabaseManager(root_dir=td)
        src_db = mgr.ensure_hospital_db("HOSP-METRO-01")
        bak_file = os.path.join(td, "metro.shbak")
        restored_db = os.path.join(td, "metro.restored.db")
        key = "StrongTestBackupKey-2026!"

        info = create_encrypted_backup(src_db, bak_file, key_secret=key)
        assert info["cipher"] == "AES-256-GCM" and info["encrypted_bytes"] > info["plaintext_bytes"]
        # Backup bytes must NOT be plaintext SQLite
        with open(bak_file, "rb") as f:
            raw_bak = f.read()
        assert b"SQLite format 3" not in raw_bak

        # Wrong key rejected
        try:
            restore_encrypted_backup(bak_file, restored_db, key_secret="WrongBackupKey-2026!")
            raise AssertionError("Wrong key must fail decryption!")
        except ValueError:
            pass

        # Tampered ciphertext rejected
        tampered = os.path.join(td, "tampered.shbak")
        buf = bytearray(raw_bak)
        buf[-5] ^= 0xFF
        with open(tampered, "wb") as f:
            f.write(buf)
        try:
            restore_encrypted_backup(tampered, restored_db, key_secret=key)
            raise AssertionError("Tampered backup must fail GCM verification!")
        except ValueError:
            pass

        # Valid restore succeeds & passes SQLite integrity_check
        out = restore_encrypted_backup(bak_file, restored_db, key_secret=key)
        assert out["verified_integrity"] is True
        con = sqlite3.connect(restored_db)
        try:
            ic = con.execute("PRAGMA integrity_check;").fetchone()[0]
            cnt = con.execute("SELECT COUNT(*) FROM local_training_samples;").fetchone()[0]
        finally:
            con.close()
        assert ic == "ok" and cnt == 303
        print(f" [PASS] 3. AES-256-GCM backup/restore verified (integrity={ic}, rows={cnt}); wrong key & tamper rejected.")


def test_extended_ml_metrics_and_fairness():
    rng = np.random.default_rng(7)
    x = rng.normal(0, 1, size=(120, common.NUM_FEATURES))
    x[:, 1] = rng.integers(0, 2, size=120).astype(float)
    w = np.zeros(common.NUM_PARAMS)
    w[0] = 1.2
    probs = 1.0 / (1.0 + np.exp(-x @ w[:-1]))
    y = (probs >= 0.5).astype(int)
    m = common.evaluate_parameters(x, y, w)
    for k in ("sensitivity", "specificity", "brier_score", "confusion_matrix", "roc_auc", "f1_score"):
        assert k in m, f"Missing metric {k}"
    assert m["sensitivity"] == 100.0 and m["specificity"] == 100.0 and m["brier_score"] < 0.2
    fair = common.compute_subgroup_fairness(x, y, w)
    assert "group_0_female" in fair["subgroups"] and "group_1_male" in fair["subgroups"]
    print(f" [PASS] 4. Extended metrics verified (sens={m['sensitivity']}%, spec={m['specificity']}%, brier={m['brier_score']}, gap={fair['accuracy_parity_gap_pct']}%).")


def test_global_model_archive_and_rollback():
    with tempfile.TemporaryDirectory() as td:
        vec1 = np.linspace(-0.2, 0.2, common.NUM_PARAMS)
        h1 = common.hash_parameters(vec1)
        p1 = {"round": 1, "coefficients": vec1[:-1].tolist(), "intercept": float(vec1[-1]), "global_model_hash": h1, "held_out_accuracy": 76.0}
        vec2 = np.linspace(-0.3, 0.3, common.NUM_PARAMS)
        h2 = common.hash_parameters(vec2)
        p2 = {"round": 2, "coefficients": vec2[:-1].tolist(), "intercept": float(vec2[-1]), "global_model_hash": h2, "held_out_accuracy": 77.5}
        common.archive_global_model(p1, archive_dir=td)
        common.archive_global_model(p2, archive_dir=td)
        listed = common.list_archived_models(archive_dir=td)
        assert len(listed) == 2

        target = os.path.join(td, "active.json")
        rb = common.rollback_global_model(1, archive_dir=td, target_path=target)
        assert rb["verified"] is True and rb["round"] == 1 and rb["global_model_hash"] == h1

        # Tamper round 2 archive -> rollback must refuse
        r2_path = os.path.join(td, "global_round_2.json")
        p2_bad = dict(p2)
        p2_bad["intercept"] = 999.0
        with open(r2_path, "w", encoding="utf-8") as f:
            json.dump(p2_bad, f)
        try:
            common.rollback_global_model(2, archive_dir=td, target_path=target)
            raise AssertionError("Tampered archived model must be rejected!")
        except ValueError:
            pass
        print(" [PASS] 5. Global model archive & SHA-256-verified rollback work; tampered snapshot rejected.")


if __name__ == "__main__":
    print("=" * 72)
    print(" [*] RUNNING PRODUCT PLATFORM & GOVERNANCE TEST SUITE")
    print("=" * 72)
    test_consent_gates_training_ehr_inclusion()
    test_break_glass_emergency_access()
    test_encrypted_backup_and_restore()
    test_extended_ml_metrics_and_fairness()
    test_global_model_archive_and_rollback()
    print("=" * 72)
    print(" [ALL 5 PRODUCT PLATFORM SUITES PASSED!]")
    print("=" * 72)
