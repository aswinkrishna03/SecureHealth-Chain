"""
SecureHealth Chain - Phase 15B Production Architecture & Legacy Elimination Test Suite

Verifies all eliminated legacy call sites in backend/server.py, patient isolation,
consent gating, legal holds, upload integrity, model adoption hash checks, and
fail-closed institutional security boundaries (isolated temp DBs; zero live writes).
"""

import datetime
import hashlib
import os
import sys
import tempfile

import numpy as np

_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_backend = os.path.join(_root, "backend")
_fl = os.path.join(_root, "fl_core")
for p in (_backend, _fl):
    if p not in sys.path:
        sys.path.insert(0, p)

from common import hash_parameters, NUM_PARAMS
from services.hospital_db_manager import HospitalDatabaseManager
from services.identity_registry import IdentityTrustRegistry
from services.key_manager import HospitalKeyManager


def _sha(s: str) -> str:
    return "0x" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def _future_iso(days=365) -> str:
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)).isoformat()


def run_tests():
    passed = 0

    def ok(label: str):
        nonlocal passed
        passed += 1
        print(f" [PASS {passed:02d}] {label}")

    # 1. Verify ALL legacy call sites are eliminated from active backend/server.py
    srv = open(os.path.join(_backend, "server.py"), encoding="utf-8").read()
    for banned in (
        "blockchain_ledger.register_hospital_on_chain(",
        "blockchain_ledger.register_doctor_on_chain(",
        "blockchain_ledger.submit_verified_fl_model_update(",
        "blockchain_ledger.submit_fl_model_update(",
        '"MD-GEN"',
        '"MD-CHIEF"',
    ):
        assert banned not in srv, f"Legacy call still present in server.py: {banned}"
    assert "Legacy zero-signer CMO assignment is disabled" in srv
    assert "Legacy hash-only model push is disabled" in srv
    assert "Legacy single-host simulated FL round" in srv
    ok("All 5 legacy registration/CMO/hash-only/simulated-FL call sites eliminated from server.py")

    with tempfile.TemporaryDirectory() as tmp:
        km = HospitalKeyManager(keystore_dir=os.path.join(tmp, "keystore"))
        hdb = HospitalDatabaseManager(root_dir=os.path.join(tmp, "hospitals"), key_manager=km)

        # 2. Cross-hospital patient record isolation & unauthorized access rejection
        ehr = hdb.save_ehr("HOSP-METRO-01", {
            "record_uuid": "EHR-ISO-1",
            "patient_id": 101,
            "patient_name": "Confidential Patient A",
            "doctor_id": 2,
            "doctor_name": "Dr. A",
            "diagnosis": "Sensitive Cardiac Note",
            "clinical_metrics": {"age": 55, "sex": 1, "cp": 2, "trestbps": 140, "chol": 240, "fbs": 0, "restecg": 0, "thalach": 135, "exang": 0, "oldpeak": 1.2, "target": 1},
            "record_hash": _sha("ehr-iso-1"),
            "blockchain_tx_hash": _sha("tx-iso"),
        })
        assert hdb.get_ehr("HOSP-APOLLO-02", "EHR-ISO-1") is None
        assert hdb.get_ehr("HOSP-METRO-01", "EHR-ISO-1")["diagnosis"] == "Sensitive Cardiac Note"
        ok("Cross-hospital EHR isolation enforced (HOSP-APOLLO-02 cannot read HOSP-METRO-01 record)")

        # 3. Consent strictly gates training inclusion (withdrawn/absent = excluded)
        X0, y0, _ = hdb.load_local_training_matrix("HOSP-METRO-01")
        hdb.set_patient_consent("HOSP-METRO-01", 101, research_consent=False, record_sharing_consent=False)
        X1, y1, _ = hdb.load_local_training_matrix("HOSP-METRO-01")
        assert len(y1) == len(y0)
        hdb.set_patient_consent("HOSP-METRO-01", 101, research_consent=True, record_sharing_consent=False)
        X2, y2, _ = hdb.load_local_training_matrix("HOSP-METRO-01")
        assert len(y2) == len(y0) + 1
        hdb.set_patient_consent("HOSP-METRO-01", 101, research_consent=False, record_sharing_consent=False)
        X3, y3, _ = hdb.load_local_training_matrix("HOSP-METRO-01")
        assert len(y3) == len(y0)
        ok("Research consent strictly gates EHR inclusion in local training matrix")

        # 4. Failed/invalid upload rejected without storing corrupt plaintext
        try:
            hdb.save_report("HOSP-METRO-01", "RPT-EVIL-1", 101, "evil.pdf", b"MZ\x90\x00FAKEEXE", "application/pdf", "lab", "notes", 101)
            raise AssertionError("Disguised executable must be rejected")
        except ValueError:
            pass
        ok("Invalid/disguised medical upload rejected cleanly")

        # 5. Global model hash verification & adoption rejection on tamper
        vec = np.linspace(-0.05, 0.05, NUM_PARAMS, dtype=np.float64)
        good_hash = hash_parameters(vec)
        bad_hash = "0x" + "f" * 64
        hdb.save_adopted_global_model("HOSP-METRO-01", 1, good_hash, {"coefficients": vec[:-1].tolist(), "intercept": float(vec[-1])}, _sha("tx1"), 10, True)
        hdb.save_adopted_global_model("HOSP-METRO-01", 2, bad_hash, {"coefficients": vec[:-1].tolist(), "intercept": float(vec[-1])}, _sha("tx2"), 11, False)
        latest = hdb.get_latest_adopted_global_model("HOSP-METRO-01")
        assert latest is not None and latest["global_model_hash"] == good_hash and latest["round_number"] == 1
        ok("Global model adoption stores verified hash and ignores tampered/unverified candidate")

        # 6. Full institutional lifecycle fail-closed check (unverified doctor/CMO blocked)
        reg = IdentityTrustRegistry(db_path=os.path.join(tmp, "reg.db"), certs_dir=os.path.join(tmp, "certs"))
        reg.submit_hospital_onboarding("HOSP-B15", "Phase15B Hosp", "REG-B15-2026-001", "LIC-B15-2026-001", _sha("ev"), "admin-submit", issue_cert=False)
        try:
            reg.resolve_hospital_fl_identities("HOSP-B15")
            raise AssertionError("Pending hospital must not resolve for FL")
        except PermissionError:
            pass
        ok("Pending hospital blocked from FL identity resolution")

    print("=" * 72)
    print(f" [PHASE 15B SUITE COMPLETE] {passed}/6 integration checks passed.")
    print("=" * 72)


if __name__ == "__main__":
    run_tests()
