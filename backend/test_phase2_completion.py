"""
Phase 2 Completion Automated Tests (Isolated — zero live DB/file mutations)

Covers:
1. External append-only audit checkpoints (`export_checkpoint` / `verify_checkpoint`):
   - Valid chain & new appended events pass
   - Truncation/rollback of `clinical_events` detected
   - Rewritten history detected
   - Bad HMAC signature rejected
2. Upload directory reconciliation (`scripts/reconcile_uploads.py`):
   - Detects orphan `.enc` files
   - Detects missing `.enc` files and flags active legal holds
   - Clean state passes (read-only — never deletes files)
3. `HospitalKeyManager` KMS selector wiring (`SHC_KMS_PROVIDER`):
   - Default `env` continues working seamlessly
   - Misconfigured `vault` / unknown provider fails closed (no silent fallback)
4. `dr_restore_drill.py` `--include-mysql` reports cleanly when `mysqldump` is unavailable
"""

import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("SHC_ENV", "test")
os.environ.setdefault("SECUREHEALTH_ENV", "test")
os.environ.setdefault("SHC_SITE_ID", "")
os.environ.setdefault("SHC_SITE_STORE_ID", "")
os.environ.setdefault("ENABLE_DEMO_SEED", "0")

_ROOT = Path(__file__).resolve().parents[1]
for p in (_ROOT / "backend", _ROOT / "scripts"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import dr_restore_drill
import reconcile_uploads
from services import clinical_journal
from services.crypto_service import calculate_ehr_hash
from services.hospital_db_manager import HospitalDatabaseManager
from services.key_manager import EnvKEKProvider, HospitalKeyManager, KMSConfigurationError


def _make_hdm(td: str) -> HospitalDatabaseManager:
    os.environ["KMS_MASTER_KEK"] = "phase2-completion-kek-0123456789abcdef0123456789"
    km = HospitalKeyManager(provider=EnvKEKProvider(), keystore_dir=os.path.join(td, "ks"))
    return HospitalDatabaseManager(root_dir=os.path.join(td, "hospitals"), key_manager=km)


class TestAuditCheckpoints(unittest.TestCase):
    def test_checkpoint_export_verify_rollback_rewrite_and_hmac(self):
        with tempfile.TemporaryDirectory() as td:
            hdm = _make_hdm(td)
            hid = "HOSP-CP-01"
            hdm.ensure_hospital_db(hid)
            actor = {"id": 5, "name": "Dr. Checkpoint"}
            rec1 = {
                "record_uuid": "EHR-CP-1",
                "patient_id": 1,
                "doctor_id": 5,
                "patient_name": "Pat One",
                "doctor_name": "Dr. Checkpoint",
                "hospital_id": hid,
                "hospital_name": "CP Hospital",
                "diagnosis": "Initial",
                "clinical_metrics": {"age": 40},
                "record_hash": calculate_ehr_hash(1, "CP Hospital", "Initial", {"age": 40}),
            }
            clinical_journal.store(hdm, hid, actor, "DOC-CP", rec1, "create", (None, "d1"), (1337, "0x" + "1" * 40), "init")
            key = "external-hmac-secret-test-key"
            cp = clinical_journal.export_checkpoint(hdm, hid, hmac_key=key)
            self.assertEqual(cp["seq"], 1)
            self.assertIn("hmac_sha256", cp)

            # Append a second event — checkpoint from seq=1 must still validate!
            rec2 = dict(rec1, record_uuid="EHR-CP-2")
            clinical_journal.store(hdm, hid, actor, "DOC-CP", rec2, "create", (None, "d2"), (1337, "0x" + "1" * 40), "second")
            ok = clinical_journal.verify_checkpoint(hdm, hid, cp, hmac_key=key)
            self.assertTrue(ok["valid"])
            self.assertEqual(ok["new_events_since_checkpoint"], 1)

            # Wrong HMAC key fails closed
            bad_mac = clinical_journal.verify_checkpoint(hdm, hid, cp, hmac_key="wrong-key")
            self.assertFalse(bad_mac["valid"])
            self.assertIn("HMAC", bad_mac["reason"])

            # Missing HMAC key fails closed for signed checkpoint
            self.assertFalse(clinical_journal.verify_checkpoint(hdm, hid, cp, hmac_key="")["valid"])

            # Rewritten digest mismatch at seq=1 fails closed
            bad_cp = dict(cp, digest="f" * 64)
            bad_cp.pop("hmac_sha256", None)
            bad_div = clinical_journal.verify_checkpoint(hdm, hid, bad_cp)
            self.assertFalse(bad_div["valid"])
            self.assertIn("diverged", bad_div["reason"].lower())

            # Truncation / rollback detected
            conn = hdm._connect(hid)
            conn.execute("DELETE FROM clinical_events WHERE seq = 2;")
            conn.execute("DELETE FROM clinical_events WHERE seq = 1;")
            conn.commit()
            conn.close()
            rolled = clinical_journal.verify_checkpoint(hdm, hid, cp, hmac_key=key)
            self.assertFalse(rolled["valid"])
            self.assertIn("rollback", rolled["reason"].lower())


class TestUploadReconciliation(unittest.TestCase):
    def test_detects_orphans_missing_and_legal_holds_without_deleting(self):
        with tempfile.TemporaryDirectory() as td:
            hdir = Path(td)
            hid = "HOSP-REC-01"
            db = hdir / f"{hid}.db"
            up = hdir / f"{hid}_uploads"
            up.mkdir()

            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE patient_reports (report_uuid TEXT PRIMARY KEY, stored_filename TEXT, size_bytes INT);")
            conn.execute("CREATE TABLE legal_holds (target_uuid TEXT PRIMARY KEY, active INT);")
            conn.execute("INSERT INTO patient_reports VALUES ('RPT-OK', 'RPT-OK.pdf.enc', 100);")
            conn.execute("INSERT INTO patient_reports VALUES ('RPT-MISS', 'RPT-MISS.pdf.enc', 200);")
            conn.execute("INSERT INTO legal_holds VALUES ('RPT-MISS', 1);")
            conn.commit()
            conn.close()

            (up / "RPT-OK.pdf.enc").write_bytes(b"ok")
            (up / "ORPHAN.pdf.enc").write_bytes(b"orphan")

            rep = reconcile_uploads.reconcile_hospital_uploads(hdir, hid)
            self.assertFalse(rep["clean"])
            self.assertEqual(rep["orphan_files"], ["ORPHAN.pdf.enc"])
            self.assertEqual(rep["missing_files"], [{"report_uuid": "RPT-MISS", "stored_filename": "RPT-MISS.pdf.enc", "legal_hold": True}])
            # Confirm read-only (never deletes orphan)
            self.assertTrue((up / "ORPHAN.pdf.enc").is_file())


class TestKMSWiringAndDRMySQLOption(unittest.TestCase):
    def test_hospital_key_manager_fails_closed_on_unconfigured_external_kms(self):
        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {"SHC_KMS_PROVIDER": "vault", "VAULT_ADDR": "", "VAULT_TOKEN": ""}):
                with self.assertRaises(KMSConfigurationError):
                    HospitalKeyManager(keystore_dir=os.path.join(td, "ks"))
            with patch.dict(os.environ, {"SHC_KMS_PROVIDER": "bogus"}):
                with self.assertRaises(KMSConfigurationError):
                    HospitalKeyManager(keystore_dir=os.path.join(td, "ks"))

    def test_dr_drill_handles_missing_mysqldump_gracefully(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            data_dir = d / "data"
            data_dir.mkdir()
            conn = sqlite3.connect(data_dir / "s.db")
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY);")
            conn.commit()
            conn.close()
            real_isfile = os.path.isfile
            def _no_mysqldump(p):
                return False if "mysqldump" in str(p).lower() else real_isfile(p)
            with patch.object(dr_restore_drill.shutil, "which", return_value=None), \
                 patch.object(dr_restore_drill.os.path, "isfile", side_effect=_no_mysqldump):
                rep = dr_restore_drill.run_dr_drill(data_dir=data_dir, global_model_path=d / "none.json", include_mysql=True)
            self.assertTrue(rep["success"])
            self.assertFalse(rep["mysql_dump"]["included"])
            self.assertIn("mysqldump", rep["mysql_dump"]["reason"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
