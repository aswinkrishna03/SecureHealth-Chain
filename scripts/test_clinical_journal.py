"""Run transaction, fault and recovery tests in a temporary source tree."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

HID = "TEST-H"
ACTOR = {"id": 17, "name": "Test clinician"}
TARGET = (1337, "0x" + "1" * 40)


def fixture():
    return dict(record_uuid="TEST-RECORD", patient_id=4, doctor_id=17, patient_name="Synthetic",
                doctor_name="Test clinician", hospital_name="Fixture", hospital_id=HID,
                diagnosis="First", clinical_metrics={"age": 40},
                record_hash=calculate_ehr_hash(4, "Fixture", "First", {"age": 40}))


def create(manager, rid="TEST-RECORD", key="request-1", target=TARGET, operation="create"):
    row = dict(fixture(), record_uuid=rid)
    identity = journal.request_identity(HID, ACTOR["id"], operation, {"sample": True}, key)
    return journal.store(manager, HID, ACTOR, "TEST-D", row, operation, identity, target, "initial")


def correct(manager, target=TARGET):
    row = dict(fixture(), diagnosis="Correction", record_hash=calculate_ehr_hash(4, "Fixture", "Correction", {"age": 40}))
    identity = journal.request_identity(HID, ACTOR["id"], "correct", row, "correction-1")
    return journal.store(manager, HID, ACTOR, "TEST-D", row, "correct", identity, target, "reason", 1)


class TransactionTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.manager = HospitalDatabaseManager(root_dir=self.folder.name)
        self.manager.ensure_hospital_db(HID)

    def count(self, table):
        with closing(self.manager._connect(HID)) as db:
            return db.execute("SELECT count(*) FROM " + table).fetchone()[0]

    def test_rollback(self):
        for table in ("ehr_versions", "clinical_writes", "clinical_events"):
            with closing(self.manager._connect(HID)) as db:
                db.execute(f"""CREATE TRIGGER injected BEFORE INSERT ON {table}
                               BEGIN SELECT RAISE(ABORT,'simulated storage failure'); END""")
            with self.assertRaises(sqlite3.Error):
                create(self.manager)
            for name in ("ehr_records", "ehr_versions", "clinical_writes", "clinical_events"):
                self.assertEqual(self.count(name), 0)
            with closing(self.manager._connect(HID)) as db:
                db.execute("DROP TRIGGER injected")
        create(self.manager)
        with patch.object(journal, "event", side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.Error):
                correct(self.manager)
        self.assertEqual(self.manager.list_ehrs(HID)[0]["version"], 1)

    def test_concurrent_and_restart(self):
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda i: create(self.manager, "RID-"+str(i)), range(4)))
        self.assertEqual(sum(not dup for _, dup in results), 1)
        self.assertEqual(len({r["record_uuid"] for r, _ in results}), 1)
        second = HospitalDatabaseManager(root_dir=self.folder.name)
        self.assertTrue(create(second)[1])
        self.assertEqual(self.count("ehr_versions"), 1)

    def test_different_body_same_key(self):
        create(self.manager)
        with self.assertRaises(journal.WriteConflict):
            create(self.manager, operation="import")

    def test_consent_recheck(self):
        self.manager.set_patient_consent(HID, 4, False, False)
        from services.site_scope import ScopeDenied
        with self.assertRaises(ScopeDenied):
            create(self.manager)
        self.assertEqual(self.count("clinical_writes"), 0)

    def test_lease_fence(self):
        create(self.manager)
        job = worker.claim(self.manager, HID, lambda: 10)
        self.assertIsNone(worker.claim(self.manager, HID, lambda: 20))
        new = worker.claim(self.manager, HID, lambda: 10+worker.LEASE_SECONDS)
        with closing(self.manager._connect(HID)) as db:
            with self.assertRaises(worker.LeaseLost):
                worker.require_owner(db, job)
            worker.require_owner(db, new)

    def test_offline_retry_limit(self):
        create(self.manager)
        class Outage:
            def check_live_ganache(self):
                return False
        for attempt in range(worker.MAX_ATTEMPTS):
            now = lambda: attempt*4000
            self.assertTrue(worker.run_one(self.manager, HID, Outage(), clock=now))
            self.assertFalse(worker.run_one(self.manager, HID, Outage(), clock=now))
        info = worker.queue_info(self.manager, HID)
        self.assertEqual(info["jobs"][0]["reason"], "retry_limit")
        self.assertIsNone(self.manager.list_ehrs(HID)[0]["blockchain_tx_hash"])
        with self.assertRaises(journal.WriteConflict):
            worker.retry(self.manager, HID, "TEST-RECORD", 1, 9, (222, TARGET[1]))
        worker.retry(self.manager, HID, "TEST-RECORD", 1, 9, TARGET)
        self.assertEqual(worker.queue_info(self.manager, HID)["counts"], {"queued": 1})

    def test_tampered_version_held(self):
        create(self.manager)
        with closing(self.manager._connect(HID)) as db, db:
            db.execute("UPDATE ehr_versions SET record_hash='wrong'")
        worker.run_one(self.manager, HID, None)
        self.assertEqual(worker.queue_info(self.manager, HID)["jobs"][0]["reason"], "version_mismatch")

    def test_no_promotion_of_fhir_import(self):
        create(self.manager, operation="import")
        self.assertFalse(worker.run_one(self.manager, HID, None))
        self.assertEqual(worker.queue_info(self.manager, HID)["counts"], {"local": 1})

    def test_failed_report_transaction_has_no_anchor_or_file(self):
        with closing(self.manager._connect(HID)) as db:
            db.execute("""CREATE TRIGGER reject_report BEFORE INSERT ON patient_reports
                          BEGIN SELECT RAISE(ABORT,'injected'); END""")
        with self.assertRaises(sqlite3.Error):
            self.manager.save_report(HID, "REPORT-1", 4, "sample.txt", b"Test", "text/plain",
                                     "Other", "", 17, delivery=((None, "test"), "TEST-D", TARGET))
        self.assertEqual(self.count("patient_reports"), 0)
        self.assertEqual(self.count("clinical_writes"), 0)
        self.assertFalse(list(Path(self.manager.uploads_dir(HID)).iterdir()))

    def test_report_deletion_hold_and_inflight(self):
        self.manager.save_report(HID, "REPORT-1", 4, "sample.txt", b"Test", "text/plain",
                                 "Other", "", 17, delivery=((None, "test"), "TEST-D", TARGET))
        patient = dict(id=4, role="patient")
        self.manager.set_legal_hold(HID, "REPORT-1", "report", True, "synthetic", 9)
        with self.assertRaises(PermissionError):
            self.manager.delete_report(HID, "REPORT-1", actor=patient)
        self.manager.set_legal_hold(HID, "REPORT-1", "report", False, "release", 9)
        self.manager.set_patient_consent(HID, 4, False, False)
        with self.assertRaises(PermissionError):
            self.manager.delete_report(HID, "REPORT-1", actor=dict(id=19, role="doctor"))
        self.assertIsNotNone(worker.claim(self.manager, HID, lambda: 10))
        with self.assertRaises(PermissionError):
            self.manager.delete_report(HID, "REPORT-1", actor=patient)
        self.assertEqual(self.manager.get_report_bytes(HID, "REPORT-1")[1], b"Test")
        worker.run_one(self.manager, HID, None, clock=lambda: 500, eligible=lambda _: False)
        self.manager.delete_report(HID, "REPORT-1", actor=patient)
        self.assertIsNone(self.manager.get_report_bytes(HID, "REPORT-1"))
        self.assertEqual(worker.queue_info(self.manager, HID)["counts"], {"deleted": 1})
        with closing(self.manager._connect(HID)) as db:
            self.assertEqual(db.execute("SELECT actor FROM clinical_events WHERE event='report_deleted'").fetchone()[0], 4)

    def test_replay_prior_version_after_correction(self):
        create(self.manager)
        correct(self.manager)
        saved, replayed = create(self.manager, "DIFFERENT-GENERATED-ID")
        self.assertTrue(replayed)
        self.assertEqual((saved["record_uuid"], saved["version"], saved["diagnosis"]), ("TEST-RECORD", 1, "First"))
        self.assertEqual(self.manager.list_ehrs(HID)[0]["diagnosis"], "Correction")
        self.assertEqual(self.count("ehr_versions"), 2)
        self.assertEqual(self.count("clinical_events"), 2)

    def test_missing_target_requires_operator(self):
        create(self.manager, target=(None, None))
        self.assertFalse(worker.run_one(self.manager, HID, None))
        self.assertEqual(worker.queue_info(self.manager, HID)["jobs"][0]["reason"], "missing_target")
        with self.assertRaises(journal.WriteConflict):
            worker.retry(self.manager, HID, "TEST-RECORD", 1, 9, (None, None))
        worker.retry(self.manager, HID, "TEST-RECORD", 1, 9, TARGET)
        job = worker.claim(self.manager, HID)
        self.assertEqual((job["chain_id"], job["contract"]), TARGET)

    def test_content_mismatch_suppresses_confirmation(self):
        create(self.manager)
        with closing(self.manager._connect(HID)) as db, db:
            db.execute("UPDATE clinical_writes SET state='confirmed',tx='synthetic'")
        original = dict(self.manager.list_ehrs(HID)[0], blockchain_tx_hash="synthetic")
        changed = dict(original, diagnosis="Unexpected")
        journal.annotate(self.manager, HID, [original, changed])
        self.assertTrue(original["on_chain"])
        self.assertFalse(changed["on_chain"])
        self.assertEqual(changed["anchor_state"], "review")

    def test_scan_failed_before_delivery(self):
        from services.malware_scanner import ScannerUnavailableError
        with patch.dict(os.environ, {"REQUIRE_CLAMAV":"1", "CLAMAV_HOST":""}):
            with self.assertRaises(ScannerUnavailableError):
                self.manager.save_report(HID, "REPORT-1", 4, "sample.txt", b"Test", "text/plain",
                                         "Other", "", 17, delivery=((None, "test"), "TEST-D", TARGET))
        self.assertEqual(self.count("clinical_writes"), 0)
        self.assertFalse(list(Path(self.manager.uploads_dir(HID)).iterdir()))

    def test_credential_revocation_holds_job(self):
        create(self.manager)
        worker.run_one(self.manager, HID, None, eligible=lambda _: False)
        info = worker.queue_info(self.manager, HID)
        self.assertEqual(info["jobs"][0]["reason"], "credentials_inactive")
        self.assertIsNone(self.manager.list_ehrs(HID)[0]["blockchain_tx_hash"])

    def test_event_mutation_detected(self):
        create(self.manager)
        correct(self.manager)
        self.assertTrue(worker.queue_info(self.manager, HID)["audit_valid"])
        with closing(self.manager._connect(HID)) as db, db:
            db.execute("UPDATE clinical_events SET detail='altered' WHERE seq=1")
        self.assertFalse(worker.queue_info(self.manager, HID)["audit_valid"])
        with self.assertRaises(journal.WriteConflict):
            worker.retry(self.manager, HID, "TEST-RECORD", 1, 9, TARGET)


def sandbox():
    repo = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        for name in ("backend/services", "fl_core"):
            (base / name).mkdir(parents=True)
            for file in (repo / name).glob("*.py"):
                shutil.copy(file, base / name)
        shutil.copy(__file__, base / "check.py")
        env = dict(os.environ, SHC_ENV="test", SECUREHEALTH_ENV="test", SHC_SITE_ID="", SHC_SITE_STORE_ID="",
                   SHC_TEST_COPY=str(base), KMS_MASTER_KEK=secrets.token_hex(32), ENABLE_DEMO_SEED="0",
                   DISABLE_DEMO_SEED="1", MYSQL_PORT="1", GANACHE_URL="http://127.0.0.1:1")
        subprocess.run([sys.executable, "check.py"], cwd=base, env=env, check=True)


if __name__ == "__main__":
    if Path(__file__).name == "check.py" and Path(__file__).parent.resolve() == Path(os.environ["SHC_TEST_COPY"]).resolve():
        sys.path.insert(0, str(Path(__file__).parent / "backend"))
        from services import clinical_journal as journal, anchor_worker as worker
        from services.crypto_service import calculate_ehr_hash
        from services.hospital_db_manager import HospitalDatabaseManager
        unittest.main()
    else:
        sandbox()
