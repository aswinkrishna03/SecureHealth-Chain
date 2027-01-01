"""
Phase 18 Automated Hardening Tests (Isolated — zero live MySQL/Ganache mutations)

Covers:
1. FHIR R4 import clinical safety (subject matching, UCUM units, conversions,
   repeated observations, authoritative local name preservation, idempotency)
2. Transactional EHR outbox (atomic save/update, idempotency replay,
   exponential retry backoff, EXHAUSTED + manual retry, cache invalidation)
3. Batched & TTL-cached blockchain anchor verification (bounded RPC budget)
4. Production runtime infra (redacted JSON logs, p95 metrics, pluggable rate
   limiter backend, real WSGI invocation of backend.wsgi:application)
"""

import io
import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace

os.environ.setdefault("SHC_ENV", "development")
os.environ.setdefault("SECUREHEALTH_ENV", "development")
os.environ.setdefault("DISABLE_OUTBOX_WORKER", "1")
os.environ.setdefault("ENABLE_DEMO_SEED", "0")

_BACKEND = os.path.dirname(os.path.abspath(__file__))
if _BACKEND not in sys.path:
    sys.path.insert(0, _BACKEND)

from services.anchor_outbox import AnchorOutboxWorker
from services.auth_security import LoginRateLimiter
from services.blockchain_ledger import BlockchainLedger
from services.crypto_service import calculate_ehr_hash
from services.fhir_service import LOINC_SYSTEM, UCUM_SYSTEM, parse_fhir_bundle_to_ehr
from services.hospital_db_manager import HospitalDatabaseManager
from services.key_manager import EnvKEKProvider, HospitalKeyManager
from services.runtime_infra import RequestMetrics, emit_json_log


def _make_bundle(
    patient_id="patient-42",
    obs_subject="Patient/patient-42",
    report_subject="Patient/patient-42",
    obs_entries=None,
    patient_name="External Wrong Name",
    bundle_id="bundle-test-1",
):
    if obs_entries is None:
        obs_entries = [
            {
                "fullUrl": "urn:uuid:obs-1",
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-1",
                    "subject": {"reference": obs_subject},
                    "code": {"coding": [{"system": LOINC_SYSTEM, "code": "2345-7"}]},
                    "effectiveDateTime": "2027-01-01T08:00:00Z",
                    "valueQuantity": {"value": 5.5, "system": UCUM_SYSTEM, "code": "mmol/L"},
                },
            },
            {
                "fullUrl": "urn:uuid:obs-2",
                "resource": {
                    "resourceType": "Observation",
                    "id": "obs-2",
                    "subject": {"reference": obs_subject},
                    "code": {"coding": [{"system": LOINC_SYSTEM, "code": "2345-7"}]},
                    "effectiveDateTime": "2027-01-01T12:00:00Z",
                    "valueQuantity": {"value": 118, "system": UCUM_SYSTEM, "code": "mg/dL"},
                },
            },
        ]
    return {
        "resourceType": "Bundle",
        "id": bundle_id,
        "type": "collection",
        "entry": [
            {
                "fullUrl": f"urn:uuid:{patient_id}",
                "resource": {
                    "resourceType": "Patient",
                    "id": patient_id,
                    "name": [{"text": patient_name}],
                },
            },
            {
                "fullUrl": "urn:uuid:rep-1",
                "resource": {
                    "resourceType": "DiagnosticReport",
                    "id": "rep-1",
                    "subject": {"reference": report_subject},
                    "conclusion": "Routine metabolic follow-up",
                    "issued": "2027-01-01T12:05:00Z",
                },
            },
            *obs_entries,
        ],
    }


def _make_hdm(tmp_dir: str) -> HospitalDatabaseManager:
    os.environ["KMS_MASTER_KEK"] = "test-kek-phase18-0123456789abcdef0123456789"
    km = HospitalKeyManager(
        provider=EnvKEKProvider(),
        keystore_dir=os.path.join(tmp_dir, "keystore"),
    )
    return HospitalDatabaseManager(root_dir=os.path.join(tmp_dir, "hospitals"), key_manager=km)


class TestFHIRClinicalSafety(unittest.TestCase):
    def test_valid_bundle_converts_ucum_and_preserves_repeats(self):
        parsed = parse_fhir_bundle_to_ehr(_make_bundle())
        self.assertEqual(parsed["diagnosis"], "Routine metabolic follow-up")
        self.assertEqual(len(parsed["observations"]), 2)
        self.assertAlmostEqual(parsed["observations"][0]["value"], 99.1001, places=3)
        self.assertEqual(parsed["observations"][0]["original_unit"], "mmol/L")
        # Latest timestamped reading (12:00) becomes summary scalar
        self.assertEqual(parsed["clinical_metrics"]["blood_glucose"], 118.0)

    def test_rejects_mixed_patient_subject(self):
        with self.assertRaisesRegex(ValueError, "Subject mismatch"):
            parse_fhir_bundle_to_ehr(_make_bundle(obs_subject="Patient/patient-999"))

    def test_rejects_missing_subject_reference(self):
        with self.assertRaisesRegex(ValueError, "missing required subject.reference"):
            parse_fhir_bundle_to_ehr(_make_bundle(obs_subject=""))

    def test_rejects_multiple_patients(self):
        b = _make_bundle()
        b["entry"].append({"resource": {"resourceType": "Patient", "id": "other-pat"}})
        with self.assertRaisesRegex(ValueError, "multiple Patient"):
            parse_fhir_bundle_to_ehr(b)

    def test_rejects_invalid_or_missing_ucum_units(self):
        bad_unit = _make_bundle(obs_entries=[{
            "resource": {
                "resourceType": "Observation",
                "id": "obs-bad",
                "subject": {"reference": "Patient/patient-42"},
                "code": {"coding": [{"system": LOINC_SYSTEM, "code": "2345-7"}]},
                "valueQuantity": {"value": 100, "system": UCUM_SYSTEM, "code": "kg"},
            }
        }])
        with self.assertRaisesRegex(ValueError, "Incompatible UCUM unit"):
            parse_fhir_bundle_to_ehr(bad_unit)

        missing_unit = _make_bundle(obs_entries=[{
            "resource": {
                "resourceType": "Observation",
                "id": "obs-no-unit",
                "subject": {"reference": "Patient/patient-42"},
                "code": {"coding": [{"system": LOINC_SYSTEM, "code": "8867-4"}]},
                "valueQuantity": {"value": 72},
            }
        }])
        with self.assertRaisesRegex(ValueError, "Missing required UCUM unit"):
            parse_fhir_bundle_to_ehr(missing_unit)

    def test_idempotent_fhir_import_keeps_local_patient_name(self):
        with tempfile.TemporaryDirectory() as td:
            hdm = _make_hdm(td)
            parsed = parse_fhir_bundle_to_ehr(_make_bundle(patient_name="Spoofed External Name"))
            rec = {
                "record_uuid": "EHR-FHIR-1111",
                "patient_id": 42,
                "doctor_id": 7,
                "patient_name": "Authoritative Local Chart Name",
                "doctor_name": "Dr. Local",
                "hospital_id": "HOSP-TEST-01",
                "hospital_name": "Test Hospital",
                "diagnosis": parsed["diagnosis"],
                "clinical_metrics": parsed["clinical_metrics"],
                "record_hash": calculate_ehr_hash(42, "Test Hospital", parsed["diagnosis"], parsed["clinical_metrics"]),
            }
            first, dup1 = hdm.save_ehr_with_fhir_import(
                "HOSP-TEST-01", rec, parsed["bundle_fingerprint"], parsed["bundle_id"],
                parsed["source_patient_name"], parsed["observations"],
            )
            self.assertFalse(dup1)
            self.assertEqual(first["patient_name"], "Authoritative Local Chart Name")

            rec2 = dict(rec, record_uuid="EHR-FHIR-2222")
            second, dup2 = hdm.save_ehr_with_fhir_import(
                "HOSP-TEST-01", rec2, parsed["bundle_fingerprint"], parsed["bundle_id"],
                parsed["source_patient_name"], parsed["observations"],
            )
            self.assertTrue(dup2)
            self.assertEqual(second["record_uuid"], "EHR-FHIR-1111")
            self.assertEqual(len(hdm.list_ehrs("HOSP-TEST-01")), 1)


class TestTransactionalOutbox(unittest.TestCase):
    def test_atomic_save_update_replay_and_retry_worker(self):
        with tempfile.TemporaryDirectory() as td:
            hdm = _make_hdm(td)
            rec = {
                "record_uuid": "EHR-OB-1",
                "patient_id": 10,
                "doctor_id": 2,
                "patient_name": "Alice Test",
                "doctor_name": "Dr. Bob",
                "hospital_id": "HOSP-TEST-01",
                "hospital_name": "Test Hospital",
                "diagnosis": "Initial Screening",
                "clinical_metrics": {"resting_bp": 120},
                "record_hash": calculate_ehr_hash(10, "Test Hospital", "Initial Screening", {"resting_bp": 120}),
            }
            saved, ob, replayed = hdm.save_ehr_with_outbox("HOSP-TEST-01", rec, "DOC-TEST", idempotency_key="idem-create-1")
            self.assertFalse(replayed)
            self.assertEqual(ob["status"], "PENDING")
            self.assertIsNone(saved["blockchain_tx_hash"])

            # Idempotent replay returns exact same record + outbox, no duplicate
            _, ob_dup, replayed2 = hdm.save_ehr_with_outbox(
                "HOSP-TEST-01", dict(rec, record_uuid="EHR-OB-DUP"), "DOC-TEST", idempotency_key="idem-create-1"
            )
            self.assertTrue(replayed2)
            self.assertEqual(ob_dup["id"], ob["id"])
            self.assertEqual(len(hdm.list_ehrs("HOSP-TEST-01")), 1)

            # Fail first attempt (RPC down), verify FAILED + backoff
            calls = {"n": 0}
            class FlakyLedger:
                def register_ehr_record(self, key, h, doctor_id, hospital_id):
                    calls["n"] += 1
                    if calls["n"] == 1:
                        return {"on_chain": False, "consensus": "Simulated RPC outage"}
                    return {"on_chain": True, "tx_hash": "0x" + "ab" * 32, "block_number": 77}

            worker = AnchorOutboxWorker(hdm, FlakyLedger(), base_backoff_seconds=1.0)
            res1 = worker.process_hospital("HOSP-TEST-01", only_outbox_id=ob["id"])
            self.assertEqual(res1[0]["status"], "FAILED")
            self.assertEqual(res1[0]["attempts"], 1)
            self.assertIsNotNone(res1[0]["next_retry_at"])

            # Retry succeeds and updates ehr_records.blockchain_tx_hash
            hdm.reset_outbox_entry_for_retry("HOSP-TEST-01", ob["id"])
            res2 = worker.process_hospital("HOSP-TEST-01", only_outbox_id=ob["id"])
            self.assertEqual(res2[0]["status"], "ANCHORED")
            self.assertEqual(res2[0]["block_number"], 77)
            stored = hdm.get_ehr("HOSP-TEST-01", "EHR-OB-1")
            self.assertEqual(stored["blockchain_tx_hash"], "0x" + "ab" * 32)

            # Atomic update + replay
            h2 = calculate_ehr_hash(10, "Test Hospital", "Updated Screening", {"resting_bp": 115})
            upd, ob2, rep_u = hdm.update_ehr_with_outbox(
                "HOSP-TEST-01", "EHR-OB-1", "Updated Screening", {"resting_bp": 115}, h2,
                None, 2, "Dr. Bob", "DOC-TEST", idempotency_key="idem-upd-1",
            )
            self.assertFalse(rep_u)
            self.assertEqual(upd["version"], 2)
            self.assertEqual(ob2["chain_key"], "EHR-OB-1-V2")
            _, ob2_dup, rep_u2 = hdm.update_ehr_with_outbox(
                "HOSP-TEST-01", "EHR-OB-1", "Updated Screening", {"resting_bp": 115}, h2,
                None, 2, "Dr. Bob", "DOC-TEST", idempotency_key="idem-upd-1",
            )
            self.assertTrue(rep_u2)
            self.assertEqual(ob2_dup["id"], ob2["id"])


class TestBatchedAnchorCache(unittest.TestCase):
    def test_cache_reuses_result_and_caps_rpc_budget(self):
        ledger = BlockchainLedger.__new__(BlockchainLedger)
        ledger.contract_address = "0x" + "11" * 20
        rpc_calls = {"n": 0}

        class FakeEth:
            def get_transaction_receipt(self, tx):
                rpc_calls["n"] += 1
                return {"status": 1, "to": ledger.contract_address}

            def get_transaction(self, tx):
                return {"input": tx}

        class FakeContract:
            def decode_function_input(self, raw_tx):
                idx = int(raw_tx[2:], 16)
                fn = SimpleNamespace(fn_name="registerEHR")
                rec_hash = bytes.fromhex(f"{idx:064x}")
                return fn, {"_recordUUID": f"EHR-{idx}", "_recordHash": rec_hash}

        ledger.w3 = SimpleNamespace(eth=FakeEth())
        ledger.contract = FakeContract()

        records = [
            {
                "record_uuid": f"EHR-{i}",
                "version": 1,
                "record_hash": f"0x{i:064x}",
                "blockchain_tx_hash": f"0x{i:064x}",
                "on_chain": True,
            }
            for i in range(1, 16)
        ]

        first_pass = ledger.confirm_ehr_anchors_batch(records, max_rpc=4)
        self.assertEqual(rpc_calls["n"], 4)
        self.assertEqual(first_pass[:4], [True, True, True, True])
        self.assertEqual(first_pass[4:], [None] * 11)

        # Second call with same budget serves the first 4 from cache & spends RPC on the next 4!
        second_pass = ledger.confirm_ehr_anchors_batch(records, max_rpc=4)
        self.assertEqual(rpc_calls["n"], 8)
        self.assertEqual(second_pass[:8], [True] * 8)
        self.assertEqual(second_pass[8:], [None] * 7)


class TestRuntimeInfraAndWSGI(unittest.TestCase):
    def test_redacted_json_logs(self):
        line = emit_json_log(
            "login_attempt",
            email="u@example.org",
            password="SuperSecretPassword!",
            private_key="0xdeadbeef",
            nested={"authorization": "Bearer abc", "content_base64": "AAAA", "ok": 1},
        )
        parsed = json.loads(line)
        self.assertEqual(parsed["password"], "[REDACTED]")
        self.assertEqual(parsed["private_key"], "[REDACTED]")
        self.assertEqual(parsed["nested"]["authorization"], "[REDACTED]")
        self.assertEqual(parsed["nested"]["content_base64"], "[REDACTED]")
        self.assertEqual(parsed["nested"]["ok"], 1)

    def test_request_metrics_p95(self):
        m = RequestMetrics(max_samples=100)
        for i in range(1, 21):
            m.record(200 if i <= 18 else (404 if i == 19 else 500), float(i * 10))
        snap = m.snapshot()
        self.assertEqual(snap["total_requests"], 20)
        self.assertEqual(snap["status_2xx_3xx"], 18)
        self.assertEqual(snap["status_4xx"], 1)
        self.assertEqual(snap["status_5xx"], 1)
        self.assertGreaterEqual(snap["latency_p95_ms"], 180.0)

    def test_pluggable_redis_rate_limiter(self):
        class FakeRedisStore:
            active = True
            backend_name = "redis"
            def __init__(self):
                self.counts = {}
                self.locks = set()
            def is_locked(self, keys):
                return (any(k in self.locks for k in keys), 60 if any(k in self.locks for k in keys) else 0)
            def record_failure(self, keys, max_attempts, window, lockout):
                for k in keys:
                    self.counts[k] = self.counts.get(k, 0) + 1
                    if self.counts[k] >= max_attempts and not k.startswith("ip:"):
                        self.locks.add(k)
                return (bool(self.locks), lockout if self.locks else 0, 0 if self.locks else 1)
            def record_success(self, keys):
                for k in keys:
                    self.counts.pop(k, None)
                    self.locks.discard(k)

        rl = LoginRateLimiter(max_attempts=2, redis_store=FakeRedisStore())
        self.assertEqual(rl.backend_name, "redis")
        rl.record_failure("1.2.3.4", "a@b.org")
        locked, _ = rl.is_locked("1.2.3.4", "a@b.org")
        self.assertFalse(locked)
        rl.record_failure("1.2.3.4", "a@b.org")
        locked, retry = rl.is_locked("1.2.3.4", "a@b.org")
        self.assertTrue(locked)
        self.assertGreater(retry, 0)
        rl.record_success("1.2.3.4", "a@b.org")
        self.assertFalse(rl.is_locked("1.2.3.4", "a@b.org")[0])

    def test_wsgi_adapter_health_and_metrics_auth(self):
        import wsgi

        captured = {}
        def start_response(status, headers):
            captured["status"] = status
            captured["headers"] = dict(headers)

        env = {
            "REQUEST_METHOD": "GET",
            "PATH_INFO": "/api/health",
            "QUERY_STRING": "",
            "SERVER_NAME": "127.0.0.1",
            "SERVER_PORT": "5000",
            "REMOTE_ADDR": "127.0.0.1",
            "wsgi.input": io.BytesIO(b""),
        }
        body = b"".join(wsgi.application(env, start_response))
        self.assertTrue(captured["status"].startswith("200"))
        self.assertIn("X-Request-ID", captured["headers"])
        data = json.loads(body.decode("utf-8"))
        self.assertEqual(data["status"], "ok")
        self.assertIn(data["rate_limit_backend"], ("memory", "redis"))

        # /api/metrics must reject unauthenticated callers with 401
        captured.clear()
        env["PATH_INFO"] = "/api/metrics"
        list(wsgi.application(env, start_response))
        self.assertTrue(captured["status"].startswith("401"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
