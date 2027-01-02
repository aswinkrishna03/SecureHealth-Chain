"""Lease and reconcile version-specific EHR commitments outside clinical writes."""
from contextlib import closing
import logging
import hashlib
import json
import os
import secrets
import threading
import time

from .clinical_journal import event, transaction, verify_events, WriteConflict
from .crypto_service import calculate_ehr_hash

MAX_ATTEMPTS = 8
LEASE_SECONDS = 120
LOG = logging.getLogger(__name__)


class Review(Exception):
    """A known inconsistency requires human review."""


class LeaseLost(Exception):
    pass


def claim(manager, hid, clock=time.time):
    now = int(clock())
    with transaction(manager, hid) as db:
        row = db.execute("""SELECT * FROM clinical_writes WHERE state IN ('queued','running')
                            AND due<=? ORDER BY due,created,version LIMIT 1""", (now,)).fetchone()
        if not row:
            return None
        job = dict(row)
        job.update(lease=secrets.token_hex(16), attempts=row["attempts"] + 1)
        db.execute("""UPDATE clinical_writes SET lease=?, state='running', due=?, attempts=?
                      WHERE record_uuid=? AND version=?""",
                   (job["lease"], now+LEASE_SECONDS, job["attempts"], job["record_uuid"], job["version"]))
        return job


def require_owner(db, job):
    row = db.execute("""SELECT * FROM clinical_writes WHERE record_uuid=? AND version=?
                        AND state='running' AND lease=?""",
                     (job["record_uuid"], job["version"], job["lease"])).fetchone()
    if not row:
        raise LeaseLost()
    return row


def validate_local(manager, job):
    hid = job["hospital_id"]
    with closing(manager._connect(hid)) as db:
        require_owner(db, job)
        if job["operation"] == "report":
            report = manager.get_report_bytes(hid, job["record_uuid"])
            if (not report or report[0]["hospital_id"] != hid or report[0]["file_hash"] != job["record_hash"]
                    or "0x" + hashlib.sha256(report[1]).hexdigest() != job["record_hash"]):
                raise Review("version_mismatch")
            return
        rows = db.execute("""SELECT v.*,r.patient_id,r.hospital_name,r.hospital_id FROM ehr_versions v
                             JOIN ehr_records r USING(record_uuid)
                             WHERE v.record_uuid=? AND v.version=?""",
                          (job["record_uuid"], job["version"])).fetchall()
        if len(rows) != 1 or rows[0]["hospital_id"] != hid:
            raise Review("missing_version")
        row = rows[0]
        decode = manager.key_manager.decrypt_field
        actual = calculate_ehr_hash(row["patient_id"], row["hospital_name"],
                                    decode(hid, row["diagnosis"], "diagnosis"),
                                    json.loads(decode(hid, row["clinical_metrics_json"], "clinical_metrics")))
        if (job["record_hash"] != actual or row["record_hash"] != actual
                or row["updated_by_doctor_id"] != job["actor_id"]):
            raise Review("version_mismatch")


def submit_or_find(ledger, job, remember):
    """Find an already mined transaction, including a crash before the tx hash was saved."""
    from web3 import Web3
    from web3.exceptions import TransactionNotFound
    if not ledger.check_live_ganache():
        raise ConnectionError()
    chain, contract = ledger.ehr_target()
    if (chain != job["chain_id"] or contract != job["contract"]
            or ledger.contract_address != contract or ledger.w3.eth.chain_id != chain
            or not ledger.w3.eth.get_code(contract)):
        raise Review("deployment_mismatch")
    key = job["record_uuid"] + (f"-V{job['version']}" if job["version"] > 1 else "")
    tx = job["tx"]
    if not tx:
        logs = ledger.w3.eth.get_logs({
            "address": contract, "fromBlock": 0, "toBlock": "latest",
            "topics": [Web3.to_hex(Web3.keccak(text="EHRRegistered(string,bytes32,address,uint256)")),
                       Web3.to_hex(Web3.keccak(text=key))],
        })
        if len(logs) > 1:
            raise Review("ambiguous_event")
        if logs:
            tx = Web3.to_hex(logs[0]["transactionHash"])
        else:
            sender = ledger.deployer_account
            if not sender:
                raise Review("missing_sender")
            call = ledger.contract.functions.registerEHR(key, Web3.to_bytes(hexstr=job["record_hash"]),
                                                         job["doctor_ref"], job["hospital_id"])
            tx = Web3.to_hex(call.transact({"from": sender, "gas": 2000000}))
        remember(tx)
    try:
        receipt = ledger.w3.eth.get_transaction_receipt(tx)
    except TransactionNotFound:
        raise ConnectionError() from None
    if int(receipt.get("status", 0)) != 1:
        raise Review("reverted")
    verified = ledger.confirm_ehr_anchor(dict(job, blockchain_tx_hash=tx))
    if verified is None:
        raise ConnectionError()
    if not verified:
        raise Review("receipt_mismatch")
    return tx


def run_one(manager, hid, ledger, *, clock=time.time, eligible=None):
    job = claim(manager, hid, clock)
    if not job:
        return False
    rid, version = job["record_uuid"], job["version"]

    def remember(tx):
        with transaction(manager, hid) as db:
            require_owner(db, job)
            db.execute("UPDATE clinical_writes SET tx=? WHERE lease=?", (tx, job["lease"]))
            event(db, "submitted", rid, version, 0, tx)

    try:
        if job["hospital_id"] != hid:
            raise Review("site_mismatch")
        validate_local(manager, job)
        if eligible and not eligible(job):
            raise Review("credentials_inactive")
        tx = submit_or_find(ledger, job, remember)
        state, reason = "confirmed", None
    except LeaseLost:
        return False
    except Review as exc:
        state, reason = "review", str(exc)
    except Exception:
        # No raw RPC messages, patient metadata or provider credentials in logs.
        state = "review" if job["attempts"] >= MAX_ATTEMPTS else "queued"
        reason = "retry_limit" if state == "review" else "delivery_unavailable"
    with transaction(manager, hid) as db:
        try:
            require_owner(db, job)
        except LeaseLost:
            return False
        if state == "confirmed" and job["operation"] == "report":
            changed = db.execute("""UPDATE patient_reports SET blockchain_tx_hash=?
                                    WHERE report_uuid=? AND file_hash=?""", (tx, rid, job["record_hash"]))
            if changed.rowcount != 1:
                raise WriteConflict("Report no longer exists.")
        elif state == "confirmed":
            updated = db.execute("""UPDATE ehr_versions SET blockchain_tx_hash=?
                                    WHERE record_uuid=? AND version=? AND record_hash=?""",
                                 (tx, rid, version, job["record_hash"]))
            if updated.rowcount != 1:
                raise WriteConflict("The local version changed.")
            # Late confirmation of version N must never overwrite version N+1.
            db.execute("""UPDATE ehr_records SET blockchain_tx_hash=?
                          WHERE record_uuid=? AND version=? AND record_hash=?""",
                       (tx, rid, version, job["record_hash"]))
        due = int(clock()) + min(1800, 5 * 2 ** min(job["attempts"]-1, 10))
        db.execute("""UPDATE clinical_writes SET state=?,reason=?,due=?,lease=NULL WHERE lease=?""",
                   (state, reason, due, job["lease"]))
        event(db, state, rid, version, 0, reason or tx)
    return True


def queue_info(manager, hid):
    manager.ensure_hospital_db(hid)
    with closing(manager._connect(hid)) as db:
        counts = dict(db.execute("SELECT state, COUNT(*) FROM clinical_writes GROUP BY state"))
        jobs = db.execute("""SELECT record_uuid,version,state,attempts,reason,created,due FROM clinical_writes
                             WHERE state IN ('queued','running','review')
                             ORDER BY state='review' DESC,created,version LIMIT 100""").fetchall()
        return {"counts": counts, "jobs": [dict(r) for r in jobs], "audit_valid": verify_events(db)}


def retry(manager, hid, rid, version, admin, target):
    manager.ensure_hospital_db(hid)
    with transaction(manager, hid) as db:
        row = db.execute("SELECT * FROM clinical_writes WHERE record_uuid=? AND version=?", (rid, version)).fetchone()
        if not verify_events(db):
            raise WriteConflict("Investigate the audit mismatch before retrying.")
        if not row or row["state"] not in ("review", "queued"):
            raise WriteConflict("Only pending or flagged jobs can be retried.")
        if not all(target) or (row["chain_id"] and target != (row["chain_id"], row["contract"])):
            raise WriteConflict("Restore the pinned ledger deployment first.")
        if row["reason"] in ("receipt_mismatch", "ambiguous_event", "version_mismatch", "site_mismatch"):
            raise WriteConflict("Reconcile the underlying discrepancy before proceeding.")
        db.execute("""UPDATE clinical_writes SET state='queued',due=0,attempts=0,reason=NULL,
                      chain_id=?,contract=?,tx=CASE WHEN reason='reverted' THEN NULL ELSE tx END
                      WHERE record_uuid=? AND version=?""", (*target, rid, version))
        event(db, "retry_requested", rid, version, admin, str(target[0]) + "/" + target[1])


def start(manager, ledger, hospitals, eligible):
    """One background loop per portal. Unfinished leases expire across restarts."""
    stop = threading.Event()

    def loop():
        while not stop.wait(3):
            try:
                sites = hospitals()
            except Exception:
                LOG.warning("Hospital directory unavailable. Delivery paused.")
                continue
            for hid in sites:
                if stop.is_set():
                    break
                try:
                    if not os.path.isfile(manager.db_path(hid)):
                        continue
                    # Never create or migrate a dormant historical database while polling.
                    with closing(manager._connect(hid)) as db:
                        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='clinical_writes'").fetchone():
                            continue
                        if not db.execute("""SELECT 1 FROM clinical_writes WHERE state IN ('queued','running')
                                             AND due<=? LIMIT 1""", (int(time.time()),)).fetchone():
                            continue
                    for _ in range(10):
                        if stop.is_set() or not run_one(manager, hid, ledger, eligible=eligible):
                            break
                except Exception:
                    LOG.warning("Hospital journal unavailable. Delivery will resume on the next poll.")
    worker = threading.Thread(target=loop, name="clinical-anchors", daemon=True)
    worker.start()
    return stop, worker
