"""Hospital-local write transactions, deduplication and versioned delivery journal."""
from contextlib import closing, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import re
import time

from .site_scope import ScopeDenied
from .crypto_service import calculate_ehr_hash


SCHEMA = """
CREATE TABLE IF NOT EXISTS clinical_writes(
    record_uuid TEXT NOT NULL, version INTEGER NOT NULL, operation TEXT NOT NULL,
    actor_id INTEGER NOT NULL, request_key TEXT UNIQUE, request_digest TEXT NOT NULL,
    record_hash TEXT NOT NULL, hospital_id TEXT NOT NULL, doctor_ref TEXT NOT NULL,
    chain_id INTEGER, contract TEXT, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
    due INTEGER NOT NULL DEFAULT 0, lease TEXT, tx TEXT, reason TEXT,
    created INTEGER NOT NULL, PRIMARY KEY(record_uuid, version)
);
CREATE INDEX IF NOT EXISTS clinical_due ON clinical_writes(state,due);
CREATE TABLE IF NOT EXISTS clinical_events(
    seq INTEGER PRIMARY KEY, occurred TEXT NOT NULL, event TEXT NOT NULL,
    subject TEXT NOT NULL, version INTEGER NOT NULL, actor INTEGER NOT NULL,
    detail TEXT NOT NULL, previous TEXT NOT NULL, digest TEXT NOT NULL
);
"""


class WriteConflict(Exception):
    pass


class InvalidWrite(Exception):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":"), sort_keys=True,
                                     allow_nan=False).encode()).hexdigest()


def event(conn, action, subject, version, actor, detail):
    previous = conn.execute("SELECT digest FROM clinical_events ORDER BY seq DESC LIMIT 1").fetchone()
    fields = [datetime.now(timezone.utc).isoformat(), action, str(subject), int(version),
              int(actor), str(detail), previous[0] if previous else "0" * 64]
    conn.execute("INSERT INTO clinical_events VALUES(NULL,?,?,?,?,?,?,?,?)", fields + [digest(fields)])


def verify_events(conn):
    prev = "0" * 64
    for i, row in enumerate(conn.execute("SELECT * FROM clinical_events ORDER BY seq"), 1):
        if row[0] != i or row[-2] != prev or row[-1] != digest(list(row)[1:-1]):
            return False
        prev = row[-1]
    return True


def _checkpoint_mac(payload: dict, hmac_key: str) -> str:
    import hmac as _hmac
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return _hmac.new(hmac_key.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def export_checkpoint(manager, hid: str, hmac_key: str = "") -> dict:
    """Exports an external append-only checkpoint (seq + tip digest + optional HMAC) for `clinical_events`."""
    with closing(manager._connect(hid)) as conn:
        if not verify_events(conn):
            raise WriteConflict("Local clinical_events chain failed integrity check; refusing checkpoint export.")
        tip = conn.execute("SELECT seq, occurred, digest FROM clinical_events ORDER BY seq DESC LIMIT 1").fetchone()
    payload = {
        "hospital_id": str(hid),
        "seq": int(tip[0]) if tip else 0,
        "occurred": str(tip[1]) if tip else "",
        "digest": str(tip[2]) if tip else ("0" * 64),
        "exported_at": datetime.now(timezone.utc).isoformat(),
    }
    if hmac_key:
        payload["hmac_sha256"] = _checkpoint_mac(payload, hmac_key)
    return payload


def verify_checkpoint(manager, hid: str, checkpoint: dict, hmac_key: str = "") -> dict:
    """Detects audit-chain tampering, rollback/truncation, or rewritten history against an external checkpoint."""
    if not isinstance(checkpoint, dict) or str(checkpoint.get("hospital_id") or "") != str(hid):
        return {"valid": False, "reason": "Checkpoint hospital_id mismatch or malformed payload."}
    expected_seq = int(checkpoint.get("seq") or 0)
    expected_digest = str(checkpoint.get("digest") or "")

    if hmac_key or checkpoint.get("hmac_sha256"):
        if not hmac_key:
            return {"valid": False, "reason": "Checkpoint is signed; provide HMAC key to verify."}
        import hmac as _hmac
        unsigned = {k: v for k, v in checkpoint.items() if k != "hmac_sha256"}
        actual_mac = _checkpoint_mac(unsigned, hmac_key)
        if not _hmac.compare_digest(str(checkpoint.get("hmac_sha256") or ""), actual_mac):
            return {"valid": False, "reason": "Checkpoint HMAC signature verification failed."}

    with closing(manager._connect(hid)) as conn:
        if not verify_events(conn):
            return {"valid": False, "reason": "Local clinical_events hash chain is corrupted."}
        tip = conn.execute("SELECT seq, digest FROM clinical_events ORDER BY seq DESC LIMIT 1").fetchone()
        current_seq = int(tip[0]) if tip else 0
        if current_seq < expected_seq:
            return {
                "valid": False,
                "reason": f"Audit rollback/truncation detected (current seq {current_seq} < checkpoint seq {expected_seq}).",
            }
        if expected_seq == 0:
            if expected_digest != "0" * 64:
                return {"valid": False, "reason": "Invalid genesis checkpoint digest."}
        else:
            row = conn.execute("SELECT digest FROM clinical_events WHERE seq=?", (expected_seq,)).fetchone()
            if not row or str(row[0]) != expected_digest:
                return {"valid": False, "reason": f"Audit history diverged at seq {expected_seq}."}
        return {
            "valid": True,
            "hospital_id": str(hid),
            "checkpoint_seq": expected_seq,
            "current_seq": current_seq,
            "new_events_since_checkpoint": current_seq - expected_seq,
        }


@contextmanager
def transaction(manager, hid):
    with closing(manager._connect(hid)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        yield conn


def request_identity(hid, actor, operation, body, key):
    if key is not None and (not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9._:-]{8,128}", key)):
        raise InvalidWrite("Use an 8–128 character idempotency key.")
    try:
        return (digest([hid, int(actor), key]) if key else None, digest([operation, body]))
    except (ValueError, OverflowError, RecursionError) as exc:
        raise InvalidWrite("Provide finite JSON values.") from exc


def replay(conn, manager, identity):
    key, fingerprint = identity
    if not key:
        return None
    prior = conn.execute("SELECT * FROM clinical_writes WHERE request_key=?", (key,)).fetchone()
    if not prior:
        return None
    if prior["request_digest"] != fingerprint:
        raise WriteConflict("This key was already used for a different write.")
    row = conn.execute("SELECT * FROM ehr_records WHERE record_uuid=?", (prior["record_uuid"],)).fetchone()
    saved = manager._row_to_ehr(row)
    if saved["version"] != prior["version"]:
        version = conn.execute("SELECT * FROM ehr_versions WHERE record_uuid=? AND version=?",
                               (saved["record_uuid"], prior["version"])).fetchone()
        if not version or version["record_hash"] != prior["record_hash"]:
            raise WriteConflict("Saved record history requires review.")
        decode = manager.key_manager.decrypt_field
        hid = saved["hospital_id"]
        saved.update(version=version["version"], record_hash=version["record_hash"],
                     diagnosis=decode(hid, version["diagnosis"], "diagnosis"),
                     clinical_metrics=json.loads(decode(hid, version["clinical_metrics_json"], "clinical_metrics")),
                     updated_at=version["created_at"], blockchain_tx_hash=version["blockchain_tx_hash"],
                     qr_code_url=None)
    saved.update(on_chain=prior["state"] == "confirmed", anchor_state=prior["state"])
    return saved


def check_consent(conn, pid, doctor, bound):
    """Recheck under the same write lock as the new version to serialize withdrawals."""
    row = conn.execute("SELECT record_sharing_consent FROM patient_consents WHERE patient_id=?", (pid,)).fetchone()
    if (row and row[0] == 1) or (not row and not bound):
        return
    if conn.execute("SELECT 1 FROM ehr_records WHERE patient_id=? AND doctor_id=? LIMIT 1",
                    (pid, doctor)).fetchone():
        return
    if not conn.execute("""SELECT 1 FROM break_glass_events WHERE patient_id=? AND doctor_id=?
                          AND expires_at>? LIMIT 1""", (pid, doctor, datetime.now(timezone.utc).isoformat())).fetchone():
        raise ScopeDenied()


def store(manager, hid, actor, doctor_ref, record, operation, identity, target, note, expected=None):
    """Commit local state first. No network call, file rendering or MySQL write in this transaction."""
    manager.ensure_hospital_db(hid)
    rid = record["record_uuid"]
    if record["hospital_id"] != hid:
        raise ScopeDenied()
    with transaction(manager, hid) as conn:
        check_consent(conn, record["patient_id"], actor["id"], bool(manager.site.hospital))
        prior = replay(conn, manager, identity)
        if prior:
            return prior, True
        url = "/static/qrcodes/" + rid + ".png"
        if operation == "correct":
            saved = manager.update_ehr(hid, rid, record["diagnosis"], record["clinical_metrics"],
                                       record["record_hash"], None, url, actor["id"], actor["name"],
                                       note, expected_version=expected, connection=conn)
            if not saved:
                raise WriteConflict("The chart changed. Reload the current version.")
        else:
            if record["doctor_id"] != actor["id"]:
                raise ScopeDenied()
            record.update(qr_code_url=url, blockchain_tx_hash=None)
            saved = manager.save_ehr(hid, record, note, connection=conn)
        chain, contract = target
        local = operation == "import"
        state = "local" if local else ("queued" if chain and contract else "review")
        reason = "missing_target" if state == "review" else None
        conn.execute("""INSERT INTO clinical_writes
            (record_uuid,version,operation,actor_id,request_key,request_digest,record_hash,
             hospital_id,doctor_ref,chain_id,contract,state,reason,created)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (rid, saved["version"], operation, actor["id"], *identity, saved["record_hash"],
             hid, doctor_ref, chain, contract, state, reason, int(time.time())))
        event(conn, operation, rid, saved["version"], actor["id"], saved["record_hash"])
        saved.update(on_chain=False, anchor_state=state)
        return saved, False


def confirm_receipt(manager, ledger, hid, record):
    """An explicit verification rechecks the exact chain and historical signer reference."""
    with closing(manager._connect(hid)) as db:
        job = db.execute("SELECT * FROM clinical_writes WHERE record_uuid=? AND version=?",
                         (record["record_uuid"], record.get("version", 1))).fetchone()
    if job:
        if (job["state"] != "confirmed" or job["tx"] != record.get("blockchain_tx_hash")
                or job["record_hash"] != record["record_hash"] or job["hospital_id"] != hid):
            return False
        record = dict(record, chain_id=job["chain_id"], contract=job["contract"],
                      doctor_ref=job["doctor_ref"], hospital_id=hid)
    return ledger.confirm_ehr_anchor(record)


def annotate(manager, hid, records):
    """Use one local read per batch. Fresh verification remains a separate explicit action."""
    result = {}
    with closing(manager._connect(hid)) as conn:
        for start in range(0, len(records), 300):
            ids = [r["record_uuid"] for r in records[start:start+300]]
            marks = ",".join("?" for _ in ids)
            for item in conn.execute(f"""SELECT record_uuid,version,record_hash,state,tx FROM clinical_writes
                                         WHERE record_uuid IN ({marks})""", ids):
                result[(item["record_uuid"], item["version"])] = item
    for record in records:
        item = result.get((record["record_uuid"], record.get("version", 1)))
        if item:
            current = calculate_ehr_hash(record["patient_id"], record["hospital_name"], record["diagnosis"],
                                         record["clinical_metrics"])
            match = current == item["record_hash"] == record.get("record_hash") and (
                item["state"] != "confirmed" or item["tx"] == record.get("blockchain_tx_hash"))
            record["anchor_state"] = item["state"] if match else "review"
            record["on_chain"] = bool(match and item["state"] == "confirmed" and item["tx"])
    return records
