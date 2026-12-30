"""
SecureHealth Chain - Phase 16B & 16C Authoritative Persistent Model Update Lifecycle
& Independent CMO Authorization Queue

One persistent SQLite state machine (WAL mode, BEGIN IMMEDIATE transitions) shared by:
- Doctor dashboard / REST API
- CMO approval queue / signing service
- Flower edge client (NEVER holds CMO private key!)
- Central Flower coordinator & blockchain reconciliation

Enforces valid state transitions, immutable update IDs, exact artifact hash binding,
no self-approval, no cross-hospital approval, configurable dual approval for high-risk
updates, expiry enforcement, consent-withdrawal invalidation, and restart persistence.
"""

import datetime
import hashlib
import json
import os
import secrets
import sqlite3
from typing import Any, Dict, List, Optional

LIFECYCLE_DB_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "data", "model_lifecycle.db")
)

VALID_STATES = {
    "CREATED", "TRAINING", "TRAINED", "ENCRYPTED", "PENDING_APPROVAL",
    "APPROVED", "REJECTED", "EXPIRED", "SUBMITTED", "CHAIN_CONFIRMED",
    "VERIFIED", "AGGREGATED", "QUARANTINED", "VALIDATED", "PUBLISHED",
    "ADOPTED", "ROLLED_BACK",
}

VALID_TRANSITIONS = {
    "CREATED": {"TRAINING", "EXPIRED", "REJECTED"},
    "TRAINING": {"TRAINED", "REJECTED", "EXPIRED"},
    "TRAINED": {"ENCRYPTED", "REJECTED", "EXPIRED"},
    "ENCRYPTED": {"PENDING_APPROVAL", "REJECTED", "EXPIRED"},
    "PENDING_APPROVAL": {"APPROVED", "REJECTED", "EXPIRED"},
    "APPROVED": {"SUBMITTED", "REJECTED", "EXPIRED"},
    "REJECTED": set(),
    "EXPIRED": set(),
    "SUBMITTED": {"CHAIN_CONFIRMED", "VERIFIED", "REJECTED", "QUARANTINED"},
    "CHAIN_CONFIRMED": {"VERIFIED", "REJECTED", "QUARANTINED"},
    "VERIFIED": {"AGGREGATED", "QUARANTINED", "REJECTED"},
    "AGGREGATED": {"VALIDATED", "QUARANTINED", "REJECTED"},
    "QUARANTINED": {"ROLLED_BACK", "REJECTED"},
    "VALIDATED": {"PUBLISHED", "QUARANTINED", "REJECTED"},
    "PUBLISHED": {"ADOPTED", "ROLLED_BACK"},
    "ADOPTED": {"ROLLED_BACK"},
    "ROLLED_BACK": set(),
}


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _parse_iso(ts: Optional[str]) -> Optional[datetime.datetime]:
    if not ts:
        return None
    dt = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


class ModelUpdateLifecycleService:
    """Single persistent source of truth for FL model updates and independent CMO approvals."""

    def __init__(self, db_path: str = LIFECYCLE_DB_PATH):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS model_updates (
                    update_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL,
                    round_number INTEGER NOT NULL,
                    hospital_id TEXT NOT NULL,
                    doctor_id TEXT NOT NULL,
                    parent_model_hash TEXT NOT NULL,
                    challenge_nonce TEXT NOT NULL,
                    state TEXT NOT NULL,
                    ciphertext_hash TEXT,
                    sample_count INTEGER,
                    consent_snapshot_hash TEXT,
                    eval_metrics_json TEXT,
                    privacy_summary_json TEXT,
                    dataset_provenance TEXT,
                    artifact_path TEXT,
                    required_approvals INTEGER NOT NULL DEFAULT 1,
                    blockchain_tx_hash TEXT,
                    blockchain_block INTEGER,
                    reconciliation_state TEXT DEFAULT 'NONE',
                    rejection_reason TEXT,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS model_update_approvals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    update_id TEXT NOT NULL,
                    approver_id TEXT NOT NULL,
                    approver_hospital_id TEXT NOT NULL,
                    signer_address TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    signature_hex TEXT,
                    extended_signature_hex TEXT,
                    bound_ciphertext_hash TEXT NOT NULL,
                    reason TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE(update_id, approver_id)
                );
                CREATE TABLE IF NOT EXISTS model_update_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    update_id TEXT NOT NULL,
                    from_state TEXT,
                    to_state TEXT NOT NULL,
                    actor_id TEXT,
                    detail TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS global_model_publications (
                    publication_id TEXT PRIMARY KEY,
                    federation_id TEXT NOT NULL,
                    run_id TEXT NOT NULL,
                    model_version INTEGER NOT NULL UNIQUE,
                    round_number INTEGER NOT NULL,
                    parent_model_hash TEXT NOT NULL,
                    candidate_model_hash TEXT NOT NULL,
                    participant_commitment TEXT NOT NULL,
                    validation_decision TEXT NOT NULL,
                    blockchain_tx_hash TEXT,
                    blockchain_block INTEGER,
                    reconciliation_state TEXT NOT NULL,
                    rollback_of_version INTEGER,
                    published_at TEXT NOT NULL
                );
            """)
            cols = {r[1] for r in conn.execute("PRAGMA table_info(model_updates);").fetchall()}
            if "artifact_path" not in cols:
                conn.execute("ALTER TABLE model_updates ADD COLUMN artifact_path TEXT;")
            conn.commit()
        finally:
            conn.close()

    def _log_event(self, conn: sqlite3.Connection, update_id: str,
                   from_state: Optional[str], to_state: str, actor_id: str, detail: str = "") -> None:
        conn.execute(
            "INSERT INTO model_update_events (update_id, from_state, to_state, actor_id, detail, created_at) VALUES (?, ?, ?, ?, ?, ?);",
            (update_id, from_state, to_state, actor_id, str(detail)[:400], _utc_now().isoformat()),
        )

    def create_update(
        self, run_id: str, round_number: int, hospital_id: str, doctor_id: str,
        parent_model_hash: str, challenge_nonce: str, ttl_seconds: int = 3600,
        required_approvals: int = 1, update_id: Optional[str] = None,
        expires_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        uid = update_id or f"UPD-{secrets.token_hex(10).upper()}"
        hid = str(hospital_id).strip().upper()
        now_dt = _utc_now()
        exp = str(expires_at).strip() if expires_at else (now_dt + datetime.timedelta(seconds=max(60, int(ttl_seconds)))).isoformat()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("""
                INSERT INTO model_updates (
                    update_id, run_id, round_number, hospital_id, doctor_id,
                    parent_model_hash, challenge_nonce, state, required_approvals,
                    expires_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'CREATED', ?, ?, ?, ?);
            """, (uid, run_id, int(round_number), hid, doctor_id, parent_model_hash, challenge_nonce, max(1, int(required_approvals)), exp, now_dt.isoformat(), now_dt.isoformat()))
            self._log_event(conn, uid, None, "CREATED", doctor_id, f"round={round_number} hospital={hid}")
            conn.commit()
        finally:
            conn.close()
        return self.get_update(uid)

    def transition(
        self, update_id: str, new_state: str, actor_id: str,
        detail: str = "", updates: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if new_state not in VALID_STATES:
            raise ValueError(f"Unknown lifecycle state: {new_state}")
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute("SELECT * FROM model_updates WHERE update_id = ?;", (update_id,)).fetchone()
            if not row:
                raise ValueError(f"Unknown update_id: {update_id}")
            cur_state = row["state"]
            if new_state not in VALID_TRANSITIONS.get(cur_state, set()):
                raise ValueError(f"Illegal state transition: {cur_state} -> {new_state} for {update_id}.")
            now = _utc_now().isoformat()
            allowed_fields = {
                "ciphertext_hash", "sample_count", "consent_snapshot_hash",
                "eval_metrics_json", "privacy_summary_json", "dataset_provenance",
                "artifact_path", "blockchain_tx_hash", "blockchain_block",
                "reconciliation_state", "rejection_reason",
            }
            sets = ["state = ?", "updated_at = ?"]
            vals: List[Any] = [new_state, now]
            for k, v in (updates or {}).items():
                if k in allowed_fields:
                    sets.append(f"{k} = ?")
                    vals.append(v)
            vals.append(update_id)
            conn.execute(f"UPDATE model_updates SET {', '.join(sets)} WHERE update_id = ?;", vals)
            self._log_event(conn, update_id, cur_state, new_state, actor_id, detail)
            conn.commit()
        finally:
            conn.close()
        return self.get_update(update_id)

    def submit_for_approval(
        self, update_id: str, ciphertext_hash: str, sample_count: int,
        consent_snapshot_hash: str, eval_metrics: Dict[str, Any],
        privacy_summary: Dict[str, Any], dataset_provenance: str, actor_id: str,
        artifact_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Advances an update cleanly to PENDING_APPROVAL binding exact encrypted artifact metadata."""
        if int(sample_count) <= 0:
            raise ValueError("Authenticated sample_count must be positive.")
        if not str(ciphertext_hash or "").startswith("0x") or len(str(ciphertext_hash)) != 66:
            raise ValueError("Valid 32-byte ciphertext SHA-256 hash required.")
        rec = self.get_update(update_id)
        if not rec:
            raise ValueError(f"Unknown update_id: {update_id}")
        if rec["state"] == "CREATED":
            self.transition(update_id, "TRAINING", actor_id)
            rec = self.get_update(update_id)
        if rec["state"] == "TRAINING":
            self.transition(update_id, "TRAINED", actor_id)
            rec = self.get_update(update_id)
        if rec["state"] == "TRAINED":
            self.transition(update_id, "ENCRYPTED", actor_id, updates={"ciphertext_hash": ciphertext_hash, "artifact_path": artifact_path})
        return self.transition(
            update_id, "PENDING_APPROVAL", actor_id,
            detail=f"hash={ciphertext_hash[:12]}... n={sample_count}",
            updates={
                "ciphertext_hash": ciphertext_hash,
                "sample_count": int(sample_count),
                "consent_snapshot_hash": consent_snapshot_hash,
                "eval_metrics_json": json.dumps(eval_metrics),
                "privacy_summary_json": json.dumps(privacy_summary),
                "dataset_provenance": str(dataset_provenance)[:300],
                "artifact_path": artifact_path,
            },
        )

    def get_approved_bundle(self, update_id: str) -> Optional[Dict[str, Any]]:
        """Returns approved update + its verified CMO signatures for restart-safe Flower continuation."""
        rec = self.get_update(update_id)
        if not rec or rec["state"] != "APPROVED":
            return None
        approvals = [a for a in self.get_approvals(update_id) if a["decision"] == "APPROVE"]
        if len(approvals) < int(rec["required_approvals"]):
            return None
        return {"update": rec, "approvals": approvals}

    def record_cmo_decision(
        self, update_id: str, approver_id: str, approver_hospital_id: str,
        signer_address: str, decision: str, bound_ciphertext_hash: str,
        identity_registry=None, signature_hex: str = "",
        extended_signature_hex: str = "", reason: str = "",
    ) -> Dict[str, Any]:
        """
        Independent CMO / reviewer authorization gate.
        - Rejects doctor self-approval.
        - Rejects cross-hospital approval.
        - Rejects expired, modified, or duplicate approvals.
        - Enforces IdentityTrustRegistry.verify_cmo_authorization_detailed() when provided.
        - Enforces required_approvals count (supports dual approval for high-risk updates).
        """
        dec = str(decision or "").strip().upper()
        if dec not in ("APPROVE", "REJECT"):
            raise ValueError("Decision must be APPROVE or REJECT.")
        rec = self.get_update(update_id)
        if not rec:
            raise ValueError(f"Unknown update_id: {update_id}")
        if rec["state"] != "PENDING_APPROVAL":
            raise ValueError(f"Update is not awaiting approval (state={rec['state']}).")
        exp_dt = _parse_iso(rec["expires_at"])
        if not exp_dt or exp_dt <= _utc_now():
            self.transition(update_id, "EXPIRED", "system", detail="Approval window expired.")
            raise PermissionError("Update approval window has expired.")
        if str(approver_id).strip() == str(rec["doctor_id"]).strip():
            raise PermissionError("Doctor self-approval is strictly prohibited.")
        if str(approver_hospital_id).strip().upper() != str(rec["hospital_id"]).strip().upper():
            raise PermissionError("Cross-hospital approval is strictly prohibited.")
        if str(bound_ciphertext_hash).strip().lower() != str(rec["ciphertext_hash"] or "").strip().lower():
            raise PermissionError("Modified update detected: ciphertext hash does not match pending approval artifact.")

        if dec == "APPROVE" and identity_registry is not None:
            chk = identity_registry.verify_cmo_authorization_detailed(
                approver_id, approver_hospital_id, signer_address
            )
            if not chk.get("authorized"):
                raise PermissionError(f"Unauthorized CMO approver: {chk.get('reason')}")
        if dec == "APPROVE" and not signature_hex:
            raise ValueError("CMO ECDSA signature_hex is required to approve.")

        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("""
                INSERT INTO model_update_approvals (
                    update_id, approver_id, approver_hospital_id, signer_address,
                    decision, signature_hex, extended_signature_hex, bound_ciphertext_hash,
                    reason, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                update_id, approver_id, approver_hospital_id.strip().upper(), signer_address,
                dec, signature_hex, extended_signature_hex, bound_ciphertext_hash,
                str(reason)[:400], now,
            ))
            conn.commit()
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise PermissionError(f"Duplicate approval by '{approver_id}' rejected.") from exc
        finally:
            conn.close()

        if dec == "REJECT":
            return self.transition(update_id, "REJECTED", approver_id, detail=reason, updates={"rejection_reason": reason})

        approvals = self.get_approvals(update_id)
        ok_count = sum(1 for a in approvals if a["decision"] == "APPROVE")
        if ok_count >= int(rec["required_approvals"]):
            return self.transition(update_id, "APPROVED", approver_id, detail=f"approvals={ok_count}/{rec['required_approvals']}")
        return self.get_update(update_id)

    def invalidate_on_consent_withdrawal(self, hospital_id: str, reason: str = "Patient research consent withdrawn") -> List[str]:
        """Invalidates PENDING_APPROVAL/APPROVED updates for a hospital after consent withdrawal."""
        hid = str(hospital_id).strip().upper()
        invalidated = []
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT update_id FROM model_updates WHERE hospital_id = ? AND state IN ('CREATED','TRAINING','TRAINED','ENCRYPTED','PENDING_APPROVAL','APPROVED');",
                (hid,),
            ).fetchall()
            uids = [r["update_id"] for r in rows]
        finally:
            conn.close()
        for uid in uids:
            try:
                self.transition(uid, "REJECTED", "consent-enforcer", detail=reason, updates={"rejection_reason": reason})
                invalidated.append(uid)
            except Exception:
                pass
        return invalidated

    def publish_global_model_immutable(
        self, federation_id: str, run_id: str, model_version: int, round_number: int,
        parent_model_hash: str, candidate_model_hash: str,
        participant_ids: List[str], validation_decision: str,
        blockchain_tx_hash: Optional[str] = None, blockchain_block: Optional[int] = None,
        rollback_of_version: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Records an immutable global model publication (Phase 16H).
        Never overwrites finalized versions; rollbacks create a new version row referencing the prior version.
        """
        if validation_decision not in ("ACCEPTED", "PUBLISHED", "ROLLBACK"):
            raise ValueError(f"Cannot publish global model with validation_decision={validation_decision}")
        pub_id = f"PUB-{federation_id}-V{int(model_version)}"
        part_commit = "0x" + hashlib.sha256(",".join(sorted(set(participant_ids))).encode("utf-8")).hexdigest()
        recon_state = "CONFIRMED" if blockchain_tx_hash else "PENDING_CHAIN_SYNC"
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("""
                INSERT INTO global_model_publications (
                    publication_id, federation_id, run_id, model_version, round_number,
                    parent_model_hash, candidate_model_hash, participant_commitment,
                    validation_decision, blockchain_tx_hash, blockchain_block,
                    reconciliation_state, rollback_of_version, published_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (
                pub_id, federation_id, run_id, int(model_version), int(round_number),
                parent_model_hash, candidate_model_hash, part_commit, validation_decision,
                blockchain_tx_hash, blockchain_block, recon_state, rollback_of_version, now,
            ))
            conn.commit()
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise ValueError(f"Immutable model version V{model_version} already published (overwrite refused): {exc}") from exc
        finally:
            conn.close()
        return self.get_publication(int(model_version))

    def get_publication(self, model_version: int) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            r = conn.execute("SELECT * FROM global_model_publications WHERE model_version = ?;", (int(model_version),)).fetchone()
            return dict(r) if r else None
        finally:
            conn.close()

    def get_update(self, update_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            r = conn.execute("SELECT * FROM model_updates WHERE update_id = ?;", (update_id,)).fetchone()
            return dict(r) if r else None
        finally:
            conn.close()

    def get_approvals(self, update_id: str) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            return [dict(r) for r in conn.execute("SELECT * FROM model_update_approvals WHERE update_id = ? ORDER BY id ASC;", (update_id,)).fetchall()]
        finally:
            conn.close()

    def list_pending_approvals(self, hospital_id: Optional[str] = None) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            if hospital_id:
                rows = conn.execute(
                    "SELECT * FROM model_updates WHERE state = 'PENDING_APPROVAL' AND hospital_id = ? ORDER BY created_at DESC;",
                    (hospital_id.strip().upper(),),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM model_updates WHERE state = 'PENDING_APPROVAL' ORDER BY created_at DESC;").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


model_lifecycle = ModelUpdateLifecycleService()
