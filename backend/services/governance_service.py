"""
SecureHealth Chain - Dynamic Hospital Trust, Update Manifests, Quorum Policies,
Model Quality Evaluation & Multi-Party Clinical Governance Service.

Design invariants:
- NO hardcoded 4-hospital limit: supports N dynamically registered hospitals.
- NO silent plaintext decryption of individual CKKS client updates:
  individual update checks operate strictly on ciphertext structure, hashes,
  signatures, and metadata; numeric/fairness checks run on the aggregate candidate
  model and each hospital's own local holdout set.
- Honest limitation: cryptographic signatures and blockchain commitments prove
  authorship and tamper-evidence — they do NOT prove clinical truth or prevent
  human collusion/bribery.
"""

import datetime
import hashlib
import json
import os
import secrets
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
from eth_account import Account
from eth_account.messages import encode_defunct
from web3 import Web3

_fl_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "fl_core"))
if _fl_dir not in sys.path:
    sys.path.insert(0, _fl_dir)

from common import NUM_PARAMS, compute_subgroup_fairness, evaluate_parameters, hash_parameters

GOV_DB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "governance.db"))
VALID_HOSPITAL_STATUSES = {"ONBOARDING", "ACTIVE", "SUSPENDED", "REVOKED"}
REQUIRED_MANIFEST_FIELDS = (
    "hospital_id", "doctor_id", "update_id", "round_id",
    "base_model_version", "base_model_hash", "ciphertext_hash",
    "model_schema_version", "challenge_nonce", "created_at", "expires_at", "approvals",
)


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _parse_iso(ts: str) -> datetime.datetime:
    dt = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def compute_manifest_digest(manifest: Dict[str, Any]) -> bytes:
    """Deterministic digest signed by treating doctor, independent reviewers, and CMO."""
    return Web3.solidity_keccak(
        ["string", "string", "string", "uint256", "uint256", "string", "string", "string", "string"],
        [
            str(manifest["hospital_id"]),
            str(manifest["doctor_id"]),
            str(manifest["update_id"]),
            int(manifest["round_id"]),
            int(manifest["base_model_version"]),
            str(manifest["base_model_hash"]).lower(),
            str(manifest["ciphertext_hash"]).lower(),
            str(manifest["model_schema_version"]),
            str(manifest["challenge_nonce"]),
        ],
    )


def sign_manifest(private_key: str, manifest: Dict[str, Any]) -> str:
    digest = compute_manifest_digest(manifest)
    return Account.sign_message(encode_defunct(primitive=digest), private_key=private_key).signature.hex()


def recover_manifest_signer(signature_hex: str, manifest: Dict[str, Any]) -> Optional[str]:
    try:
        sig = bytes.fromhex(str(signature_hex).replace("0x", ""))
        if len(sig) != 65:
            return None
        digest = compute_manifest_digest(manifest)
        return Account.recover_message(encode_defunct(primitive=digest), signature=sig)
    except Exception:
        return None


class GovernanceService:
    def __init__(self, db_path: str = GOV_DB_PATH):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS dynamic_hospitals (
                    hospital_id TEXT PRIMARY KEY,
                    hospital_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    node_address TEXT NOT NULL UNIQUE,
                    cmo_address TEXT NOT NULL UNIQUE,
                    identity_hash TEXT NOT NULL,
                    suspension_reason TEXT,
                    appeal_status TEXT,
                    appeal_note TEXT,
                    key_version INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS hospital_reviewers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hospital_id TEXT NOT NULL,
                    doctor_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    signer_address TEXT NOT NULL UNIQUE,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    UNIQUE(hospital_id, doctor_id)
                );
                CREATE TABLE IF NOT EXISTS revoked_keys (
                    signer_address TEXT PRIMARY KEY,
                    hospital_id TEXT NOT NULL,
                    reason TEXT,
                    revoked_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS quorum_policy (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    min_participants INTEGER NOT NULL,
                    min_ratio REAL NOT NULL,
                    max_participants INTEGER NOT NULL,
                    required_approvals_per_update INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS seen_updates (
                    update_id TEXT PRIMARY KEY,
                    ciphertext_hash TEXT NOT NULL UNIQUE,
                    hospital_id TEXT NOT NULL,
                    round_id INTEGER NOT NULL,
                    recorded_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS governance_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    hospital_id TEXT,
                    actor_id TEXT,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS candidate_model_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hospital_id TEXT NOT NULL,
                    model_round INTEGER NOT NULL,
                    model_hash TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    candidate_accuracy REAL,
                    previous_accuracy REAL,
                    reason TEXT NOT NULL,
                    decided_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS clinical_label_reviews (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hospital_id TEXT NOT NULL,
                    record_uuid TEXT NOT NULL,
                    author_doctor_id TEXT NOT NULL,
                    reviewer_doctor_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    notes TEXT,
                    created_at TEXT NOT NULL
                );
            """)
            cur = conn.execute("SELECT COUNT(*) AS c FROM quorum_policy;").fetchone()
            if cur["c"] == 0:
                conn.execute(
                    "INSERT INTO quorum_policy (id, min_participants, min_ratio, max_participants, required_approvals_per_update, updated_at) VALUES (1, 2, 0.5, 100, 2, ?);",
                    (_utc_now().isoformat(),),
                )
            conn.commit()
        finally:
            conn.close()

    def _append_event(self, conn: sqlite3.Connection, event_type: str, outcome: str,
                      details: Dict[str, Any], hospital_id: Optional[str] = None,
                      actor_id: Optional[str] = None) -> str:
        """Hash-chained append-only governance audit trail."""
        last = conn.execute("SELECT event_hash FROM governance_events ORDER BY id DESC LIMIT 1;").fetchone()
        prev_hash = last["event_hash"] if last else ("0x" + "0" * 64)
        now = _utc_now().isoformat()
        payload = json.dumps(details, sort_keys=True)
        raw = f"{prev_hash}|{event_type}|{hospital_id or ''}|{actor_id or ''}|{outcome}|{payload}|{now}"
        evt_hash = "0x" + hashlib.sha256(raw.encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO governance_events (event_type, hospital_id, actor_id, outcome, details_json, prev_hash, event_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
            (event_type, hospital_id, actor_id, outcome, payload, prev_hash, evt_hash, now),
        )
        return evt_hash

    def verify_audit_chain(self) -> Dict[str, Any]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM governance_events ORDER BY id ASC;").fetchall()
            prev = "0x" + "0" * 64
            for r in rows:
                if r["prev_hash"] != prev:
                    return {"valid": False, "broken_at_id": r["id"], "checked": len(rows)}
                raw = f"{prev}|{r['event_type']}|{r['hospital_id'] or ''}|{r['actor_id'] or ''}|{r['outcome']}|{r['details_json']}|{r['created_at']}"
                expected = "0x" + hashlib.sha256(raw.encode("utf-8")).hexdigest()
                if expected != r["event_hash"]:
                    return {"valid": False, "broken_at_id": r["id"], "checked": len(rows)}
                prev = r["event_hash"]
            return {"valid": True, "checked": len(rows), "head_hash": prev}
        finally:
            conn.close()

    # ==========================================
    # 1. DYNAMIC HOSPITAL MEMBERSHIP (N HOSPITALS)
    # ==========================================
    def register_hospital(self, hospital_id: str, hospital_name: str,
                          node_address: Optional[str] = None, cmo_address: Optional[str] = None,
                          activate: bool = False, actor_id: str = "admin") -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        if not hid or not hospital_name.strip():
            raise ValueError("hospital_id and hospital_name are required.")
        n_addr = node_address or Account.create().address
        c_addr = cmo_address or Account.create().address
        if n_addr.lower() == c_addr.lower():
            raise ValueError("Hospital node address and CMO signer address must be distinct.")
        id_hash = "0x" + hashlib.sha256(f"DYNAMIC_HOSPITAL:{hid}:{hospital_name}:{n_addr}:{c_addr}".encode("utf-8")).hexdigest()
        status = "ACTIVE" if activate else "ONBOARDING"
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute(
                "INSERT INTO dynamic_hospitals (hospital_id, hospital_name, status, node_address, cmo_address, identity_hash, key_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?);",
                (hid, hospital_name.strip(), status, n_addr, c_addr, id_hash, now, now),
            )
            conn.execute(
                "INSERT INTO hospital_reviewers (hospital_id, doctor_id, role, signer_address, active, created_at) VALUES (?, ?, 'CMO', ?, 1, ?);",
                (hid, f"{hid}-CMO", c_addr, now),
            )
            self._append_event(conn, "HOSPITAL_REGISTERED", status, {"hospital_name": hospital_name, "node_address": n_addr, "cmo_address": c_addr}, hid, actor_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_hospital(hid)

    def register_reviewer(self, hospital_id: str, doctor_id: str, role: str, signer_address: str, actor_id: str = "cmo") -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        if not self.get_hospital(hid):
            raise ValueError(f"Unknown hospital: {hid}")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute(
                "INSERT INTO hospital_reviewers (hospital_id, doctor_id, role, signer_address, active, created_at) VALUES (?, ?, ?, ?, 1, ?);",
                (hid, doctor_id.strip(), role.strip().upper(), signer_address, now),
            )
            self._append_event(conn, "REVIEWER_REGISTERED", "ACTIVE", {"doctor_id": doctor_id, "role": role}, hid, actor_id)
            conn.commit()
        finally:
            conn.close()
        return {"hospital_id": hid, "doctor_id": doctor_id, "role": role.upper(), "signer_address": signer_address, "active": True}

    def get_hospital(self, hospital_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM dynamic_hospitals WHERE hospital_id = ?;", (str(hospital_id).strip().upper(),)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def list_hospitals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            if status:
                rows = conn.execute("SELECT * FROM dynamic_hospitals WHERE status = ? ORDER BY created_at ASC;", (status.upper(),)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM dynamic_hospitals ORDER BY created_at ASC;").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def set_hospital_status(self, hospital_id: str, new_status: str, reason: str = "", actor_id: str = "admin") -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        st = str(new_status).strip().upper()
        if st not in VALID_HOSPITAL_STATUSES:
            raise ValueError(f"Invalid status '{st}'. Allowed: {sorted(VALID_HOSPITAL_STATUSES)}")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            cur = conn.execute(
                "UPDATE dynamic_hospitals SET status = ?, suspension_reason = ?, updated_at = ? WHERE hospital_id = ?;",
                (st, reason if st in ("SUSPENDED", "REVOKED") else None, now, hid),
            )
            if cur.rowcount == 0:
                raise ValueError(f"Hospital '{hid}' not found.")
            self._append_event(conn, "HOSPITAL_STATUS_CHANGED", st, {"reason": reason}, hid, actor_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_hospital(hid)

    def submit_appeal(self, hospital_id: str, note: str, actor_id: str = "cmo") -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            cur = conn.execute(
                "UPDATE dynamic_hospitals SET appeal_status = 'PENDING', appeal_note = ?, updated_at = ? WHERE hospital_id = ? AND status = 'SUSPENDED';",
                (str(note)[:400], now, hid),
            )
            if cur.rowcount == 0:
                raise ValueError("Appeal only allowed for SUSPENDED hospitals.")
            self._append_event(conn, "HOSPITAL_APPEAL_SUBMITTED", "PENDING", {"note": note}, hid, actor_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_hospital(hid)

    def resolve_appeal(self, hospital_id: str, reinstate: bool, note: str, actor_id: str = "independent_board") -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            if reinstate:
                conn.execute("UPDATE dynamic_hospitals SET status = 'ACTIVE', appeal_status = 'APPROVED', appeal_note = ?, suspension_reason = NULL, updated_at = ? WHERE hospital_id = ?;", (note, now, hid))
            else:
                conn.execute("UPDATE dynamic_hospitals SET appeal_status = 'DENIED', appeal_note = ?, updated_at = ? WHERE hospital_id = ?;", (note, now, hid))
            self._append_event(conn, "HOSPITAL_APPEAL_RESOLVED", "REINSTATED" if reinstate else "DENIED", {"note": note}, hid, actor_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_hospital(hid)

    def revoke_and_rotate_hospital_key(self, hospital_id: str, new_node_address: str, reason: str, actor_id: str = "admin") -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        hosp = self.get_hospital(hid)
        if not hosp:
            raise ValueError(f"Unknown hospital: {hid}")
        old_addr = hosp["node_address"]
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("INSERT OR IGNORE INTO revoked_keys (signer_address, hospital_id, reason, revoked_at) VALUES (?, ?, ?, ?);", (old_addr.lower(), hid, reason, now))
            conn.execute("UPDATE dynamic_hospitals SET node_address = ?, key_version = key_version + 1, updated_at = ? WHERE hospital_id = ?;", (new_node_address, now, hid))
            self._append_event(conn, "KEY_REVOKED_AND_ROTATED", "ROTATED", {"revoked": old_addr, "new": new_node_address, "reason": reason}, hid, actor_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_hospital(hid)

    # ==========================================
    # 2. CONFIGURABLE FL QUORUM POLICY
    # ==========================================
    def get_quorum_policy(self) -> Dict[str, Any]:
        conn = self._connect()
        try:
            return dict(conn.execute("SELECT * FROM quorum_policy WHERE id = 1;").fetchone())
        finally:
            conn.close()

    def set_quorum_policy(self, min_participants: int, min_ratio: float = 0.5,
                          max_participants: int = 100, required_approvals_per_update: int = 2,
                          actor_id: str = "admin") -> Dict[str, Any]:
        if min_participants < 1 or max_participants < min_participants or not (0.0 < min_ratio <= 1.0) or required_approvals_per_update < 1:
            raise ValueError("Invalid quorum policy parameters.")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute(
                "UPDATE quorum_policy SET min_participants = ?, min_ratio = ?, max_participants = ?, required_approvals_per_update = ?, updated_at = ? WHERE id = 1;",
                (int(min_participants), float(min_ratio), int(max_participants), int(required_approvals_per_update), now),
            )
            self._append_event(conn, "QUORUM_POLICY_UPDATED", "UPDATED", {"min_participants": min_participants, "min_ratio": min_ratio, "required_approvals": required_approvals_per_update}, None, actor_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_quorum_policy()

    def check_quorum(self, accepted_hospitals: List[str]) -> Dict[str, Any]:
        policy = self.get_quorum_policy()
        active_count = len(self.list_hospitals(status="ACTIVE"))
        distinct_accepted = len(set(accepted_hospitals))
        required_by_ratio = int(np.ceil(active_count * float(policy["min_ratio"]))) if active_count > 0 else int(policy["min_participants"])
        required = max(int(policy["min_participants"]), required_by_ratio)
        ok = (distinct_accepted >= required) and (distinct_accepted <= int(policy["max_participants"]))
        return {
            "quorum_met": ok,
            "distinct_accepted": distinct_accepted,
            "active_hospitals": active_count,
            "required_participants": required,
            "max_participants": int(policy["max_participants"]),
        }

    # ==========================================
    # 3. UPDATE MANIFEST, FRESHNESS & MULTI-PARTY APPROVALS
    # ==========================================
    def validate_and_record_update_manifest(
        self,
        manifest: Dict[str, Any],
        expected_round: int,
        expected_base_version: int,
        expected_base_hash: str,
        expected_schema_version: str,
        expected_nonce: str,
        ciphertext_bytes: Optional[bytes] = None,
        now_ts: Optional[datetime.datetime] = None,
        record_seen: bool = True,
    ) -> Dict[str, Any]:
        now = now_ts or _utc_now()
        missing = [f for f in REQUIRED_MANIFEST_FIELDS if f not in manifest or manifest[f] in (None, "")]
        if missing:
            return {"accepted": False, "reason": f"Missing required manifest fields: {missing}"}

        hid = str(manifest["hospital_id"]).strip().upper()
        doc_id = str(manifest["doctor_id"]).strip()
        update_id = str(manifest["update_id"]).strip()
        ct_hash = str(manifest["ciphertext_hash"]).strip().lower()

        # 1. Dynamic hospital membership & active status
        hosp = self.get_hospital(hid)
        if not hosp:
            return {"accepted": False, "reason": f"Unknown hospital '{hid}'."}
        if hosp["status"] != "ACTIVE":
            return {"accepted": False, "reason": f"Hospital '{hid}' is not ACTIVE (status={hosp['status']})."}

        # 2. Freshness, expiry, round, base model version/hash, schema, nonce
        if int(manifest["round_id"]) != int(expected_round):
            return {"accepted": False, "reason": f"Round mismatch (got {manifest['round_id']}, expected {expected_round})."}
        if int(manifest["base_model_version"]) != int(expected_base_version):
            return {"accepted": False, "reason": f"Stale base model version (got {manifest['base_model_version']}, expected {expected_base_version})."}
        if str(manifest["base_model_hash"]).lower() != str(expected_base_hash).lower():
            return {"accepted": False, "reason": "Base global model hash mismatch."}
        if str(manifest["model_schema_version"]) != str(expected_schema_version):
            return {"accepted": False, "reason": "Incompatible model schema version."}
        if str(manifest["challenge_nonce"]) != str(expected_nonce):
            return {"accepted": False, "reason": "Invalid or stale challenge nonce."}
        created_dt = _parse_iso(manifest["created_at"])
        expires_dt = _parse_iso(manifest["expires_at"])
        if expires_dt <= now:
            return {"accepted": False, "reason": "Update manifest has expired."}
        if created_dt > now + datetime.timedelta(minutes=2):
            return {"accepted": False, "reason": "Manifest created_at timestamp is in the future."}

        # 3. Privacy-preserving ciphertext structural validation (NO plaintext decryption!)
        if ciphertext_bytes is not None:
            if len(ciphertext_bytes) < 64 or len(ciphertext_bytes) > 5 * 1024 * 1024:
                return {"accepted": False, "reason": "Anomalous ciphertext size (outside [64B, 5MB])."}
            recomputed = "0x" + hashlib.sha256(ciphertext_bytes).hexdigest()
            if recomputed.lower() != ct_hash:
                return {"accepted": False, "reason": "Ciphertext SHA-256 hash mismatch."}

        # 4. Replay / duplicate protection
        conn = self._connect()
        try:
            dup = conn.execute(
                "SELECT update_id FROM seen_updates WHERE update_id = ? OR ciphertext_hash = ?;",
                (update_id, ct_hash),
            ).fetchone()
            if dup:
                return {"accepted": False, "reason": f"Replayed or duplicate update detected ({dup['update_id']})."}

            # 5. Multi-party clinical approval verification (distinct signers, no self-approval!)
            policy = self.get_quorum_policy()
            required_sigs = int(policy["required_approvals_per_update"])
            approvals = manifest["approvals"]
            if not isinstance(approvals, list) or len(approvals) < required_sigs:
                return {"accepted": False, "reason": f"Insufficient approvals ({len(approvals) if isinstance(approvals, list) else 0}/{required_sigs} required)."}

            revoked = {r["signer_address"].lower() for r in conn.execute("SELECT signer_address FROM revoked_keys;").fetchall()}
            reviewers = {
                r["doctor_id"]: dict(r)
                for r in conn.execute("SELECT * FROM hospital_reviewers WHERE hospital_id = ? AND active = 1;", (hid,)).fetchall()
            }
            seen_signers = set()
            seen_approver_ids = set()
            for app in approvals:
                aid = str(app.get("doctor_id", "")).strip()
                sig_hex = str(app.get("signature", "")).strip()
                # Prevent self-approval by treating doctor OR CMO authoring their own update
                if aid == doc_id:
                    return {"accepted": False, "reason": f"Self-approval prohibited (approver '{aid}' == treating doctor '{doc_id}')."}
                if aid in seen_approver_ids:
                    return {"accepted": False, "reason": f"Duplicate approver ID '{aid}'."}
                rev = reviewers.get(aid)
                if not rev:
                    return {"accepted": False, "reason": f"Approver '{aid}' is not an active reviewer for hospital '{hid}'."}
                if rev["signer_address"].lower() in revoked:
                    return {"accepted": False, "reason": f"Approver '{aid}' key has been revoked."}
                recovered = recover_manifest_signer(sig_hex, manifest)
                if not recovered or recovered.lower() != rev["signer_address"].lower():
                    return {"accepted": False, "reason": f"Invalid or forged approval signature from '{aid}'."}
                if recovered.lower() in seen_signers:
                    return {"accepted": False, "reason": "Duplicate cryptographic signer detected across approvals."}
                seen_approver_ids.add(aid)
                seen_signers.add(recovered.lower())

            if record_seen:
                conn.execute(
                    "INSERT INTO seen_updates (update_id, ciphertext_hash, hospital_id, round_id, recorded_at) VALUES (?, ?, ?, ?, ?);",
                    (update_id, ct_hash, hid, int(manifest["round_id"]), now.isoformat()),
                )
            self._append_event(conn, "UPDATE_MANIFEST_ACCEPTED", "ACCEPTED", {"update_id": update_id, "round_id": manifest["round_id"], "approvers": sorted(seen_approver_ids)}, hid, doc_id)
            conn.commit()
        finally:
            conn.close()

        return {"accepted": True, "hospital_id": hid, "update_id": update_id, "approvers": sorted(seen_approver_ids)}

    # ==========================================
    # 4. AGGREGATE QUALITY CHECK & HOSPITAL CANDIDATE ACCEPTANCE
    # ==========================================
    def evaluate_candidate_global_model(
        self,
        hospital_id: str,
        candidate_payload: Dict[str, Any],
        x_holdout: np.ndarray,
        y_holdout: np.ndarray,
        current_accuracy: Optional[float] = None,
        min_accuracy: float = 55.0,
        max_accuracy_drop: float = 5.0,
        max_brier: float = 0.30,
        max_fairness_gap: float = 25.0,
    ) -> Dict[str, Any]:
        """Hospital independently verifies & tests a candidate global model before adopting it."""
        coeffs = candidate_payload.get("coefficients")
        intercept = candidate_payload.get("intercept", 0.0)
        recorded_hash = str(candidate_payload.get("global_model_hash") or "")
        rnd = int(candidate_payload.get("round") or 0)

        def _record(decision: str, reason: str, cand_acc: Optional[float] = None, metrics: Optional[Dict] = None):
            conn = self._connect()
            try:
                conn.execute(
                    "INSERT INTO candidate_model_decisions (hospital_id, model_round, model_hash, decision, candidate_accuracy, previous_accuracy, reason, decided_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                    (hospital_id, rnd, recorded_hash, decision, cand_acc, current_accuracy, reason, _utc_now().isoformat()),
                )
                self._append_event(conn, "CANDIDATE_MODEL_DECISION", decision, {"round": rnd, "reason": reason, "cand_acc": cand_acc}, hospital_id)
                conn.commit()
            finally:
                conn.close()
            return {"hospital_id": hospital_id, "round": rnd, "decision": decision, "reason": reason, "metrics": metrics}

        if not isinstance(coeffs, list) or len(coeffs) != NUM_PARAMS - 1:
            return _record("REJECTED", "Incompatible model parameter count.")
        vec = np.asarray(coeffs + [intercept], dtype=np.float64)
        if not np.all(np.isfinite(vec)):
            return _record("REJECTED", "Candidate weights contain NaN/Inf values.")
        if float(np.linalg.norm(vec)) > 50.0:
            return _record("REJECTED", "Candidate weight L2 norm exceeds safe bound (possible poisoning).")
        recomputed = hash_parameters(vec)
        if not recorded_hash or recomputed.lower() != recorded_hash.lower():
            return _record("REJECTED", "Candidate global model SHA-256 hash mismatch.")

        metrics = evaluate_parameters(x_holdout, y_holdout, vec)
        fairness = compute_subgroup_fairness(x_holdout, y_holdout, vec)
        acc = metrics["accuracy"]
        if acc < min_accuracy:
            return _record("REJECTED", f"Holdout accuracy {acc}% below minimum {min_accuracy}%.", acc, metrics)
        if current_accuracy is not None and (current_accuracy - acc) > max_accuracy_drop:
            return _record("REJECTED", f"Accuracy regressed from {current_accuracy}% to {acc}% (exceeds max drop {max_accuracy_drop}%).", acc, metrics)
        if metrics["brier_score"] > max_brier:
            return _record("REJECTED", f"Calibration Brier score {metrics['brier_score']} exceeds limit {max_brier}.", acc, metrics)
        gap = fairness.get("accuracy_parity_gap_pct")
        if gap is not None and gap > max_fairness_gap:
            return _record("REJECTED", f"Subgroup fairness gap {gap}% exceeds limit {max_fairness_gap}%.", acc, metrics)
        return _record("ACCEPTED", "Candidate passed hash, numerical, holdout accuracy, calibration, and fairness checks.", acc, {**metrics, "fairness": fairness})

    # ==========================================
    # 5. INDEPENDENT CLINICAL LABEL REVIEW & DATA-QUALITY AUDIT
    # ==========================================
    def submit_clinical_label_review(self, hospital_id: str, record_uuid: str,
                                     author_doctor_id: str, reviewer_doctor_id: str,
                                     decision: str, notes: str = "") -> Dict[str, Any]:
        if author_doctor_id == reviewer_doctor_id:
            raise ValueError("Independent review required: reviewer cannot be the original authoring doctor.")
        dec = str(decision).strip().upper()
        if dec not in ("CONFIRMED", "CORRECTION_REQUIRED", "REJECTED"):
            raise ValueError("decision must be CONFIRMED, CORRECTION_REQUIRED, or REJECTED.")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute(
                "INSERT INTO clinical_label_reviews (hospital_id, record_uuid, author_doctor_id, reviewer_doctor_id, decision, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?);",
                (hospital_id, record_uuid, author_doctor_id, reviewer_doctor_id, dec, str(notes)[:400], now),
            )
            self._append_event(conn, "CLINICAL_LABEL_REVIEWED", dec, {"record_uuid": record_uuid, "author": author_doctor_id}, hospital_id, reviewer_doctor_id)
            conn.commit()
        finally:
            conn.close()
        return {"hospital_id": hospital_id, "record_uuid": record_uuid, "decision": dec, "reviewer_doctor_id": reviewer_doctor_id, "created_at": now}

    @staticmethod
    def run_data_quality_audit(x: np.ndarray, y: np.ndarray) -> Dict[str, Any]:
        n = int(len(y))
        nan_inf = int(np.sum(~np.isfinite(x))) if n else 0
        pos_rate = round(float(np.mean(y)) * 100.0, 2) if n else 0.0
        dup_rows = int(n - len(np.unique(x, axis=0))) if n else 0
        issues = []
        if n < 20:
            issues.append("Low sample count (<20).")
        if nan_inf > 0:
            issues.append(f"{nan_inf} NaN/Inf feature values detected.")
        if n and (pos_rate < 10.0 or pos_rate > 90.0):
            issues.append(f"Severe class imbalance (positive rate {pos_rate}%).")
        return {
            "samples": n, "positive_rate_pct": pos_rate, "nan_inf_count": nan_inf,
            "duplicate_feature_rows": dup_rows, "issues": issues, "passed": len(issues) == 0,
        }

    @staticmethod
    def check_separation_of_duties(creator_id: str, approver_ids: List[str], releaser_id: str) -> bool:
        """No single person may control data creation, update approval, AND global model release."""
        all_roles = {creator_id, releaser_id, *approver_ids}
        return (creator_id not in approver_ids) and (releaser_id not in approver_ids or len(all_roles) >= 3) and (creator_id != releaser_id)


governance_service = GovernanceService()
