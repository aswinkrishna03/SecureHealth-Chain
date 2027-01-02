"""
SecureHealth Chain - Unified Authoritative Hospital & Medical-Professional Identity Registry

Single source of truth coordinating:
- Institutional hospital verification (PENDING_VERIFICATION -> VERIFIED -> ACTIVE -> SUSPENDED / REVOKED)
- Doctor professional licence verification (is_verified=False by default; NEVER fabricates licences!)
- Separate hospital employment/affiliation verification
- Separate CMO authority verification, revocation & key rotation
- Unique per-hospital Ethereum node identities + X.509 client certificates + revocation list
- Dynamic hospital discovery for Flower (no hardcoded 4-hospital cap!)
- Reconciliation log tracking sync across Registry DB, Hospital SQLite DB, Governance DB, and Blockchain

Honest verification boundary:
- External authoritative registries (e.g., NMC IMR, State Medical Councils, ABDM HFR/HPR)
  are NOT reachable without official institutional API credentials. The `AuthoritativeRegistryAdapter`
  interface explicitly returns `EXTERNAL_REGISTRY_UNAVAILABLE` rather than faking a pass.
- A blockchain transaction proves timestamped commitment ONLY — it does NOT verify a medical licence.
"""

import abc
import datetime
import hashlib
import json
import os
import re
import secrets
import sqlite3
import sys
from typing import Any, Dict, List, Optional

from eth_account import Account
from .site_scope import Site

_fl_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "fl_core"))
if _fl_dir not in sys.path:
    sys.path.insert(0, _fl_dir)

REGISTRY_DB_PATH = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "identity_registry.db"))
HOSPITAL_STATES = {"PENDING_VERIFICATION", "VERIFIED", "ACTIVE", "SUSPENDED", "REVOKED"}
DOCTOR_STATES = {"PENDING_VERIFICATION", "VERIFIED", "EXPIRED", "SUSPENDED", "REVOKED"}
LICENCE_REGEX = re.compile(r"^[A-Z0-9][A-Z0-9/\-]{4,30}$")


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _parse_iso(ts: Optional[str]) -> Optional[datetime.datetime]:
    if not ts:
        return None
    dt = datetime.datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


class AuthoritativeRegistryAdapter(abc.ABC):
    """Adapter interface for real NMC / State Medical Council / ABDM HFR & HPR APIs."""

    @abc.abstractmethod
    def verify_hospital_licence(self, legal_reg_no: str, licence_no: str) -> Dict[str, Any]:
        ...

    @abc.abstractmethod
    def verify_doctor_registration(self, doctor_name: str, medical_reg_no: str, council: str) -> Dict[str, Any]:
        ...


class UnconfiguredExternalRegistryAdapter(AuthoritativeRegistryAdapter):
    """
    Honest default adapter: NEVER pretends external verification succeeded.
    Returns `EXTERNAL_REGISTRY_UNAVAILABLE`, forcing explicit independent manual document review.
    """

    def verify_hospital_licence(self, legal_reg_no: str, licence_no: str) -> Dict[str, Any]:
        return {
            "checked": False,
            "verified": False,
            "source": "EXTERNAL_HFR_REGISTRY",
            "status": "EXTERNAL_REGISTRY_UNAVAILABLE",
            "message": "No live institutional registry API configured; independent manual document verification required.",
        }

    def verify_doctor_registration(self, doctor_name: str, medical_reg_no: str, council: str) -> Dict[str, Any]:
        return {
            "checked": False,
            "verified": False,
            "source": f"EXTERNAL_MEDICAL_COUNCIL:{council}",
            "status": "EXTERNAL_REGISTRY_UNAVAILABLE",
            "message": "No live NMC/State Medical Council API configured; independent manual document verification required.",
        }


def _issue_hospital_client_cert(
    hospital_id: str,
    certs_dir: str,
    validity_days: int = 365,
    key_passphrase: Optional[bytes] = None,
    backup_existing: bool = True,
) -> Dict[str, str]:
    """
    Issues a unique X.509 client certificate signed by the local FL Root CA.
    - Backs up existing cert/key files before replacing (never silently overwrites).
    - Encrypts the private key PEM when `key_passphrase` or `FL_CLIENT_KEY_PASSPHRASE` is set.
    - Never logs private key material.
    """
    import shutil
    from common import ensure_fl_tls_certs
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    tls = ensure_fl_tls_certs(certs_dir)
    with open(tls["ca_cert"], "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    with open(os.path.join(certs_dir, "ca.key"), "rb") as f:
        ca_key = serialization.load_pem_private_key(f.read(), password=None)

    cli_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = _utc_now()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hospital_id.strip().upper())])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(cli_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=int(validity_days)))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    safe = re.sub(r"[^A-Za-z0-9_-]", "", hospital_id.strip().upper())
    cert_path = os.path.join(certs_dir, f"client-{safe}.crt")
    key_path = os.path.join(certs_dir, f"client-{safe}.key")
    if backup_existing:
        stamp = now.strftime("%Y%m%dT%H%M%SZ")
        for existing in (cert_path, key_path):
            if os.path.isfile(existing):
                shutil.copy2(existing, f"{existing}.{stamp}.bak")

    pw = key_passphrase
    if pw is None:
        env_pw = os.environ.get("FL_CLIENT_KEY_PASSPHRASE", "")
        pw = env_pw.encode("utf-8") if env_pw else None
    enc_algo = serialization.BestAvailableEncryption(pw) if pw else serialization.NoEncryption()

    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(cli_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc_algo))
    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass
    return {
        "cert_path": cert_path,
        "key_path": key_path,
        "cert_serial": hex(cert.serial_number),
        "cert_fingerprint": "0x" + cert.fingerprint(hashes.SHA256()).hex(),
        "cert_expires_at": cert.not_valid_after_utc.isoformat(),
    }


class IdentityTrustRegistry:
    """Unified authoritative identity, credential, and node-trust registry."""

    def __init__(self, db_path: str = REGISTRY_DB_PATH,
                 external_adapter: Optional[AuthoritativeRegistryAdapter] = None,
                 certs_dir: Optional[str] = None):
        self.site = Site.from_env(os.environ)
        self.db_path = db_path
        self.external_adapter = external_adapter or UnconfiguredExternalRegistryAdapter()
        self.certs_dir = certs_dir or os.path.join(_fl_dir, "certs")
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = self.site.open_sqlite(self.db_path, "registry")
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS hospital_identities (
                    hospital_id TEXT PRIMARY KEY,
                    hospital_name TEXT NOT NULL,
                    legal_registration_no TEXT NOT NULL UNIQUE,
                    institutional_licence_no TEXT NOT NULL UNIQUE,
                    evidence_doc_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    submitted_by TEXT NOT NULL,
                    verified_by TEXT,
                    verification_source TEXT,
                    verified_at TEXT,
                    activated_by TEXT,
                    activated_at TEXT,
                    credential_expires_at TEXT,
                    node_address TEXT NOT NULL UNIQUE,
                    cert_serial TEXT,
                    cert_fingerprint TEXT,
                    cert_expires_at TEXT,
                    evidence_doc_ref TEXT,
                    suspension_reason TEXT,
                    appeal_status TEXT,
                    appeal_note TEXT,
                    on_chain_synced INTEGER NOT NULL DEFAULT 0,
                    on_chain_tx_hash TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS verification_reviews (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    evidence_doc_ref TEXT,
                    evidence_doc_sha256 TEXT,
                    reviewer_id TEXT NOT NULL,
                    review_reason TEXT,
                    decision TEXT NOT NULL,
                    verification_method TEXT NOT NULL,
                    external_registry_status TEXT,
                    is_authoritative_licence_verified INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS consumed_fl_updates (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    update_id TEXT NOT NULL UNIQUE,
                    round_number INTEGER NOT NULL,
                    hospital_id TEXT NOT NULL,
                    node_address TEXT NOT NULL,
                    model_hash TEXT NOT NULL,
                    challenge_nonce TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    accepted_at TEXT NOT NULL,
                    UNIQUE(round_number, hospital_id),
                    UNIQUE(hospital_id, challenge_nonce)
                );
                CREATE TABLE IF NOT EXISTS hospital_certificates (
                    cert_serial TEXT PRIMARY KEY,
                    hospital_id TEXT NOT NULL,
                    cert_fingerprint TEXT NOT NULL,
                    status TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    overlap_until TEXT,
                    revoked_at TEXT,
                    revoked_by TEXT,
                    revoked_reason TEXT
                );
                CREATE TABLE IF NOT EXISTS doctor_identities (
                    doctor_id TEXT PRIMARY KEY,
                    doctor_name TEXT NOT NULL,
                    hospital_id TEXT NOT NULL,
                    medical_reg_no TEXT NOT NULL UNIQUE,
                    registration_council TEXT NOT NULL,
                    specialty TEXT NOT NULL,
                    evidence_doc_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    is_verified INTEGER NOT NULL DEFAULT 0,
                    affiliation_verified INTEGER NOT NULL DEFAULT 0,
                    affiliation_verified_by TEXT,
                    submitted_by TEXT NOT NULL,
                    verified_by TEXT,
                    verification_source TEXT,
                    verified_at TEXT,
                    credential_expires_at TEXT,
                    is_cmo INTEGER NOT NULL DEFAULT 0,
                    cmo_signer_address TEXT UNIQUE,
                    cmo_verified_by TEXT,
                    cmo_verified_at TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS revoked_identities (
                    target_value TEXT PRIMARY KEY,
                    target_type TEXT NOT NULL,
                    hospital_id TEXT,
                    reason TEXT,
                    revoked_by TEXT,
                    revoked_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS reconciliation_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entity_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    target_system TEXT NOT NULL,
                    sync_status TEXT NOT NULL,
                    detail TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS identity_audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    actor_id TEXT,
                    outcome TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
            """)
            # Safe additive migrations for existing Phase 12 registry DBs
            existing_cols = {r[1] for r in conn.execute("PRAGMA table_info(hospital_identities);").fetchall()}
            for col_name, col_def in (
                ("cert_expires_at", "TEXT"),
                ("evidence_doc_ref", "TEXT"),
            ):
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE hospital_identities ADD COLUMN {col_name} {col_def};")
            conn.commit()
        finally:
            conn.close()

    def _audit(self, conn: sqlite3.Connection, event_type: str, entity_id: str,
               outcome: str, details: Dict[str, Any], actor_id: Optional[str] = None) -> None:
        last = conn.execute("SELECT event_hash FROM identity_audit_events ORDER BY id DESC LIMIT 1;").fetchone()
        prev = last["event_hash"] if last else ("0x" + "0" * 64)
        now = _utc_now().isoformat()
        payload = json.dumps(details, sort_keys=True)
        ehash = "0x" + hashlib.sha256(f"{prev}|{event_type}|{entity_id}|{actor_id or ''}|{outcome}|{payload}|{now}".encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO identity_audit_events (event_type, entity_id, actor_id, outcome, details_json, prev_hash, event_hash, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
            (event_type, entity_id, actor_id, outcome, payload, prev, ehash, now),
        )

    def _reconcile(self, conn: sqlite3.Connection, entity_type: str, entity_id: str,
                   target_system: str, sync_status: str, detail: str = "") -> None:
        conn.execute(
            "INSERT INTO reconciliation_log (entity_type, entity_id, target_system, sync_status, detail, created_at) VALUES (?, ?, ?, ?, ?, ?);",
            (entity_type, entity_id, target_system, sync_status, detail[:300], _utc_now().isoformat()),
        )

    def _record_review(
        self, conn: sqlite3.Connection, entity_type: str, entity_id: str,
        evidence_doc_ref: str, evidence_doc_sha256: str, reviewer_id: str,
        review_reason: str, decision: str, verification_method: str,
        external_registry_status: str, is_authoritative_verified: bool,
    ) -> None:
        conn.execute("""
            INSERT INTO verification_reviews (
                entity_type, entity_id, evidence_doc_ref, evidence_doc_sha256,
                reviewer_id, review_reason, decision, verification_method,
                external_registry_status, is_authoritative_licence_verified, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """, (
            entity_type, entity_id, str(evidence_doc_ref or "")[:500],
            str(evidence_doc_sha256 or "")[:128], reviewer_id,
            str(review_reason or "")[:500], decision, verification_method,
            external_registry_status, 1 if is_authoritative_verified else 0,
            _utc_now().isoformat(),
        ))

    def list_verification_reviews(self, entity_id: Optional[str] = None) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            if entity_id:
                rows = conn.execute("SELECT * FROM verification_reviews WHERE entity_id = ? ORDER BY id DESC;", (entity_id,)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM verification_reviews ORDER BY id DESC;").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def bind_and_check_update_replay(
        self, round_number: int, hospital_id: str, node_address: str,
        update_id: str, model_hash: str, challenge_nonce: str,
        expires_at: Optional[str],
    ) -> Dict[str, Any]:
        """
        Atomically binds an accepted FL update to (round, hospital, node, update_id, model_hash, challenge_nonce).
        Rejects replayed, duplicate, expired, or mismatched updates.
        """
        hid = str(hospital_id or "").strip().upper()
        uid = str(update_id or "").strip()
        nonce = str(challenge_nonce or "").strip()
        mhash = str(model_hash or "").strip().lower()
        if not hid or not uid or not nonce or not mhash:
            return {"accepted": False, "reason": "Missing update_id, hospital_id, challenge_nonce, or model_hash."}
        if not expires_at:
            return {"accepted": False, "reason": "Missing update expiry timestamp (expires_at required)."}
        exp_dt = _parse_iso(expires_at)
        if not exp_dt or exp_dt <= _utc_now():
            return {"accepted": False, "reason": "Update has expired."}
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute("""
                INSERT INTO consumed_fl_updates (
                    update_id, round_number, hospital_id, node_address,
                    model_hash, challenge_nonce, expires_at, accepted_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """, (uid, int(round_number), hid, str(node_address).lower(), mhash, nonce, exp_dt.isoformat(), now))
            self._audit(conn, "FL_UPDATE_BOUND", hid, "ACCEPTED", {
                "round": int(round_number), "update_id": uid, "model_hash": mhash,
            }, node_address)
            conn.commit()
            return {"accepted": True, "update_id": uid, "round_number": int(round_number)}
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            return {"accepted": False, "reason": f"Replay or duplicate FL update rejected: {exc}"}
        finally:
            conn.close()

    def verify_audit_chain(self) -> Dict[str, Any]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM identity_audit_events ORDER BY id ASC;").fetchall()
            prev = "0x" + "0" * 64
            for r in rows:
                if r["prev_hash"] != prev:
                    return {"valid": False, "broken_at_id": r["id"]}
                expected = "0x" + hashlib.sha256(
                    f"{prev}|{r['event_type']}|{r['entity_id']}|{r['actor_id'] or ''}|{r['outcome']}|{r['details_json']}|{r['created_at']}".encode("utf-8")
                ).hexdigest()
                if expected != r["event_hash"]:
                    return {"valid": False, "broken_at_id": r["id"]}
                prev = r["event_hash"]
            return {"valid": True, "checked": len(rows), "head_hash": prev}
        finally:
            conn.close()

    # ==========================================
    # A. HOSPITAL IDENTITY & LIFECYCLE
    # ==========================================
    def submit_hospital_onboarding(
        self, hospital_id: str, hospital_name: str,
        legal_registration_no: str, institutional_licence_no: str,
        evidence_doc_sha256: str, submitted_by: str,
        node_address: Optional[str] = None, issue_cert: bool = True,
        credential_expires_at: Optional[str] = None,
        evidence_doc_ref: str = "",
        verification_source: str = "ONBOARDING_AWAITING_REVIEW",
    ) -> Dict[str, Any]:
        self.site.require(hospital_id)
        hid = str(hospital_id).strip().upper()
        reg_no = str(legal_registration_no or "").strip().upper()
        lic_no = str(institutional_licence_no or "").strip().upper()
        ev_hash = str(evidence_doc_sha256 or "").strip().lower()
        if not hid or not str(hospital_name or "").strip():
            raise ValueError("hospital_id and hospital_name are required.")
        if not LICENCE_REGEX.match(reg_no) or not LICENCE_REGEX.match(lic_no):
            raise ValueError("Invalid legal registration number or institutional licence format.")
        if not re.fullmatch(r"(0x)?[0-9a-f]{64}", ev_hash):
            raise ValueError("Valid SHA-256 institutional evidence document hash is required.")

        if self.site.hospital and (issue_cert or not isinstance(node_address, str)
                or not re.fullmatch(r"0x[0-9a-fA-F]{40}", node_address) or int(node_address, 16) == 0):
            raise ValueError("Use the hospital's public node address and externally provisioned certificate.")
        n_addr = node_address or Account.create().address
        cert_serial = cert_fp = cert_exp = None
        if issue_cert:
            cert_meta = _issue_hospital_client_cert(hid, self.certs_dir)
            cert_serial = cert_meta["cert_serial"]
            cert_fp = cert_meta["cert_fingerprint"]
            cert_exp = cert_meta["cert_expires_at"]

        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("""
                INSERT INTO hospital_identities (
                    hospital_id, hospital_name, legal_registration_no, institutional_licence_no,
                    evidence_doc_sha256, evidence_doc_ref, status, submitted_by, verification_source,
                    credential_expires_at, node_address, cert_serial, cert_fingerprint, cert_expires_at,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'PENDING_VERIFICATION', ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """, (hid, hospital_name.strip(), reg_no, lic_no, ev_hash, str(evidence_doc_ref or "")[:500], submitted_by, verification_source, credential_expires_at, n_addr, cert_serial, cert_fp, cert_exp, now, now))
            self._audit(conn, "HOSPITAL_ONBOARDING_SUBMITTED", hid, "PENDING_VERIFICATION", {"reg_no": reg_no, "lic_no": lic_no, "node": n_addr, "evidence_doc_ref": str(evidence_doc_ref or "")[:200], "method": "document_format_validation_only"}, submitted_by)
            if cert_serial and cert_fp and cert_exp:
                conn.execute("""
                    INSERT OR IGNORE INTO hospital_certificates (
                        cert_serial, hospital_id, cert_fingerprint, status, issued_at, expires_at
                    ) VALUES (?, ?, ?, 'ACTIVE', ?, ?);
                """, (cert_serial, hid, cert_fp, now, cert_exp))
            self._reconcile(conn, "HOSPITAL", hid, "IDENTITY_REGISTRY", "SYNCED", "Onboarding record persisted (unverified).")
            conn.commit()
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise ValueError(f"Duplicate hospital identity (hospital_id, legal_registration_no, institutional_licence_no, or node_address already exists): {exc}") from exc
        finally:
            conn.close()
        return self.get_hospital(hid)

    def update_hospital_credentials(
        self, hospital_id: str, legal_registration_no: str, institutional_licence_no: str,
        evidence_doc_sha256: str, evidence_doc_ref: str, actor_id: str,
    ) -> Dict[str, Any]:
        """Replaces PENDING-* bootstrap placeholders with real legal credentials before review."""
        self.site.require(hospital_id)
        hid = str(hospital_id).strip().upper()
        reg_no = str(legal_registration_no or "").strip().upper()
        lic_no = str(institutional_licence_no or "").strip().upper()
        ev_hash = str(evidence_doc_sha256 or "").strip().lower()
        if not LICENCE_REGEX.match(reg_no) or not LICENCE_REGEX.match(lic_no):
            raise ValueError("Invalid legal registration number or institutional licence format.")
        if reg_no.startswith("PENDING-") or lic_no.startswith("PENDING-"):
            raise ValueError("Real legal registration and institutional licence numbers are required.")
        if not re.fullmatch(r"(0x)?[0-9a-f]{64}", ev_hash):
            raise ValueError("Valid SHA-256 evidence hash required.")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            cur = conn.execute("""
                UPDATE hospital_identities
                SET legal_registration_no = ?, institutional_licence_no = ?,
                    evidence_doc_sha256 = ?, evidence_doc_ref = ?, updated_at = ?
                WHERE hospital_id = ?;
            """, (reg_no, lic_no, ev_hash, str(evidence_doc_ref or "")[:500], now, hid))
            if cur.rowcount == 0:
                raise ValueError(f"Unknown hospital: {hid}")
            if self.site.hospital:
                existing = conn.execute("SELECT status FROM hospital_identities WHERE hospital_id=?", (hid,)).fetchone()
                if existing["status"] in ("SUSPENDED", "REVOKED"):
                    raise ValueError("Resolve institutional status before replacing credentials.")
                conn.execute("""UPDATE hospital_identities SET status='PENDING_VERIFICATION', submitted_by=?,
                                verified_by=NULL,verified_at=NULL,activated_by=NULL,activated_at=NULL,
                                credential_expires_at=NULL,verification_source=NULL WHERE hospital_id=?""",
                             (actor_id, hid))
            self._audit(conn, "HOSPITAL_CREDENTIALS_UPDATED", hid, "PENDING_VERIFICATION", {"reg_no": reg_no, "lic_no": lic_no, "evidence_doc_ref": str(evidence_doc_ref or "")[:200]}, actor_id)
            conn.commit()
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise ValueError(f"Duplicate legal registration or institutional licence: {exc}") from exc
        finally:
            conn.close()
        return self.get_hospital(hid)

    def verify_hospital_identity(
        self, hospital_id: str, verifier_id: str,
        verification_source: str, credential_expires_at: str,
        approve: bool = True, note: str = "",
        review_reason: str = "", evidence_doc_ref: str = "",
    ) -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        hosp = self.get_hospital(hid)
        if not hosp:
            raise ValueError(f"Unknown hospital: {hid}")
        if self.site.hospital:
            if hosp["status"] in ("SUSPENDED", "REVOKED"):
                raise PermissionError("Resolve institutional status before review.")
            if (verification_source not in ("manual_document_review", "authoritative_registry_api")
                    or not review_reason.strip() or not evidence_doc_ref.strip()):
                raise ValueError("Provide the verification method, review reason and evidence reference.")
        if verifier_id == hosp["submitted_by"]:
            raise PermissionError("Independent verification required: verifier cannot be the submitter.")
        if approve and (str(hosp["legal_registration_no"]).startswith("PENDING-") or str(hosp["institutional_licence_no"]).startswith("PENDING-")):
            raise ValueError("Cannot verify bootstrap placeholder credentials. Submit real legal registration, licence number, and evidence first.")
        exp_dt = _parse_iso(credential_expires_at)
        if not exp_dt or exp_dt <= _utc_now():
            raise ValueError("credential_expires_at must be a valid future ISO timestamp.")

        # Check external authoritative registry honestly (never pretends pass if unavailable!)
        ext_res = self.external_adapter.verify_hospital_licence(hosp["legal_registration_no"], hosp["institutional_licence_no"])
        if verification_source == "authoritative_registry_api" and not ext_res.get("verified"):
            raise RuntimeError(ext_res.get("message", "Authoritative registry verification failed or unavailable."))

        now = _utc_now().isoformat()
        new_status = "VERIFIED" if approve else "REVOKED"
        ev_ref = evidence_doc_ref or hosp.get("evidence_doc_ref") or ""
        reason = review_reason or note
        is_auth_api = (verification_source == "authoritative_registry_api" and bool(ext_res.get("verified")))
        conn = self._connect()
        try:
            conn.execute("""
                UPDATE hospital_identities
                SET status = ?, verified_by = ?, verification_source = ?, verified_at = ?,
                    credential_expires_at = ?, evidence_doc_ref = ?, updated_at = ?
                WHERE hospital_id = ?;
            """, (new_status, verifier_id, verification_source, now, exp_dt.isoformat(), str(ev_ref)[:500], now, hid))
            self._record_review(
                conn, "HOSPITAL", hid, ev_ref, hosp["evidence_doc_sha256"],
                verifier_id, reason, new_status, verification_source,
                str(ext_res.get("status", "UNKNOWN")), is_auth_api,
            )
            self._audit(conn, "HOSPITAL_VERIFIED", hid, new_status, {
                "source": verification_source, "external_status": ext_res.get("status"),
                "is_authoritative_licence_verified": is_auth_api,
                "evidence_doc_ref": str(ev_ref)[:200], "note": reason,
            }, verifier_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_hospital(hid)

    def activate_hospital(self, hospital_id: str, approver_id: str) -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        hosp = self.get_hospital(hid)
        if not hosp:
            raise ValueError(f"Unknown hospital: {hid}")
        if hosp["status"] != "VERIFIED":
            raise PermissionError(f"Only VERIFIED hospitals can be activated (current status={hosp['status']}).")
        exp_dt = _parse_iso(hosp["credential_expires_at"])
        if not exp_dt or exp_dt <= _utc_now():
            raise PermissionError("Hospital institutional credential has expired.")
        if approver_id in (hosp["submitted_by"], hosp["verified_by"]):
            raise PermissionError("Independent activation approval required (must differ from submitter and verifier).")

        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("UPDATE hospital_identities SET status = 'ACTIVE', activated_by = ?, activated_at = ?, updated_at = ? WHERE hospital_id = ?;", (approver_id, now, now, hid))
            self._audit(conn, "HOSPITAL_ACTIVATED", hid, "ACTIVE", {}, approver_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_hospital(hid)

    def renew_hospital_credential(self, hospital_id: str, new_expires_at: str, reviewer_id: str) -> Dict[str, Any]:
        if self.site.hospital:
            raise ValueError("Use independent institutional verification and activation for renewal.")
        hid = str(hospital_id).strip().upper()
        exp_dt = _parse_iso(new_expires_at)
        if not exp_dt or exp_dt <= _utc_now():
            raise ValueError("New expiry must be a future timestamp.")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            cur = conn.execute("UPDATE hospital_identities SET credential_expires_at = ?, updated_at = ? WHERE hospital_id = ?;", (exp_dt.isoformat(), now, hid))
            if cur.rowcount == 0:
                raise ValueError(f"Unknown hospital: {hid}")
            self._audit(conn, "HOSPITAL_CREDENTIAL_RENEWED", hid, "RENEWED", {"expires_at": exp_dt.isoformat()}, reviewer_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_hospital(hid)

    def set_hospital_status(self, hospital_id: str, new_status: str, reason: str, actor_id: str) -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        st = str(new_status).strip().upper()
        if st not in ("SUSPENDED", "REVOKED"):
            raise ValueError("Use verify/activate for onboarding; set_hospital_status accepts SUSPENDED or REVOKED.")
        hosp = self.get_hospital(hid)
        if not hosp:
            raise ValueError(f"Unknown hospital: {hid}")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("UPDATE hospital_identities SET status = ?, suspension_reason = ?, updated_at = ? WHERE hospital_id = ?;", (st, reason, now, hid))
            if st == "REVOKED":
                conn.execute("INSERT OR IGNORE INTO revoked_identities (target_value, target_type, hospital_id, reason, revoked_by, revoked_at) VALUES (?, 'NODE_ADDRESS', ?, ?, ?, ?);", (hosp["node_address"].lower(), hid, reason, actor_id, now))
                if hosp.get("cert_serial"):
                    conn.execute("INSERT OR IGNORE INTO revoked_identities (target_value, target_type, hospital_id, reason, revoked_by, revoked_at) VALUES (?, 'CERT_SERIAL', ?, ?, ?, ?);", (hosp["cert_serial"], hid, reason, actor_id, now))
            self._audit(conn, "HOSPITAL_STATUS_CHANGED", hid, st, {"reason": reason}, actor_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_hospital(hid)

    def submit_hospital_appeal(self, hospital_id: str, note: str, actor_id: str) -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        hosp = self.get_hospital(hid)
        if not hosp:
            raise ValueError(f"Unknown hospital: {hid}")
        if hosp["status"] not in ("SUSPENDED", "REVOKED"):
            raise ValueError("Appeals are only permitted for SUSPENDED or REVOKED hospitals.")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("UPDATE hospital_identities SET appeal_status = 'PENDING', appeal_note = ?, updated_at = ? WHERE hospital_id = ?;", (str(note)[:500], now, hid))
            self._audit(conn, "HOSPITAL_APPEAL_SUBMITTED", hid, "PENDING", {"note": str(note)[:500]}, actor_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_hospital(hid)

    def resolve_hospital_appeal(self, hospital_id: str, reinstate: bool, note: str, reviewer_id: str) -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        hosp = self.get_hospital(hid)
        if not hosp:
            raise ValueError(f"Unknown hospital: {hid}")
        if hosp["status"] == "REVOKED" and reinstate:
            raise PermissionError("Revoked hospitals cannot be directly reinstated via appeal; full re-onboarding required.")
        if self.site.hospital and reinstate and (hosp["status"] != "SUSPENDED" or not hosp["verified_by"]):
            raise PermissionError("Only a previously verified suspended institution can be reinstated.")
        new_status = "VERIFIED" if reinstate else hosp["status"]
        appeal_st = "APPROVED" if reinstate else "REJECTED"
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("UPDATE hospital_identities SET status = ?, appeal_status = ?, appeal_note = ?, updated_at = ? WHERE hospital_id = ?;", (new_status, appeal_st, str(note)[:500], now, hid))
            self._audit(conn, "HOSPITAL_APPEAL_RESOLVED", hid, appeal_st, {"new_status": new_status, "note": str(note)[:500]}, reviewer_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_hospital(hid)

    def is_hospital_node_authorized(
        self, hospital_id: str, node_address: str,
        cert_serial: Optional[str] = None, require_cert: bool = False,
    ) -> Dict[str, Any]:
        try:
            hosp = self.get_hospital(hospital_id)
        except Exception as exc:
            return {"authorized": False, "reason": f"Identity registry unavailable (fail-closed): {exc}"}
        if not hosp:
            return {"authorized": False, "reason": "Unknown hospital."}
        if hosp["status"] != "ACTIVE":
            return {"authorized": False, "reason": f"Hospital status is {hosp['status']} (must be ACTIVE)."}
        if not hosp.get("verified_by") or not hosp.get("verified_at"):
            return {"authorized": False, "reason": "Hospital lacks independent verification metadata."}
        exp_dt = _parse_iso(hosp["credential_expires_at"])
        if not exp_dt or exp_dt <= _utc_now():
            return {"authorized": False, "reason": "Hospital credential expired."}
        if hosp["node_address"].lower() != str(node_address or "").lower():
            return {"authorized": False, "reason": "Node address spoofing detected (mismatch with authoritative registry)."}
        if require_cert and not cert_serial:
            return {"authorized": False, "reason": "Client certificate serial required."}
        if cert_serial and hosp.get("cert_serial") and str(cert_serial).lower() != str(hosp["cert_serial"]).lower():
            return {"authorized": False, "reason": "Client certificate serial does not match registered hospital node."}
        if hosp.get("cert_expires_at"):
            cexp_dt = _parse_iso(hosp["cert_expires_at"])
            if not cexp_dt or cexp_dt <= _utc_now():
                return {"authorized": False, "reason": "Hospital client certificate expired."}
        conn = None
        try:
            conn = self._connect()
            rev = conn.execute("SELECT target_value FROM revoked_identities WHERE LOWER(target_value) = LOWER(?);", (str(node_address or ""),)).fetchone()
            if rev:
                return {"authorized": False, "reason": "Hospital node identity is revoked."}
            if cert_serial:
                crev = conn.execute("SELECT target_value FROM revoked_identities WHERE LOWER(target_value) = LOWER(?);", (str(cert_serial),)).fetchone()
                if crev:
                    return {"authorized": False, "reason": "Hospital client certificate is revoked."}
        except Exception as exc:
            return {"authorized": False, "reason": f"Revocation check unavailable (fail-closed): {exc}"}
        finally:
            if conn:
                conn.close()
        return {
            "authorized": True,
            "hospital_id": hosp["hospital_id"],
            "node_address": hosp["node_address"],
            "cert_serial": hosp.get("cert_serial"),
        }

    def verify_hospital_node_challenge(self, hospital_id: str, challenge_nonce: str, signature_hex: str,
                                       cert_serial: Optional[str] = None) -> Dict[str, Any]:
        """Cryptographic ECDSA challenge-response verification against authoritative node identity."""
        from eth_account.messages import encode_defunct
        if not challenge_nonce or not signature_hex:
            return {"authorized": False, "reason": "Challenge nonce and signature are required."}
        try:
            msg = encode_defunct(text=f"SHC-NODE-AUTH:{hospital_id.strip().upper()}:{challenge_nonce}")
            recovered = Account.recover_message(msg, signature=signature_hex)
        except Exception as exc:
            return {"authorized": False, "reason": f"Invalid node challenge signature: {exc}"}
        res = self.is_hospital_node_authorized(hospital_id, recovered, cert_serial=cert_serial)
        res["recovered_address"] = recovered
        return res

    def issue_or_rotate_hospital_cert(
        self, hospital_id: str, actor_id: str, reason: str = "Scheduled rotation",
        overlap_seconds: int = 0, validity_days: int = 365,
    ) -> Dict[str, Any]:
        """
        Issues or rotates a hospital X.509 client certificate.
        - Backs up existing cert/key files on disk.
        - Previous certificate is immediately REVOKED unless `overlap_seconds > 0`
          sets an explicit bounded overlap window.
        - Never logs or returns private key material.
        """
        hid = str(hospital_id).strip().upper()
        hosp = self.get_hospital(hid)
        if not hosp:
            raise ValueError(f"Unknown hospital: {hid}")
        meta = _issue_hospital_client_cert(hid, self.certs_dir, validity_days=validity_days, backup_existing=True)
        now_dt = _utc_now()
        now = now_dt.isoformat()
        old_serial = hosp.get("cert_serial")
        conn = self._connect()
        try:
            if old_serial:
                if int(overlap_seconds) > 0:
                    ov_until = (now_dt + datetime.timedelta(seconds=int(overlap_seconds))).isoformat()
                    conn.execute(
                        "UPDATE hospital_certificates SET status = 'OVERLAP', overlap_until = ? WHERE LOWER(cert_serial) = LOWER(?);",
                        (ov_until, old_serial),
                    )
                else:
                    conn.execute(
                        "UPDATE hospital_certificates SET status = 'REVOKED', revoked_at = ?, revoked_by = ?, revoked_reason = ? WHERE LOWER(cert_serial) = LOWER(?);",
                        (now, actor_id, f"Rotated: {reason}", old_serial),
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO revoked_identities (target_value, target_type, hospital_id, reason, revoked_by, revoked_at) VALUES (?, 'CERT_SERIAL', ?, ?, ?, ?);",
                        (old_serial, hid, f"Rotated: {reason}", actor_id, now),
                    )
            conn.execute("""
                INSERT OR REPLACE INTO hospital_certificates (
                    cert_serial, hospital_id, cert_fingerprint, status, issued_at, expires_at
                ) VALUES (?, ?, ?, 'ACTIVE', ?, ?);
            """, (meta["cert_serial"], hid, meta["cert_fingerprint"], now, meta["cert_expires_at"]))
            conn.execute("""
                UPDATE hospital_identities
                SET cert_serial = ?, cert_fingerprint = ?, cert_expires_at = ?, updated_at = ?
                WHERE hospital_id = ?;
            """, (meta["cert_serial"], meta["cert_fingerprint"], meta["cert_expires_at"], now, hid))
            self._audit(conn, "HOSPITAL_CERT_ROTATED", hid, "ROTATED", {
                "old_serial": old_serial, "new_serial": meta["cert_serial"],
                "overlap_seconds": int(overlap_seconds), "reason": reason,
            }, actor_id)
            conn.commit()
        finally:
            conn.close()
        return {
            "hospital_id": hid,
            "cert_path": meta["cert_path"],
            "cert_serial": meta["cert_serial"],
            "cert_fingerprint": meta["cert_fingerprint"],
            "cert_expires_at": meta["cert_expires_at"],
            "old_cert_serial": old_serial,
            "overlap_seconds": int(overlap_seconds),
        }

    def revoke_certificate(self, cert_serial: str, hospital_id: str, reason: str, actor_id: str) -> Dict[str, Any]:
        hid = str(hospital_id).strip().upper()
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute(
                "INSERT OR IGNORE INTO revoked_identities (target_value, target_type, hospital_id, reason, revoked_by, revoked_at) VALUES (?, 'CERT_SERIAL', ?, ?, ?, ?);",
                (cert_serial, hid, reason, actor_id, now),
            )
            conn.execute(
                "UPDATE hospital_certificates SET status = 'REVOKED', revoked_at = ?, revoked_by = ?, revoked_reason = ? WHERE LOWER(cert_serial) = LOWER(?);",
                (now, actor_id, reason, cert_serial),
            )
            self._audit(conn, "HOSPITAL_CERT_REVOKED", hid, "REVOKED", {"cert_serial": cert_serial, "reason": reason}, actor_id)
            conn.commit()
        finally:
            conn.close()
        return {"hospital_id": hid, "cert_serial": cert_serial, "status": "REVOKED"}

    def is_certificate_authorized(self, hospital_id: str, cert_serial: str) -> Dict[str, Any]:
        """Authoritative mTLS peer certificate check (bound to hospital + expiry + revocation + rotation overlap)."""
        if not hospital_id or not cert_serial:
            return {"authorized": False, "reason": "Missing hospital_id or certificate serial."}
        try:
            hosp = self.get_hospital(hospital_id)
        except Exception as exc:
            return {"authorized": False, "reason": f"Identity registry unavailable (fail-closed): {exc}"}
        if not hosp:
            return {"authorized": False, "reason": "Unknown hospital for client certificate."}
        if hosp["status"] != "ACTIVE":
            return {"authorized": False, "reason": f"Hospital status is {hosp['status']} (must be ACTIVE)."}
        if not hosp.get("verified_by") or not hosp.get("verified_at"):
            return {"authorized": False, "reason": "Hospital lacks independent verification metadata."}
        hexp = _parse_iso(hosp["credential_expires_at"])
        if not hexp or hexp <= _utc_now():
            return {"authorized": False, "reason": "Hospital credential expired."}

        conn = None
        try:
            conn = self._connect()
            rev_node = conn.execute(
                "SELECT 1 FROM revoked_identities WHERE LOWER(target_value) = LOWER(?);",
                (str(hosp["node_address"] or ""),),
            ).fetchone()
            if rev_node:
                return {"authorized": False, "reason": "Hospital node identity is revoked."}
            rev_cert = conn.execute(
                "SELECT 1 FROM revoked_identities WHERE LOWER(target_value) = LOWER(?);",
                (str(cert_serial),),
            ).fetchone()
            if rev_cert:
                return {"authorized": False, "reason": "Client certificate is revoked."}

            cert_row = conn.execute(
                "SELECT * FROM hospital_certificates WHERE LOWER(cert_serial) = LOWER(?);",
                (str(cert_serial),),
            ).fetchone()
        except Exception as exc:
            return {"authorized": False, "reason": f"Certificate check unavailable (fail-closed): {exc}"}
        finally:
            if conn:
                conn.close()

        if cert_row:
            if str(cert_row["hospital_id"]).upper() != str(hospital_id).strip().upper():
                return {"authorized": False, "reason": "Certificate belongs to a different hospital."}
            cexp = _parse_iso(cert_row["expires_at"])
            if not cexp or cexp <= _utc_now():
                return {"authorized": False, "reason": "Hospital client certificate expired."}
            if cert_row["status"] == "REVOKED":
                return {"authorized": False, "reason": "Hospital client certificate is revoked."}
            if cert_row["status"] == "OVERLAP":
                ov = _parse_iso(cert_row["overlap_until"])
                if not ov or ov <= _utc_now():
                    return {"authorized": False, "reason": "Rotated certificate overlap period expired."}
            elif cert_row["status"] != "ACTIVE":
                return {"authorized": False, "reason": f"Certificate status is {cert_row['status']}."}
            return {"authorized": True, "hospital_id": hosp["hospital_id"], "cert_serial": cert_row["cert_serial"], "node_address": hosp["node_address"]}

        # Backward compatibility for certs created directly on hospital_identities before hospital_certificates table
        if not hosp.get("cert_serial") or str(hosp["cert_serial"]).lower() != str(cert_serial).lower():
            return {"authorized": False, "reason": "Client certificate serial is not bound to this hospital."}
        if hosp.get("cert_expires_at"):
            cexp = _parse_iso(hosp["cert_expires_at"])
            if not cexp or cexp <= _utc_now():
                return {"authorized": False, "reason": "Hospital client certificate expired."}
        return {"authorized": True, "hospital_id": hosp["hospital_id"], "cert_serial": hosp["cert_serial"], "node_address": hosp["node_address"]}

    def discover_active_verified_hospitals(self) -> List[Dict[str, Any]]:
        """Dynamic discovery for Flower launcher (replaces hardcoded 4-hospital list!)."""
        now = _utc_now()
        out = []
        for h in self.list_hospitals():
            self.site.require(h["hospital_id"])
            if h["status"] != "ACTIVE":
                continue
            exp_dt = _parse_iso(h["credential_expires_at"])
            if exp_dt and exp_dt > now:
                out.append(h)
        return out

    def get_hospital(self, hospital_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM hospital_identities WHERE hospital_id = ?;", (str(hospital_id).strip().upper(),)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def list_hospitals(self) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            return [dict(r) for r in conn.execute("SELECT * FROM hospital_identities ORDER BY created_at ASC;").fetchall()]
        finally:
            conn.close()

    # ==========================================
    # B. DOCTOR & CMO IDENTITY VERIFICATION
    # ==========================================
    def submit_doctor_identity(
        self, doctor_id: str, doctor_name: str, hospital_id: str,
        medical_reg_no: str, registration_council: str, specialty: str,
        evidence_doc_sha256: str, submitted_by: str,
    ) -> Dict[str, Any]:
        self.site.require(hospital_id)
        hid = str(hospital_id).strip().upper()
        if not self.get_hospital(hid):
            raise ValueError(f"Hospital '{hid}' does not exist in authoritative registry.")
        reg = str(medical_reg_no or "").strip().upper()
        if not LICENCE_REGEX.match(reg):
            raise ValueError("Invalid medical registration number format (no fake/blank licences allowed).")
        ev_hash = str(evidence_doc_sha256 or "").strip().lower()
        if not re.fullmatch(r"(0x)?[0-9a-f]{64}", ev_hash):
            raise ValueError("Valid SHA-256 medical credential evidence hash is required.")

        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            # STRICTLY is_verified=0 and affiliation_verified=0 by default!
            conn.execute("""
                INSERT INTO doctor_identities (
                    doctor_id, doctor_name, hospital_id, medical_reg_no, registration_council,
                    specialty, evidence_doc_sha256, status, is_verified, affiliation_verified,
                    submitted_by, is_cmo, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING_VERIFICATION', 0, 0, ?, 0, ?, ?);
            """, (doctor_id.strip(), doctor_name.strip(), hid, reg, registration_council.strip(), specialty.strip(), ev_hash, submitted_by, now, now))
            self._audit(conn, "DOCTOR_SUBMITTED", doctor_id, "PENDING_VERIFICATION", {"hospital_id": hid, "reg_no": reg}, submitted_by)
            conn.commit()
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise ValueError(f"Duplicate doctor identity or medical registration number: {exc}") from exc
        finally:
            conn.close()
        return self.get_doctor(doctor_id)

    def verify_doctor_identity(
        self, doctor_id: str, verifier_id: str, verification_source: str,
        credential_expires_at: str, verify_affiliation: bool = False,
        expected_hospital_id: Optional[str] = None,
        review_reason: str = "", evidence_doc_ref: str = "",
    ) -> Dict[str, Any]:
        doc = self.get_doctor(doctor_id)
        if not doc:
            raise ValueError(f"Unknown doctor: {doctor_id}")
        if verifier_id == doc["submitted_by"] or verifier_id == doctor_id:
            raise PermissionError("Self-verification prohibited.")
        if expected_hospital_id and expected_hospital_id.strip().upper() != doc["hospital_id"]:
            raise PermissionError(f"Hospital affiliation mismatch (expected {expected_hospital_id}, registered {doc['hospital_id']}).")
        exp_dt = _parse_iso(credential_expires_at)
        if not exp_dt or exp_dt <= _utc_now():
            raise ValueError("credential_expires_at must be a future timestamp.")

        self.site.require(doc["hospital_id"])
        if self.site.hospital:
            if verification_source not in ("manual_document_review", "authoritative_registry_api"):
                raise ValueError("Choose a supported verification method.")
            if not review_reason.strip() or not evidence_doc_ref.strip():
                raise ValueError("A review reason and a protected evidence reference are required.")
            if doc["status"] in ("REVOKED", "SUSPENDED"):
                raise PermissionError("Suspended or revoked credentials require separate resolution.")
        ext_res = self.external_adapter.verify_doctor_registration(doc["doctor_name"], doc["medical_reg_no"], doc["registration_council"])
        if verification_source == "authoritative_registry_api" and not ext_res.get("verified"):
            raise RuntimeError(ext_res.get("message", "External medical council verification unavailable."))

        now = _utc_now().isoformat()
        is_auth_api = (verification_source == "authoritative_registry_api" and bool(ext_res.get("verified")))
        conn = self._connect()
        try:
            conn.execute("""
                UPDATE doctor_identities
                SET status = 'VERIFIED', is_verified = 1, verified_by = ?,
                    verification_source = ?, verified_at = ?, credential_expires_at = ?,
                    affiliation_verified = ?, affiliation_verified_by = ?, updated_at = ?
                WHERE doctor_id = ?;
            """, (verifier_id, verification_source, now, exp_dt.isoformat(), 1 if verify_affiliation else doc["affiliation_verified"], verifier_id if verify_affiliation else doc["affiliation_verified_by"], now, doctor_id))
            self._record_review(
                conn, "DOCTOR", doctor_id, evidence_doc_ref, doc["evidence_doc_sha256"],
                verifier_id, review_reason, "VERIFIED", verification_source,
                str(ext_res.get("status", "UNKNOWN")), is_auth_api,
            )
            self._audit(conn, "DOCTOR_VERIFIED", doctor_id, "VERIFIED", {
                "source": verification_source, "affiliation_verified": bool(verify_affiliation),
                "external_status": ext_res.get("status"),
                "is_authoritative_licence_verified": is_auth_api,
                "review_reason": review_reason,
            }, verifier_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_doctor(doctor_id)

    def has_clinical_privileges(self, doctor_id: str, hospital_id: str) -> Dict[str, Any]:
        doc = self.get_doctor(doctor_id)
        if not doc:
            return {"allowed": False, "reason": "Doctor not registered."}
        if doc["hospital_id"] != hospital_id.strip().upper():
            return {"allowed": False, "reason": "Wrong hospital affiliation."}
        if not doc["is_verified"] or doc["status"] != "VERIFIED":
            return {"allowed": False, "reason": f"Doctor not verified (status={doc['status']})."}
        if not doc["affiliation_verified"]:
            return {"allowed": False, "reason": "Hospital employment/affiliation not independently verified."}
        exp_dt = _parse_iso(doc["credential_expires_at"])
        if not exp_dt or exp_dt <= _utc_now():
            conn = self._connect()
            try:
                conn.execute("UPDATE doctor_identities SET status = 'EXPIRED', is_verified = 0, updated_at = ? WHERE doctor_id = ?;", (_utc_now().isoformat(), doctor_id))
                conn.commit()
            finally:
                conn.close()
            return {"allowed": False, "reason": "Medical licence expired (suspended automatically)."}
        return {"allowed": True, "is_cmo": bool(doc["is_cmo"])}

    def _check_site_signer(self, address):
        if not self.site.hospital:
            return
        if not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-fA-F]{40}", address) or int(address, 16) == 0:
            raise ValueError("Provide a valid nonzero public signer address.")
        conn = self._connect()
        try:
            if conn.execute("""SELECT 1 FROM revoked_identities WHERE LOWER(target_value)=LOWER(?)
                               UNION SELECT 1 FROM doctor_identities WHERE LOWER(cmo_signer_address)=LOWER(?)
                               UNION SELECT 1 FROM hospital_identities WHERE LOWER(node_address)=LOWER(?)""",
                            (address, address, address)).fetchone():
                raise ValueError("Use a distinct, unrevoked signer address.")
        finally:
            conn.close()

    def authorize_cmo(self, doctor_id: str, hospital_id: str, signer_address: str, verifier_id: str) -> Dict[str, Any]:
        self._check_site_signer(signer_address)
        if self.site.hospital and any(d["is_cmo"] for d in self.list_doctors(hospital_id=hospital_id)):
            raise ValueError("Revoke the existing CMO grant or rotate its signer first.")
        priv = self.has_clinical_privileges(doctor_id, hospital_id)
        if not priv["allowed"]:
            raise PermissionError(f"Cannot authorize CMO: {priv['reason']}")
        if verifier_id == doctor_id:
            raise PermissionError("CMO self-authorization prohibited.")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("""
                UPDATE doctor_identities
                SET is_cmo = 1, cmo_signer_address = ?, cmo_verified_by = ?, cmo_verified_at = ?, updated_at = ?
                WHERE doctor_id = ?;
            """, (signer_address, verifier_id, now, now, doctor_id))
            self._audit(conn, "CMO_AUTHORIZED", doctor_id, "AUTHORIZED", {"hospital_id": hospital_id, "signer": signer_address}, verifier_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_doctor(doctor_id)

    def revoke_cmo_authority(self, doctor_id: str, reason: str, actor_id: str) -> Dict[str, Any]:
        doc = self.get_doctor(doctor_id)
        if not doc:
            raise ValueError(f"Unknown doctor: {doctor_id}")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            if doc.get("cmo_signer_address"):
                conn.execute("INSERT OR IGNORE INTO revoked_identities (target_value, target_type, hospital_id, reason, revoked_by, revoked_at) VALUES (?, 'CMO_SIGNER', ?, ?, ?, ?);", (doc["cmo_signer_address"].lower(), doc["hospital_id"], reason, actor_id, now))
            conn.execute("UPDATE doctor_identities SET is_cmo = 0, updated_at = ? WHERE doctor_id = ?;", (now, doctor_id))
            self._audit(conn, "CMO_AUTHORITY_REVOKED", doctor_id, "REVOKED", {"reason": reason}, actor_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_doctor(doctor_id)

    def verify_cmo_authorization_detailed(
        self, doctor_id: str, hospital_id: str, signer_address: str,
    ) -> Dict[str, Any]:
        """
        Strict fail-closed CMO verification.
        Checks existence, verification, hospital affiliation, licence expiry,
        CMO flag, independent CMO approval metadata, signer match, and revocation list.
        """
        hid = str(hospital_id or "").strip().upper()
        did = str(doctor_id or "").strip()
        if not did or not hid:
            return {"authorized": False, "reason": "Missing CMO doctor_id or hospital_id."}
        try:
            doc = self.get_doctor(did)
        except Exception as exc:
            return {"authorized": False, "reason": f"Identity registry unavailable during CMO lookup (fail-closed): {exc}"}
        if not doc:
            return {"authorized": False, "reason": f"CMO '{did}' does not exist in IdentityTrustRegistry."}
        if doc["hospital_id"].upper() != hid:
            return {"authorized": False, "reason": f"CMO '{did}' belongs to '{doc['hospital_id']}', not '{hid}'."}
        if doc["status"] != "VERIFIED" or not doc["is_verified"]:
            return {"authorized": False, "reason": f"CMO '{did}' is not verified (status={doc['status']})."}
        if not doc["affiliation_verified"]:
            return {"authorized": False, "reason": f"CMO '{did}' hospital affiliation is not independently verified."}
        exp_dt = _parse_iso(doc["credential_expires_at"])
        if not exp_dt or exp_dt <= _utc_now():
            conn = self._connect()
            try:
                conn.execute("UPDATE doctor_identities SET status = 'EXPIRED', is_verified = 0, updated_at = ? WHERE doctor_id = ?;", (_utc_now().isoformat(), did))
                conn.commit()
            finally:
                conn.close()
            return {"authorized": False, "reason": f"CMO '{did}' credentials expired (auto-suspended)."}
        if not doc["is_cmo"]:
            return {"authorized": False, "reason": f"Doctor '{did}' does not hold active CMO authority."}
        if not doc.get("cmo_verified_by") or not doc.get("cmo_verified_at"):
            return {"authorized": False, "reason": f"CMO '{did}' lacks independent CMO authorization metadata."}
        if not signer_address or str(doc.get("cmo_signer_address") or "").lower() != str(signer_address).lower():
            return {"authorized": False, "reason": f"CMO signer address mismatch for '{did}'."}
        conn = None
        try:
            conn = self._connect()
            rev = conn.execute(
                "SELECT 1 FROM revoked_identities WHERE LOWER(target_value) = LOWER(?);",
                (str(signer_address),),
            ).fetchone()
            if rev:
                return {"authorized": False, "reason": f"CMO signer key for '{did}' is revoked."}
        except Exception as exc:
            return {"authorized": False, "reason": f"CMO revocation check failed (fail-closed): {exc}"}
        finally:
            if conn:
                conn.close()
        return {"authorized": True, "doctor_id": did, "hospital_id": hid, "signer_address": doc["cmo_signer_address"]}

    def is_cmo_authorized(self, doctor_id: str, hospital_id: str, signer_address: str) -> bool:
        return bool(self.verify_cmo_authorization_detailed(doctor_id, hospital_id, signer_address)["authorized"])

    def resolve_hospital_fl_identities(self, hospital_id: str, doctor_id: Optional[str] = None) -> Dict[str, Any]:
        """
        Dynamically resolves authoritative (hospital, node, attending doctor, CMO) identities
        from IdentityTrustRegistry — zero hardcoded mappings, zero default fallbacks.
        Rejects missing, unverified, expired, suspended, revoked, or ambiguous mappings.
        """
        hid = str(hospital_id or "").strip().upper()
        hosp = self.get_hospital(hid)
        if not hosp:
            raise ValueError(f"Hospital '{hid}' is not registered in IdentityTrustRegistry.")
        if hosp["status"] != "ACTIVE":
            raise PermissionError(f"Hospital '{hid}' is not ACTIVE (status={hosp['status']}).")
        hexp = _parse_iso(hosp["credential_expires_at"])
        if not hexp or hexp <= _utc_now():
            raise PermissionError(f"Hospital '{hid}' institutional credential has expired.")

        docs = self.list_doctors(hospital_id=hid)
        valid_cmos = []
        valid_attending = []
        for d in docs:
            priv = self.has_clinical_privileges(d["doctor_id"], hid)
            if not priv["allowed"]:
                continue
            if d["is_cmo"]:
                if self.verify_cmo_authorization_detailed(d["doctor_id"], hid, d.get("cmo_signer_address") or "")["authorized"]:
                    valid_cmos.append(d)
            else:
                valid_attending.append(d)

        if len(valid_cmos) == 0:
            raise PermissionError(f"No verified, active CMO found for hospital '{hid}'.")
        if len(valid_cmos) > 1:
            raise ValueError(f"Ambiguous CMO mapping for hospital '{hid}': {len(valid_cmos)} active CMOs registered.")
        cmo = valid_cmos[0]

        if doctor_id:
            chosen = [d for d in valid_attending if d["doctor_id"] == doctor_id]
            if not chosen:
                raise PermissionError(f"Doctor '{doctor_id}' is not a verified, active attending doctor at '{hid}'.")
            attending = chosen[0]
        else:
            if len(valid_attending) == 0:
                raise PermissionError(f"No verified, active attending doctor found for hospital '{hid}'.")
            if len(valid_attending) > 1:
                raise ValueError(
                    f"Ambiguous attending doctor mapping for hospital '{hid}' ({[d['doctor_id'] for d in valid_attending]}); specify --doctor-id explicitly."
                )
            attending = valid_attending[0]

        return {
            "hospital_id": hid,
            "node_address": hosp["node_address"],
            "cert_serial": hosp.get("cert_serial"),
            "doctor_id": attending["doctor_id"],
            "head_doctor_id": cmo["doctor_id"],
            "cmo_signer_address": cmo["cmo_signer_address"],
        }

    def renew_doctor_licence(self, doctor_id: str, new_expires_at: str, verifier_id: str, verification_source: str) -> Dict[str, Any]:
        doc = self.get_doctor(doctor_id)
        if not doc:
            raise ValueError(f"Unknown doctor: {doctor_id}")
        if self.site.hospital:
            raise PermissionError("Use independent doctor verification with current evidence for renewal.")
        if doc["status"] == "REVOKED":
            raise PermissionError("Revoked doctor licences cannot be renewed.")
        if verifier_id == doctor_id:
            raise PermissionError("Self-renewal verification prohibited.")
        exp_dt = _parse_iso(new_expires_at)
        if not exp_dt or exp_dt <= _utc_now():
            raise ValueError("New licence expiry must be a future timestamp.")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("UPDATE doctor_identities SET status = 'VERIFIED', is_verified = 1, verified_by = ?, verification_source = ?, credential_expires_at = ?, updated_at = ? WHERE doctor_id = ?;", (verifier_id, verification_source, exp_dt.isoformat(), now, doctor_id))
            self._audit(conn, "DOCTOR_LICENCE_RENEWED", doctor_id, "VERIFIED", {"expires_at": exp_dt.isoformat(), "source": verification_source}, verifier_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_doctor(doctor_id)

    def set_doctor_status(self, doctor_id: str, new_status: str, reason: str, actor_id: str) -> Dict[str, Any]:
        st = str(new_status).strip().upper()
        if st not in ("SUSPENDED", "REVOKED"):
            raise ValueError("set_doctor_status accepts SUSPENDED or REVOKED.")
        doc = self.get_doctor(doctor_id)
        if not doc:
            raise ValueError(f"Unknown doctor: {doctor_id}")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            conn.execute("UPDATE doctor_identities SET status = ?, is_verified = 0, is_cmo = CASE WHEN ? = 'REVOKED' THEN 0 ELSE is_cmo END, updated_at = ? WHERE doctor_id = ?;", (st, st, now, doctor_id))
            if st == "REVOKED" and doc.get("cmo_signer_address"):
                conn.execute("INSERT OR IGNORE INTO revoked_identities (target_value, target_type, hospital_id, reason, revoked_by, revoked_at) VALUES (?, 'CMO_SIGNER', ?, ?, ?, ?);", (doc["cmo_signer_address"].lower(), doc["hospital_id"], reason, actor_id, now))
            self._audit(conn, "DOCTOR_STATUS_CHANGED", doctor_id, st, {"reason": reason}, actor_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_doctor(doctor_id)

    def rotate_cmo_key(self, doctor_id: str, new_signer_address: str, actor_id: str, reason: str = "Scheduled key rotation") -> Dict[str, Any]:
        doc = self.get_doctor(doctor_id)
        if not doc or not doc["is_cmo"]:
            raise ValueError(f"Doctor '{doctor_id}' is not an active CMO.")
        self._check_site_signer(new_signer_address)
        if actor_id == doctor_id:
            raise PermissionError("Independent approver required for CMO key rotation.")
        now = _utc_now().isoformat()
        conn = self._connect()
        try:
            old_addr = doc.get("cmo_signer_address")
            if old_addr:
                conn.execute("INSERT OR IGNORE INTO revoked_identities (target_value, target_type, hospital_id, reason, revoked_by, revoked_at) VALUES (?, 'CMO_SIGNER', ?, ?, ?, ?);", (old_addr.lower(), doc["hospital_id"], reason, actor_id, now))
            conn.execute("UPDATE doctor_identities SET cmo_signer_address = ?, updated_at = ? WHERE doctor_id = ?;", (new_signer_address, now, doctor_id))
            self._audit(conn, "CMO_KEY_ROTATED", doctor_id, "ROTATED", {"old_signer": old_addr, "new_signer": new_signer_address, "reason": reason}, actor_id)
            conn.commit()
        finally:
            conn.close()
        return self.get_doctor(doctor_id)

    def list_doctors(self, hospital_id: Optional[str] = None) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            if hospital_id:
                rows = conn.execute("SELECT * FROM doctor_identities WHERE hospital_id = ? ORDER BY created_at ASC;", (hospital_id.strip().upper(),)).fetchall()
            else:
                rows = conn.execute("SELECT * FROM doctor_identities ORDER BY created_at ASC;").fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()

    def get_doctor(self, doctor_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM doctor_identities WHERE doctor_id = ?;", (doctor_id,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    # ==========================================
    # E. ATOMIC ORCHESTRATION & RECONCILIATION
    # ==========================================
    def sync_hospital_across_systems(self, hospital_id: str, hospital_db_manager=None,
                                     governance_service=None, blockchain_ledger=None,
                                     db_service=None) -> Dict[str, Any]:
        """
        Synchronizes a VERIFIED/ACTIVE hospital across MySQL, isolated SQLite DB, Governance DB,
        and Blockchain — recording exact per-system status in `reconciliation_log`.
        NEVER claims on-chain or MySQL sync succeeded if the target is offline.
        """
        hid = str(hospital_id).strip().upper()
        hosp = self.get_hospital(hid)
        if not hosp:
            raise ValueError(f"Unknown hospital: {hid}")
        if hosp["status"] not in ("VERIFIED", "ACTIVE"):
            raise PermissionError("Only VERIFIED or ACTIVE hospitals can be synchronized.")

        results = {}
        conn = self._connect()
        try:
            if db_service is not None:
                if getattr(db_service, "is_connected", False):
                    if not db_service.get_hospital(hid):
                        db_service.create_hospital(hid, hosp["hospital_name"], city="Verified Node", node_id=f"Hospital-Node-{hid}", eth_address=hosp["node_address"])
                    results["mysql_db"] = {"synced": True}
                    self._reconcile(conn, "HOSPITAL", hid, "MYSQL_CENTRAL_DB", "SYNCED", hosp["status"])
                else:
                    results["mysql_db"] = {"synced": False, "status": "PENDING_MYSQL_SYNC"}
                    self._reconcile(conn, "HOSPITAL", hid, "MYSQL_CENTRAL_DB", "PENDING_MYSQL_SYNC", "MySQL offline")
            if hospital_db_manager is not None:
                p = hospital_db_manager.ensure_hospital_db(hid)
                results["hospital_db"] = {"synced": True, "path": os.path.basename(p)}
                self._reconcile(conn, "HOSPITAL", hid, "HOSPITAL_SQLITE_DB", "SYNCED", os.path.basename(p))
            if governance_service is not None:
                existing = governance_service.get_hospital(hid)
                if not existing:
                    governance_service.register_hospital(
                        hid, hosp["hospital_name"],
                        node_address=hosp["node_address"],
                        activate=(hosp["status"] == "ACTIVE"),
                        actor_id="identity_registry_sync",
                    )
                elif existing["status"] != hosp["status"] and hosp["status"] in ("ACTIVE", "SUSPENDED", "REVOKED"):
                    governance_service.set_hospital_status(hid, hosp["status"], "Synced from authoritative identity registry", "identity_registry_sync")
                results["governance_db"] = {"synced": True}
                self._reconcile(conn, "HOSPITAL", hid, "GOVERNANCE_DB", "SYNCED", hosp["status"])
            if blockchain_ledger is not None:
                id_hash = "0x" + hashlib.sha256(f"{hid}:{hosp['legal_registration_no']}:{hosp['institutional_licence_no']}:{hosp['node_address']}".encode()).hexdigest()
                bc = blockchain_ledger.register_hospital_on_chain(
                    hid, hosp["hospital_name"], id_hash, node_address=hosp["node_address"]
                )
                is_live = bool(bc.get("on_chain", False))
                results["blockchain"] = {"synced": is_live, "tx_hash": bc.get("tx_hash"), "status": "ON_CHAIN" if is_live else "PENDING_CHAIN_SYNC", "error": bc.get("error")}
                conn.execute("UPDATE hospital_identities SET on_chain_synced = ?, on_chain_tx_hash = ? WHERE hospital_id = ?;", (1 if is_live else 0, bc.get("tx_hash"), hid))
                self._reconcile(conn, "HOSPITAL", hid, "ETHEREUM_BLOCKCHAIN", "SYNCED" if is_live else "PENDING_CHAIN_SYNC", str(bc.get("tx_hash") or bc.get("error") or ""))
            conn.commit()
        finally:
            conn.close()
        return {"hospital_id": hid, "sync": results}

    def list_reconciliation_log(self, limit: int = 100) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            return [dict(r) for r in conn.execute("SELECT * FROM reconciliation_log ORDER BY id DESC LIMIT ?;", (int(limit),)).fetchall()]
        finally:
            conn.close()


identity_registry = IdentityTrustRegistry()
