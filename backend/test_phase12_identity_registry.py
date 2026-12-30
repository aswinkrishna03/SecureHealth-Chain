"""
SecureHealth Chain - Phase 12 Unified Identity & Trust Registry Verification Suite
Covers all 14 required real-world identity, node auth, CMO authority, dynamic Flower
discovery, multi-system reconciliation, and audit-chain integrity scenarios.
"""

import datetime
import hashlib
import os
import sqlite3
import sys
import tempfile

from eth_account import Account
from eth_account.messages import encode_defunct

_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_backend = os.path.join(_root, "backend")
_fl = os.path.join(_root, "fl_core")
for p in (_backend, _fl):
    if p not in sys.path:
        sys.path.insert(0, p)

from services.governance_service import GovernanceService
from services.hospital_db_manager import HospitalDatabaseManager
from services.key_manager import HospitalKeyManager
from services.identity_registry import IdentityTrustRegistry
from run_flower_network import discover_hospitals_for_round


class _OfflineLedger:
    def register_hospital_on_chain(self, hospital_id: str, hospital_name: str, hospital_hash: str, node_address=None):
        return {"success": True, "tx_hash": "0xLOCAL_FALLBACK_TX", "on_chain": False}


class _MockLiveMySQL:
    def __init__(self, connected: bool = True):
        self.is_connected = connected
        self.rows = {}

    def get_hospital(self, hospital_id: str):
        return self.rows.get(hospital_id)

    def create_hospital(self, hospital_id: str, hospital_name: str, city: str, node_id=None, eth_address=None):
        self.rows[hospital_id] = {"hospital_id": hospital_id, "hospital_name": hospital_name, "eth_address": eth_address}
        return self.rows[hospital_id]


def _future_iso(days: int = 365) -> str:
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)).isoformat()


def _past_iso(days: int = 2) -> str:
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)).isoformat()


def _sha256(tag: str) -> str:
    return "0x" + hashlib.sha256(tag.encode("utf-8")).hexdigest()


def run_tests():
    passed = 0

    def ok(label: str):
        nonlocal passed
        passed += 1
        print(f" [PASS {passed:02d}] {label}")

    with tempfile.TemporaryDirectory() as tmp:
        reg = IdentityTrustRegistry(
            db_path=os.path.join(tmp, "identity_registry.db"),
            certs_dir=os.path.join(tmp, "certs"),
        )
        gov = GovernanceService(db_path=os.path.join(tmp, "governance.db"))
        gov.set_quorum_policy(min_participants=2, min_ratio=0.5, max_participants=50, required_approvals_per_update=2, actor_id="sys")
        km = HospitalKeyManager(keystore_dir=os.path.join(tmp, "keystore"))
        hdb = HospitalDatabaseManager(root_dir=os.path.join(tmp, "hospitals"), key_manager=km)

        # 1. Fake / invalid hospital rejected
        try:
            reg.submit_hospital_onboarding("HOSP-FAKE", "   ", "BAD", "X", _sha256("fake"), "submitter-1", issue_cert=False)
            raise AssertionError("Fake hospital should fail")
        except ValueError:
            ok("Fake/invalid hospital onboarding rejected")

        # 2. Missing/invalid institutional evidence SHA-256 rejected
        try:
            reg.submit_hospital_onboarding("HOSP-NOEV", "No Evidence Hosp", "REG-IND-2026-001", "LIC-HOSP-2026-001", "", "submitter-1", issue_cert=False)
            raise AssertionError("Missing evidence hash should fail")
        except ValueError:
            ok("Missing institutional evidence SHA-256 rejected")

        # 3. Duplicate hospital identity rejected (ID, legal reg no, institutional licence no)
        acct_h1 = Account.create()
        h1 = reg.submit_hospital_onboarding(
            "HOSP-ALPHA-01", "Alpha Medical Center", "REG-ALP-2026-001", "LIC-ALP-2026-001",
            _sha256("alpha-doc"), "onboarder-1", node_address=acct_h1.address, issue_cert=True,
        )
        assert h1["status"] == "PENDING_VERIFICATION" and h1["cert_serial"]
        for bad_args in [
            ("HOSP-ALPHA-01", "REG-DIFF-001", "LIC-DIFF-001"),
            ("HOSP-DIFF-01", "REG-ALP-2026-001", "LIC-DIFF-002"),
            ("HOSP-DIFF-02", "REG-DIFF-003", "LIC-ALP-2026-001"),
        ]:
            try:
                reg.submit_hospital_onboarding(bad_args[0], "Dup Hosp", bad_args[1], bad_args[2], _sha256("dup"), "onboarder-2", issue_cert=False)
                raise AssertionError(f"Duplicate should fail: {bad_args}")
            except ValueError:
                pass
        ok("Duplicate hospital identity (ID/reg/licence) rejected")

        # External authoritative API fails closed honestly (no fake verification!)
        try:
            reg.verify_hospital_identity("HOSP-ALPHA-01", "verifier-1", "authoritative_registry_api", _future_iso())
            raise AssertionError("Unconfigured external API must fail closed")
        except RuntimeError as exc:
            assert "manual document verification" in str(exc).lower()
        # Independent verifier required
        try:
            reg.verify_hospital_identity("HOSP-ALPHA-01", "onboarder-1", "manual_document_review", _future_iso())
            raise AssertionError("Self-verification must fail")
        except PermissionError:
            pass
        reg.verify_hospital_identity("HOSP-ALPHA-01", "verifier-1", "manual_document_review", _future_iso())
        # Independent approver required for activation
        try:
            reg.activate_hospital("HOSP-ALPHA-01", "verifier-1")
            raise AssertionError("Verifier cannot also activate hospital")
        except PermissionError:
            pass
        reg.activate_hospital("HOSP-ALPHA-01", "approver-1")
        ok("External API fails closed & independent hospital verify/activate separation enforced")

        # 4. Invalid doctor licence rejected; is_verified=False & affiliation_verified=False by default
        try:
            reg.submit_doctor_identity("DOC-BAD", "Dr. Fake", "HOSP-ALPHA-01", "bad!", "NMC", "Cardiology", _sha256("doc"), "hr-1")
            raise AssertionError("Malformed doctor licence should fail")
        except ValueError:
            pass
        doc_pending = reg.submit_doctor_identity(
            "DOC-ALP-1", "Dr. Meera Rao", "HOSP-ALPHA-01", "NMC-KA-2019-44210", "Karnataka Medical Council",
            "Cardiology", _sha256("meera-cert"), "hr-1",
        )
        assert doc_pending["is_verified"] == 0 and doc_pending["affiliation_verified"] == 0
        assert reg.has_clinical_privileges("DOC-ALP-1", "HOSP-ALPHA-01")["allowed"] is False
        ok("Invalid doctor licence rejected & unverified doctor defaults to no privileges")

        # 5. Wrong hospital affiliation rejected (verify_doctor_identity & has_clinical_privileges)
        try:
            reg.verify_doctor_identity("DOC-ALP-1", "verifier-1", "manual_document_review", _future_iso(), verify_affiliation=True, expected_hospital_id="HOSP-OTHER")
            raise AssertionError("Mismatched hospital affiliation must fail")
        except PermissionError:
            pass
        reg.verify_doctor_identity("DOC-ALP-1", "verifier-1", "manual_document_review", _future_iso(), verify_affiliation=True, expected_hospital_id="HOSP-ALPHA-01")
        assert reg.has_clinical_privileges("DOC-ALP-1", "HOSP-ALPHA-01")["allowed"] is True
        assert reg.has_clinical_privileges("DOC-ALP-1", "HOSP-BETA-02")["allowed"] is False
        ok("Wrong hospital affiliation rejected")

        # 6. Expired doctor licence auto-suspended
        doc_exp = reg.submit_doctor_identity(
            "DOC-EXP-1", "Dr. Old Lic", "HOSP-ALPHA-01", "NMC-KA-2010-10022", "Karnataka Medical Council",
            "Internal Medicine", _sha256("old-cert"), "hr-1",
        )
        reg.verify_doctor_identity("DOC-EXP-1", "verifier-1", "manual_document_review", _future_iso(1), verify_affiliation=True)
        # Simulate passed expiry directly in SQLite (cannot backdate via verify API)
        conn = sqlite3.connect(reg.db_path)
        conn.execute("UPDATE doctor_identities SET credential_expires_at = ? WHERE doctor_id = 'DOC-EXP-1';", (_past_iso(),))
        conn.commit()
        conn.close()
        priv = reg.has_clinical_privileges("DOC-EXP-1", "HOSP-ALPHA-01")
        assert priv["allowed"] is False and "expired" in priv["reason"].lower()
        assert reg.get_doctor("DOC-EXP-1")["status"] == "EXPIRED"
        assert reg.get_doctor("DOC-EXP-1")["is_verified"] == 0
        ok("Expired doctor licence automatically suspended & loses clinical privileges")

        # 7. Hospital node spoofing rejected (address mismatch, wrong cert serial, forged ECDSA challenge)
        spoof_acct = Account.create()
        assert reg.is_hospital_node_authorized("HOSP-ALPHA-01", spoof_acct.address)["authorized"] is False
        nonce = "challenge-abc-123"
        good_sig = acct_h1.sign_message(encode_defunct(text=f"SHC-NODE-AUTH:HOSP-ALPHA-01:{nonce}")).signature.hex()
        bad_sig = spoof_acct.sign_message(encode_defunct(text=f"SHC-NODE-AUTH:HOSP-ALPHA-01:{nonce}")).signature.hex()
        assert reg.verify_hospital_node_challenge("HOSP-ALPHA-01", nonce, good_sig, cert_serial=h1["cert_serial"])["authorized"] is True
        assert reg.verify_hospital_node_challenge("HOSP-ALPHA-01", nonce, bad_sig, cert_serial=h1["cert_serial"])["authorized"] is False
        assert reg.verify_hospital_node_challenge("HOSP-ALPHA-01", nonce, good_sig, cert_serial="0xDEADBEEF")["authorized"] is False
        ok("Hospital node spoofing & wrong client cert rejected via ECDSA challenge-response")

        # 8. CMO identity spoofing, self-authorization, revocation & key rotation
        cmo_acct = Account.create()
        new_cmo_acct = Account.create()
        try:
            reg.authorize_cmo("DOC-ALP-1", "HOSP-ALPHA-01", cmo_acct.address, verifier_id="DOC-ALP-1")
            raise AssertionError("CMO self-authorization must fail")
        except PermissionError:
            pass
        reg.authorize_cmo("DOC-ALP-1", "HOSP-ALPHA-01", cmo_acct.address, verifier_id="admin-cmo-board")
        assert reg.is_cmo_authorized("DOC-ALP-1", "HOSP-ALPHA-01", cmo_acct.address) is True
        assert reg.is_cmo_authorized("DOC-ALP-1", "HOSP-ALPHA-01", spoof_acct.address) is False
        # Rotate key -> old signer revoked, new signer accepted
        reg.rotate_cmo_key("DOC-ALP-1", new_cmo_acct.address, actor_id="admin-cmo-board")
        assert reg.is_cmo_authorized("DOC-ALP-1", "HOSP-ALPHA-01", cmo_acct.address) is False
        assert reg.is_cmo_authorized("DOC-ALP-1", "HOSP-ALPHA-01", new_cmo_acct.address) is True
        # Revoke CMO authority
        reg.revoke_cmo_authority("DOC-ALP-1", "Board review", actor_id="admin-cmo-board")
        assert reg.is_cmo_authorized("DOC-ALP-1", "HOSP-ALPHA-01", new_cmo_acct.address) is False
        ok("CMO self-authorization, spoofing, key rotation, and revocation enforced")

        # 9. Dynamic registration of >4 hospitals (6 total!)
        for idx in range(2, 7):
            hid = f"HOSP-DYN-0{idx}"
            reg.submit_hospital_onboarding(
                hid, f"Dynamic Hospital {idx}", f"REG-DYN-2026-00{idx}", f"LIC-DYN-2026-00{idx}",
                _sha256(hid), "onboarder-1", issue_cert=False,
            )
            reg.verify_hospital_identity(hid, "verifier-1", "manual_document_review", _future_iso())
            reg.activate_hospital(hid, "approver-1")
        active_all = reg.discover_active_verified_hospitals()
        assert len(active_all) == 6
        ok("More than 4 hospitals (6 total) dynamically registered, verified, and activated")

        # 10. All active hospitals discovered dynamically by Flower launcher helper
        selected, quorum = discover_hospitals_for_round(registry=reg, governance=gov)
        assert len(selected) == 6 and quorum == 3
        ok("Flower launcher dynamically discovered all 6 active verified hospitals (quorum=3)")

        # 11. Suspended hospital excluded from Flower discovery & explicitly blocked if requested
        reg.set_hospital_status("HOSP-DYN-05", "SUSPENDED", "Audit hold", "admin-1")
        selected_after_susp, _ = discover_hospitals_for_round(registry=reg, governance=gov)
        assert "HOSP-DYN-05" not in selected_after_susp and len(selected_after_susp) == 5
        try:
            discover_hospitals_for_round(registry=reg, governance=gov, requested_hospitals=["HOSP-ALPHA-01", "HOSP-DYN-05"])
            raise AssertionError("Suspended hospital must be rejected in requested_hospitals")
        except ValueError:
            pass
        # Appeal workflow: suspended hospital can appeal & be reinstated to VERIFIED (not directly ACTIVE)
        reg.submit_hospital_appeal("HOSP-DYN-05", "Compliance remediation complete", "cmo-5")
        appealed = reg.resolve_hospital_appeal("HOSP-DYN-05", reinstate=True, note="Verified docs", reviewer_id="board-1")
        assert appealed["status"] == "VERIFIED" and appealed["appeal_status"] == "APPROVED"
        ok("Suspended hospital excluded from Flower aggregation & appeal workflow verified")

        # 12. Revoked hospital node & certificate permanently blocked
        reg.set_hospital_status("HOSP-ALPHA-01", "REVOKED", "Key compromise", "secops-1")
        assert reg.is_hospital_node_authorized("HOSP-ALPHA-01", acct_h1.address)["authorized"] is False
        assert reg.is_hospital_node_authorized("HOSP-ALPHA-01", acct_h1.address, cert_serial=h1["cert_serial"])["authorized"] is False
        try:
            reg.resolve_hospital_appeal("HOSP-ALPHA-01", reinstate=True, note="Try bypass", reviewer_id="board-1")
            raise AssertionError("Revoked hospital cannot be directly reinstated")
        except PermissionError:
            pass
        ok("Revoked hospital node & client certificate blocked from FL and direct reinstatement")

        # 13. Registry sync across MySQL, isolated SQLite DB, Governance DB, and Blockchain
        mysql_ok = _MockLiveMySQL(connected=True)
        mysql_off = _MockLiveMySQL(connected=False)
        sync_res = reg.sync_hospital_across_systems(
            "HOSP-DYN-02",
            hospital_db_manager=hdb,
            governance_service=gov,
            blockchain_ledger=_OfflineLedger(),
            db_service=mysql_ok,
        )
        assert sync_res["sync"]["mysql_db"]["synced"] is True
        assert sync_res["sync"]["hospital_db"]["synced"] is True
        assert sync_res["sync"]["governance_db"]["synced"] is True
        assert sync_res["sync"]["blockchain"]["synced"] is False
        assert sync_res["sync"]["blockchain"]["status"] == "PENDING_CHAIN_SYNC"
        assert gov.get_hospital("HOSP-DYN-02")["status"] == "ACTIVE"
        assert mysql_ok.get_hospital("HOSP-DYN-02") is not None
        # Confirm offline MySQL is honestly recorded as PENDING_MYSQL_SYNC
        sync_off = reg.sync_hospital_across_systems("HOSP-DYN-03", db_service=mysql_off)
        assert sync_off["sync"]["mysql_db"]["status"] == "PENDING_MYSQL_SYNC"
        recon = reg.list_reconciliation_log()
        assert any(r["target_system"] == "ETHEREUM_BLOCKCHAIN" and r["sync_status"] == "PENDING_CHAIN_SYNC" for r in recon)
        assert any(r["target_system"] == "MYSQL_CENTRAL_DB" and r["sync_status"] == "PENDING_MYSQL_SYNC" for r in recon)
        ok("Multi-system sync reconciled honestly across MySQL, SQLite, Governance DB & Blockchain")

        # 14. Hash-chained identity audit log valid & detects tampering
        chain = reg.verify_audit_chain()
        assert chain["valid"] is True and chain["checked"] >= 10
        conn = sqlite3.connect(reg.db_path)
        conn.execute("UPDATE identity_audit_events SET outcome = 'TAMPERED' WHERE id = 1;")
        conn.commit()
        conn.close()
        assert reg.verify_audit_chain()["valid"] is False
        ok("Tamper-evident hash-chained identity audit trail validated & catches tampering")

    print("=" * 72)
    print(f" [PHASE 12 SUITE COMPLETE] {passed}/15 tests passed.")
    print("=" * 72)


if __name__ == "__main__":
    run_tests()
