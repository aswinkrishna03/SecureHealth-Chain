"""
SecureHealth Chain - Phase 13 Runtime Identity Enforcement & Hospital Onboarding Tests

Tests run against real SQLite IdentityTrustRegistry, real TenSEAL CKKS ciphertexts,
real EIP-191 ECDSA signatures (node challenge-response + CMO approvals), real X.509
client certs, and StrictVerifiedCKKSFedAvg.validate_and_filter_updates().
NOTE: EVM RPC calls in `blockchain_ledger` are stubbed locally so tests run offline
without Ganache; live Ganache/MySQL testing is reported separately.
"""

import datetime
import hashlib
import json
import os
import secrets
import sqlite3
import sys
import tempfile

import numpy as np
from eth_account import Account
from flwr.common import Code, FitRes, Status, ndarrays_to_parameters

_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_backend = os.path.join(_root, "backend")
_fl = os.path.join(_root, "fl_core")
_scripts = os.path.join(_backend, "scripts")
for p in (_backend, _fl, _scripts):
    if p not in sys.path:
        sys.path.insert(0, p)

import flower_server
from common import (
    NUM_PARAMS,
    ckks_encrypt_vector,
    ckks_hash_ciphertext,
    load_ckks_public_context,
    sign_client_challenge,
    sign_cmo_approval,
)
from bootstrap_existing_hospitals import bootstrap_hospitals
from services.identity_registry import IdentityTrustRegistry

CONTRACT_ADDR = "0x1111111111111111111111111111111111111111"
CHAIN_ID = 1337


class _StubLedger:
    """Offline test stub replacing only Ganache EVM RPC calls."""

    def __init__(self):
        self.contract_address = CONTRACT_ADDR
        self.nodes = {}
        self.cmos = {}

    def get_chain_id(self):
        return CHAIN_ID

    def get_hospital_node_address(self, hospital_id: str):
        return self.nodes.get(hospital_id)

    def get_doctor_signer_address(self, doctor_id: str):
        return self.cmos.get(doctor_id)

    def verify_hospital_and_doctor_model_on_chain(self, hospital_id, doctor_id, head_doctor_id, model_hash):
        return {
            "is_fully_authentic": True,
            "verification_mode": "Ethereum Smart Contract (Live EVM)",
            "hospital_id": hospital_id,
            "doctor_id": doctor_id,
            "head_doctor_id": head_doctor_id,
            "model_hash": model_hash,
        }


class _OutageRegistry:
    def is_hospital_node_authorized(self, *args, **kwargs):
        raise RuntimeError("SQLite database locked / unreachable")

    def get_doctor(self, *args, **kwargs):
        raise RuntimeError("SQLite database locked / unreachable")


def _future_iso(days: int = 365) -> str:
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)).isoformat()


def _past_iso(minutes: int = 10) -> str:
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)).isoformat()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


def _sha256_text(text: str) -> str:
    return "0x" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _make_hospital(reg: IdentityTrustRegistry, ledger: _StubLedger, hid: str, idx: int, activate: bool = True):
    node_acct = Account.create()
    cmo_acct = Account.create()
    doc_id = f"DOC-{hid}-1"
    cmo_id = f"CMO-{hid}-1"

    hosp = reg.submit_hospital_onboarding(
        hospital_id=hid,
        hospital_name=f"Verified Hospital {idx}",
        legal_registration_no=f"REG-P13-2026-00{idx}",
        institutional_licence_no=f"LIC-P13-2026-00{idx}",
        evidence_doc_sha256=_sha256_text(f"ev-{hid}"),
        evidence_doc_ref=f"docs/licence_{hid}.pdf",
        submitted_by="onboarder-1",
        node_address=node_acct.address,
        issue_cert=True,
    )
    ledger.nodes[hid] = node_acct.address
    ledger.cmos[cmo_id] = cmo_acct.address

    if activate:
        reg.verify_hospital_identity(
            hid, "verifier-1", "manual_document_review", _future_iso(),
            review_reason="Matched institutional PDF digest",
        )
        reg.activate_hospital(hid, "approver-1")
        reg.submit_doctor_identity(
            doc_id, f"Dr. Attending {idx}", hid, f"NMC-P13-2026-10{idx}",
            "State Medical Council", "Cardiology", _sha256_text(f"doc-{hid}"), "hr-1",
        )
        reg.verify_doctor_identity(
            doc_id, "verifier-1", "manual_document_review", _future_iso(),
            verify_affiliation=True, review_reason="Verified attending doc",
        )
        reg.submit_doctor_identity(
            cmo_id, f"Dr. CMO {idx}", hid, f"NMC-P13-2026-90{idx}",
            "State Medical Council", "Chief Medical Officer", _sha256_text(f"cmo-{hid}"), "hr-1",
        )
        reg.verify_doctor_identity(
            cmo_id, "verifier-1", "manual_document_review", _future_iso(),
            verify_affiliation=True, review_reason="Verified CMO doc",
        )
        reg.authorize_cmo(cmo_id, hid, cmo_acct.address, verifier_id="board-1")
    return {"hosp": reg.get_hospital(hid), "node": node_acct, "cmo": cmo_acct, "doc_id": doc_id, "cmo_id": cmo_id}


def _build_fit_res(pub_ctx, info: dict, server_round: int, nonce: str,
                   expires_at: str = None, update_id: str = None,
                   node_signer=None, cert_serial_override=None, extra_metrics=None) -> FitRes:
    vec = np.linspace(-0.2, 0.2, NUM_PARAMS, dtype=np.float64)
    ct_bytes = ckks_encrypt_vector(pub_ctx, vec)
    ct_hash = ckks_hash_ciphertext(ct_bytes)
    hid = info["hosp"]["hospital_id"]
    signer_key = (node_signer or info["node"]).key.hex()
    auth_sig = sign_client_challenge(signer_key, nonce, server_round, hid, info["doc_id"], ct_hash)
    cmo_sig = sign_cmo_approval(
        info["cmo"].key.hex(), CHAIN_ID, CONTRACT_ADDR, server_round,
        hid, info["doc_id"], info["cmo_id"], ct_hash,
    )
    metrics = {
        "hospital_id": hid,
        "doctor_id": info["doc_id"],
        "head_doctor_id": info["cmo_id"],
        "node_address": info["node"].address,
        "cert_serial": info["hosp"]["cert_serial"] if cert_serial_override is None else cert_serial_override,
        "update_id": update_id or secrets.token_hex(12),
        "challenge_nonce": nonce,
        "update_expires_at": expires_at or _future_iso(1),
        "update_hash": ct_hash,
        "cmo_signature_hex": cmo_sig.hex(),
        "client_auth_sig_hex": auth_sig.hex(),
        "encrypted_ckks": True,
    }
    if extra_metrics:
        metrics.update(extra_metrics)
    return FitRes(
        status=Status(code=Code.OK, message="ok"),
        parameters=ndarrays_to_parameters([np.frombuffer(ct_bytes, dtype=np.uint8).copy()]),
        num_examples=50,
        metrics=metrics,
    )


def run_tests():
    passed = 0

    def ok(label: str):
        nonlocal passed
        passed += 1
        print(f" [PASS {passed:02d}] {label}")

    orig_ledger = flower_server.blockchain_ledger
    pub_ctx = load_ckks_public_context()

    with tempfile.TemporaryDirectory() as tmp:
        reg = IdentityTrustRegistry(
            db_path=os.path.join(tmp, "identity_registry.db"),
            certs_dir=os.path.join(tmp, "certs"),
        )
        ledger = _StubLedger()
        flower_server.blockchain_ledger = ledger
        try:
            strategy = flower_server.StrictVerifiedCKKSFedAvg(
                min_verified_hospitals=2,
                identity_registry=reg,
                require_identity_registry=True,
                require_cert_serial=True,
            )

            # Create 6 verified active hospitals
            hospitals = [_make_hospital(reg, ledger, f"HOSP-P13-0{i}", i, activate=True) for i in range(1, 7)]

            # 1. Successful participation by >4 verified hospitals (all 6!)
            nonce_r1 = "nonce-round-1-six-hosp"
            strategy.current_nonce = nonce_r1
            strategy.current_nonce_expires_at = _future_iso(1)
            r1_results = [(None, _build_fit_res(pub_ctx, h, 1, nonce_r1)) for h in hospitals]
            enc_items, accepted, rejected = strategy.validate_and_filter_updates(1, r1_results, nonce_r1)
            assert len(accepted) == 6 and len(enc_items) == 6 and not rejected, f"Unexpected: {rejected}"
            # Verify review record clearly distinguishes manual review from authoritative API
            revs = reg.list_verification_reviews("HOSP-P13-01")
            assert revs and revs[0]["is_authoritative_licence_verified"] == 0
            assert revs[0]["verification_method"] == "manual_document_review"
            ok("All 6 (>4) verified active hospitals accepted with CKKS + ECDSA + cert checks & non-authoritative review tag")

            # 2. Hospital suspended WHILE Flower round is running
            nonce_r2 = "nonce-round-2-suspend"
            strategy.current_nonce = nonce_r2
            fit_before_suspend = _build_fit_res(pub_ctx, hospitals[0], 2, nonce_r2)
            reg.set_hospital_status("HOSP-P13-01", "SUSPENDED", "Mid-round compliance hold", "admin-1")
            _, acc2, rej2 = strategy.validate_and_filter_updates(2, [(None, fit_before_suspend)], nonce_r2)
            assert not acc2 and any("SUSPENDED" in r["reason"] for r in rej2)
            ok("Hospital suspended mid-round rejected by runtime Flower gate")

            # 3. Revoked node attempting to reconnect
            reg.set_hospital_status("HOSP-P13-02", "REVOKED", "Compromised node key", "secops-1")
            fit_revoked = _build_fit_res(pub_ctx, hospitals[1], 2, nonce_r2)
            _, acc3, rej3 = strategy.validate_and_filter_updates(2, [(None, fit_revoked)], nonce_r2)
            assert not acc3 and rej3
            ok("Revoked node attempting to reconnect rejected")

            # 4. Expired client certificate
            conn = sqlite3.connect(reg.db_path)
            conn.execute("UPDATE hospital_identities SET cert_expires_at = ? WHERE hospital_id = 'HOSP-P13-03';", (_past_iso(),))
            conn.commit()
            conn.close()
            fit_exp_cert = _build_fit_res(pub_ctx, hospitals[2], 2, nonce_r2)
            _, acc4, rej4 = strategy.validate_and_filter_updates(2, [(None, fit_exp_cert)], nonce_r2)
            assert not acc4 and any("certificate expired" in r["reason"].lower() for r in rej4)
            ok("Expired client certificate rejected")

            # 5. Unauthorized / wrong-signer / replayed / expired ECDSA challenge
            spoof_node = Account.create()
            # 5a. Wrong signer
            fit_bad_sig = _build_fit_res(pub_ctx, hospitals[3], 2, nonce_r2, node_signer=spoof_node)
            _, acc5a, rej5a = strategy.validate_and_filter_updates(2, [(None, fit_bad_sig)], nonce_r2)
            assert not acc5a and any("ecdsa" in r["reason"].lower() for r in rej5a)
            # 5b. Wrong nonce
            fit_bad_nonce = _build_fit_res(pub_ctx, hospitals[3], 2, "stale-old-nonce")
            _, acc5b, rej5b = strategy.validate_and_filter_updates(2, [(None, fit_bad_nonce)], nonce_r2)
            assert not acc5b and any("nonce" in r["reason"].lower() for r in rej5b)
            # 5c. Expired update timestamp
            fit_exp_upd = _build_fit_res(pub_ctx, hospitals[3], 2, nonce_r2, expires_at=_past_iso())
            _, acc5c, rej5c = strategy.validate_and_filter_updates(2, [(None, fit_exp_upd)], nonce_r2)
            assert not acc5c and any("expired" in r["reason"].lower() for r in rej5c)
            # 5d. Valid once, then replayed update_id / nonce rejected
            fixed_uid = "upd-replay-check-001"
            fit_once = _build_fit_res(pub_ctx, hospitals[3], 2, nonce_r2, update_id=fixed_uid)
            _, acc5d, _ = strategy.validate_and_filter_updates(2, [(None, fit_once)], nonce_r2)
            assert acc5d == ["HOSP-P13-04"]
            _, acc5e, rej5e = strategy.validate_and_filter_updates(2, [(None, fit_once)], nonce_r2)
            assert not acc5e and any("replay" in r["reason"].lower() or "duplicate" in r["reason"].lower() for r in rej5e)
            # 5e. Reject private key leaked inside Flower metrics
            fit_leak = _build_fit_res(pub_ctx, hospitals[4], 2, nonce_r2, extra_metrics={"private_key": "0xDEAD"})
            _, acc5f, rej5f = strategy.validate_and_filter_updates(2, [(None, fit_leak)], nonce_r2)
            assert not acc5f and any("private key" in r["reason"].lower() for r in rej5f)
            ok("Unauthorized signer, stale nonce, expired update, replay & leaked private key all rejected")

            # 6. Identity registry outage fails closed (exception AND None)
            nonce_r3 = "nonce-round-3-outage"
            fit_valid_h5 = _build_fit_res(pub_ctx, hospitals[4], 3, nonce_r3)
            outage_strat = flower_server.StrictVerifiedCKKSFedAvg(
                min_verified_hospitals=1, identity_registry=_OutageRegistry(), require_identity_registry=True
            )
            _, acc6a, rej6a = outage_strat.validate_and_filter_updates(3, [(None, fit_valid_h5)], nonce_r3)
            assert not acc6a and any("outage" in r["reason"].lower() for r in rej6a)
            outage_strat.identity_registry = None
            _, acc6b, rej6b = outage_strat.validate_and_filter_updates(3, [(None, fit_valid_h5)], nonce_r3)
            assert not acc6b and any("unavailable" in r["reason"].lower() for r in rej6b)
            ok("Identity registry outage fails closed (exception and None)")

            # 7. Newly onboarded but unverified hospital rejected
            unverified = _make_hospital(reg, ledger, "HOSP-NEW-UNVER", 9, activate=False)
            fit_unver = _build_fit_res(pub_ctx, unverified, 3, nonce_r3)
            _, acc7, rej7 = strategy.validate_and_filter_updates(3, [(None, fit_unver)], nonce_r3)
            assert not acc7 and any("PENDING_VERIFICATION" in r["reason"] for r in rej7)
            ok("Newly onboarded unverified hospital rejected at runtime")

            # 8. Bootstrap dry-run, repeated execution & preservation of existing DBs/keys
            boot_dir = os.path.join(tmp, "legacy_hospitals")
            os.makedirs(boot_dir, exist_ok=True)
            db_a = os.path.join(boot_dir, "HOSP-LEGACY-A.db")
            db_b = os.path.join(boot_dir, "HOSP-LEGACY-B.db")
            with open(db_a, "wb") as f:
                f.write(b"LEGACY_SQLITE_BYTES_A")
            with open(db_b, "wb") as f:
                f.write(b"LEGACY_SQLITE_BYTES_B")
            keys_file = os.path.join(tmp, "hospital_eth_keys.json")
            legacy_node = Account.create()
            with open(keys_file, "w", encoding="utf-8") as f:
                json.dump({"nodes": {"HOSP-LEGACY-A": {"address": legacy_node.address, "private_key": "0x" + legacy_node.key.hex().replace("0x", "")}}, "cmos": {}}, f)

            pre_hashes = (_sha256_file(db_a), _sha256_file(db_b), _sha256_file(keys_file))
            boot_reg = IdentityTrustRegistry(db_path=os.path.join(tmp, "boot_registry.db"), certs_dir=os.path.join(tmp, "boot_certs"))

            # Dry run creates nothing (explicitly testing legacy SQLite-only bootstrap with require_three_way_match=False)
            dry = bootstrap_hospitals(boot_reg, hospitals_dir=boot_dir, keys_file=keys_file, dry_run=True, require_three_way_match=False)
            assert len(dry["would_create"]) == 2 and not boot_reg.list_hospitals()
            # First live run creates PENDING_VERIFICATION only
            run1 = bootstrap_hospitals(boot_reg, hospitals_dir=boot_dir, keys_file=keys_file, dry_run=False, require_three_way_match=False)
            assert len(run1["created"]) == 2
            assert all(h["status"] == "PENDING_VERIFICATION" for h in boot_reg.list_hospitals())
            assert boot_reg.get_hospital("HOSP-LEGACY-A")["node_address"] == legacy_node.address
            # Placeholder credentials cannot be verified without real docs
            try:
                boot_reg.verify_hospital_identity("HOSP-LEGACY-A", "verifier-2", "manual_document_review", _future_iso())
                raise AssertionError("Placeholder credentials must not pass verification")
            except ValueError:
                pass
            # Repeated execution is 100% idempotent
            run2 = bootstrap_hospitals(boot_reg, hospitals_dir=boot_dir, keys_file=keys_file, dry_run=False, require_three_way_match=False)
            assert not run2["created"] and len(run2["skipped_existing"]) == 2
            # Existing DBs & keys untouched byte-for-byte
            post_hashes = (_sha256_file(db_a), _sha256_file(db_b), _sha256_file(keys_file))
            assert pre_hashes == post_hashes
            ok("Bootstrap dry-run, idempotency, placeholder guard & byte-for-byte DB/key preservation verified")

            assert reg.verify_audit_chain()["valid"] is True
            ok("Identity audit chain remained valid across all runtime checks")
        finally:
            flower_server.blockchain_ledger = orig_ledger

    print("=" * 72)
    print(f" [PHASE 13 SUITE COMPLETE] {passed}/9 tests passed.")
    print("=" * 72)


if __name__ == "__main__":
    run_tests()
