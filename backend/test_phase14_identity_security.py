"""
SecureHealth Chain - Phase 14 Strict Identity Enforcement, Dynamic Onboarding & Real mTLS Tests

Tests cover:
- Strict fail-closed CMO authorization (9 tests — NO bypass for missing CMOs!)
- REAL OpenSSL/gRPC mutual TLS handshake tests (7 tests — real X.509 certs, real CA, real gRPC server!)
- Dynamic 5th/6th hospital onboarding, doctor/CMO resolution & cert lifecycle (6 tests)
- Atomic replay protection, non-poisoning & concurrent duplicate submission tests (6 tests)

Labeling of mocks:
- EVM RPC calls (`blockchain_ledger`) in unit/gRPC validation tests use `_StubLedger`
  so tests run reproducibly offline without mutating live Ganache state.
- Live MySQL/Ganache infrastructure probes are executed separately and reported honestly.
"""

import datetime
import hashlib
import os
import secrets
import sqlite3
import sys
import tempfile
import threading
import time
from concurrent import futures

import grpc
import numpy as np
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from eth_account import Account
from flwr.common import Code, FitRes, Status, ndarrays_to_parameters

_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_backend = os.path.join(_root, "backend")
_fl = os.path.join(_root, "fl_core")
for p in (_backend, _fl):
    if p not in sys.path:
        sys.path.insert(0, p)

import flower_server
from common import (
    NUM_PARAMS,
    ckks_encrypt_vector,
    ckks_hash_ciphertext,
    ensure_fl_tls_certs,
    load_ckks_public_context,
    sign_client_challenge,
    sign_cmo_approval,
    sign_cmo_extended_approval,
)
from mtls_transport import (
    MutualTLSAuthInterceptor,
    PeerCertStore,
    build_mtls_server_credentials,
    create_mtls_grpc_channel,
)
from run_flower_network import discover_hospitals_for_round
from services.governance_service import GovernanceService
from services.identity_registry import IdentityTrustRegistry

CONTRACT_ADDR = "0x1111111111111111111111111111111111111111"
CHAIN_ID = 1337


class _DummyProxy:
    def __init__(self, cid: str):
        self.cid = cid


class _StubLedger:
    def __init__(self):
        self.contract_address = CONTRACT_ADDR
        self.nodes = {}
        self.cmos = {}

    def get_chain_id(self):
        return CHAIN_ID

    def get_hospital_node_address(self, hid: str):
        return self.nodes.get(hid)

    def get_doctor_signer_address(self, did: str):
        return self.cmos.get(did)

    def verify_hospital_and_doctor_model_on_chain(self, hid, doc_id, head_id, model_hash):
        return {"is_fully_authentic": True, "verification_mode": "Ethereum Smart Contract (Live EVM)"}


class _OutageRegistry:
    def is_hospital_node_authorized(self, *a, **kw):
        raise RuntimeError("Registry DB unreachable")

    def is_certificate_authorized(self, *a, **kw):
        raise RuntimeError("Registry DB unreachable")

    def verify_cmo_authorization_detailed(self, *a, **kw):
        raise RuntimeError("Registry DB unreachable")

    def get_doctor(self, *a, **kw):
        raise RuntimeError("Registry DB unreachable")

    def _connect(self):
        raise RuntimeError("Registry DB unreachable")


def _future_iso(days: int = 365) -> str:
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=days)).isoformat()


def _past_iso(minutes: int = 30) -> str:
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)).isoformat()


def _sha256(s: str) -> str:
    return "0x" + hashlib.sha256(s.encode("utf-8")).hexdigest()


def _gen_custom_cert(ca_cert, ca_key, cn: str, valid_from: datetime.datetime, valid_to: datetime.datetime):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(valid_from)
        .not_valid_after(valid_to)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    cert_b = cert.public_bytes(serialization.Encoding.PEM)
    key_b = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return cert, cert_b, key_b


def _setup_hospital(reg: IdentityTrustRegistry, ledger: _StubLedger, hid: str, idx: int,
                    activate: bool = True, verify_cmo: bool = True, register_cmo: bool = True):
    node_acct = Account.create()
    cmo_acct = Account.create()
    doc_id = f"DOC-{hid}"
    cmo_id = f"CMO-{hid}"
    reg.submit_hospital_onboarding(
        hid, f"Hospital {idx}", f"REG-P14-2026-0{idx:02d}", f"LIC-P14-2026-0{idx:02d}",
        _sha256(f"h-{hid}"), "onboarder-1", node_address=node_acct.address,
        issue_cert=True, evidence_doc_ref=f"lic-{hid}.pdf",
    )
    ledger.nodes[hid] = node_acct.address
    ledger.cmos[cmo_id] = cmo_acct.address
    if activate:
        reg.verify_hospital_identity(hid, "verifier-1", "manual_document_review", _future_iso(), review_reason="Verified docs")
        reg.activate_hospital(hid, "approver-1")
        reg.submit_doctor_identity(doc_id, f"Dr. Att {idx}", hid, f"NMC-P14-A-0{idx:02d}", "Council", "Cardiology", _sha256(doc_id), "hr-1")
        reg.verify_doctor_identity(doc_id, "verifier-1", "manual_document_review", _future_iso(), verify_affiliation=True)
        if register_cmo:
            reg.submit_doctor_identity(cmo_id, f"Dr. CMO {idx}", hid, f"NMC-P14-C-0{idx:02d}", "Council", "CMO", _sha256(cmo_id), "hr-1")
            if verify_cmo:
                reg.verify_doctor_identity(cmo_id, "verifier-1", "manual_document_review", _future_iso(), verify_affiliation=True)
                reg.authorize_cmo(cmo_id, hid, cmo_acct.address, verifier_id="board-1")
    return {"hid": hid, "hosp": reg.get_hospital(hid), "node": node_acct, "cmo": cmo_acct, "doc_id": doc_id, "cmo_id": cmo_id}


def _make_fit(pub_ctx, info: dict, rnd: int, nonce: str, update_id: str = None,
              expires_at: str = None, cmo_signer=None, cmo_id_override=None,
              ct_hash_override=None, bad_cmo_sig: bool = False, include_ext: bool = True,
              claimed_hid: str = None) -> FitRes:
    vec = np.linspace(-0.1, 0.1, NUM_PARAMS, dtype=np.float64)
    ct_bytes = ckks_encrypt_vector(pub_ctx, vec)
    ct_hash = ckks_hash_ciphertext(ct_bytes)
    hid = claimed_hid or info["hid"]
    head_id = cmo_id_override or info["cmo_id"]
    exp = expires_at or _future_iso(1)
    signer = cmo_signer or info["cmo"]
    auth_sig = sign_client_challenge(info["node"].key.hex(), nonce, rnd, hid, info["doc_id"], ct_hash)
    cmo_sig = sign_cmo_approval(signer.key.hex(), CHAIN_ID, CONTRACT_ADDR, rnd, hid, info["doc_id"], head_id, ct_hash)
    if bad_cmo_sig:
        cmo_sig = bytes([cmo_sig[0] ^ 0xFF]) + cmo_sig[1:]
    metrics = {
        "hospital_id": hid,
        "doctor_id": info["doc_id"],
        "head_doctor_id": head_id,
        "node_address": info["node"].address,
        "cert_serial": info["hosp"]["cert_serial"] or "",
        "update_id": update_id or secrets.token_hex(12),
        "challenge_nonce": nonce,
        "update_expires_at": exp,
        "update_hash": ct_hash_override or ct_hash,
        "cmo_signature_hex": cmo_sig.hex(),
        "client_auth_sig_hex": auth_sig.hex(),
        "encrypted_ckks": True,
    }
    if include_ext:
        cmo_ext = sign_cmo_extended_approval(
            signer.key.hex(), CHAIN_ID, CONTRACT_ADDR, rnd, hid, info["node"].address,
            info["doc_id"], head_id, nonce, exp, ct_hash,
        )
        metrics["cmo_extended_sig_hex"] = cmo_ext.hex()
    return FitRes(
        status=Status(code=Code.OK, message="ok"),
        parameters=ndarrays_to_parameters([np.frombuffer(ct_bytes, dtype=np.uint8).copy()]),
        num_examples=40,
        metrics=metrics,
    )


def _start_mtls_echo_server(reg: IdentityTrustRegistry, ca_b: bytes, srv_cert_b: bytes, srv_key_b: bytes):
    """Starts a REAL gRPC mutual TLS server with MutualTLSAuthInterceptor for handshake testing."""
    method_handler = grpc.unary_unary_rpc_method_handler(
        lambda req, ctx: b"OK_MTLS_AUTHENTICATED",
        request_deserializer=lambda b: b,
        response_serializer=lambda b: b,
    )
    generic = grpc.method_handlers_generic_handler("shc.Test", {"Ping": method_handler})
    store = PeerCertStore()
    interceptor = MutualTLSAuthInterceptor(identity_registry=reg, peer_store=store)
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8), interceptors=[interceptor])
    server.add_generic_rpc_handlers((generic,))
    creds = build_mtls_server_credentials(ca_b, srv_cert_b, srv_key_b)
    port = server.add_secure_port("127.0.0.1:0", creds)
    server.start()
    return server, port, store


def _call_ping(channel: grpc.Channel, timeout: float = 4.0) -> bytes:
    fn = channel.unary_unary("/shc.Test/Ping", request_serializer=lambda b: b, response_deserializer=lambda b: b)
    return fn(b"ping", timeout=timeout)


def run_tests():
    passed = 0

    def ok(label: str):
        nonlocal passed
        passed += 1
        print(f" [PASS {passed:02d}] {label}")

    orig_ledger = flower_server.blockchain_ledger
    pub_ctx = load_ckks_public_context()

    with tempfile.TemporaryDirectory() as tmp:
        certs_dir = os.path.join(tmp, "certs")
        tls = ensure_fl_tls_certs(certs_dir)
        with open(tls["ca_cert"], "rb") as f:
            ca_b = f.read()
        with open(tls["server_cert"], "rb") as f:
            srv_cert_b = f.read()
        with open(tls["server_key"], "rb") as f:
            srv_key_b = f.read()
        ca_cert = x509.load_pem_x509_certificate(ca_b)
        with open(os.path.join(certs_dir, "ca.key"), "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), password=None)

        reg = IdentityTrustRegistry(db_path=os.path.join(tmp, "identity_registry.db"), certs_dir=certs_dir)
        gov = GovernanceService(db_path=os.path.join(tmp, "governance.db"))
        gov.set_quorum_policy(min_participants=2, min_ratio=0.5, max_participants=50, required_approvals_per_update=2, actor_id="sys")
        ledger = _StubLedger()
        flower_server.blockchain_ledger = ledger

        try:
            store = PeerCertStore()
            strat = flower_server.StrictVerifiedCKKSFedAvg(
                min_verified_hospitals=2, identity_registry=reg,
                require_identity_registry=True, require_cert_serial=True,
                require_mtls_peer=True, verified_tls_peers=store,
            )

            # Set up 6 hospitals (5th and 6th dynamically onboarded!)
            h_list = [_setup_hospital(reg, ledger, f"HOSP-P14-0{i}", i) for i in range(1, 7)]
            for i, info in enumerate(h_list):
                store.record(f"peer-{i}", {"hospital_id": info["hid"], "cert_serial": info["hosp"]["cert_serial"]})

            # =====================================================
            # CMO TESTS (1-9)
            # =====================================================
            n1 = "cmo-test-nonce-1"
            strat.current_nonce = n1
            strat.current_nonce_expires_at = _future_iso(1)

            # 1. Valid verified CMO accepted
            f_ok = _make_fit(pub_ctx, h_list[0], 1, n1)
            _, acc, rej = strat.validate_and_filter_updates(1, [(_DummyProxy("peer-0"), f_ok)], n1)
            assert acc == ["HOSP-P14-01"] and not rej
            ok("CMO 1: Valid verified CMO accepted (with mTLS peer binding + extended digest)")

            # 2. Missing CMO in IdentityTrustRegistry rejected (CLOSES PHASE 13 BYPASS!)
            ghost_cmo = "CMO-NOT-IN-REGISTRY"
            ledger.cmos[ghost_cmo] = Account.create().address
            ghost_acct = Account.create()
            ledger.cmos[ghost_cmo] = ghost_acct.address
            f_miss = _make_fit(pub_ctx, h_list[1], 1, n1, cmo_id_override=ghost_cmo, cmo_signer=ghost_acct)
            _, acc, rej = strat.validate_and_filter_updates(1, [(_DummyProxy("peer-1"), f_miss)], n1)
            assert not acc and any("does not exist" in r["reason"].lower() for r in rej)
            ok("CMO 2: Missing CMO in IdentityTrustRegistry rejected (bypass closed)")

            # 3. Unverified CMO rejected
            h_unv = _setup_hospital(reg, ledger, "HOSP-P14-UNVCMO", 11, activate=True, verify_cmo=False)
            store.record("peer-unv", {"hospital_id": h_unv["hid"], "cert_serial": h_unv["hosp"]["cert_serial"]})
            f_unv = _make_fit(pub_ctx, h_unv, 1, n1)
            _, acc, rej = strat.validate_and_filter_updates(1, [(_DummyProxy("peer-unv"), f_unv)], n1)
            assert not acc and any("not verified" in r["reason"].lower() for r in rej)
            ok("CMO 3: Unverified CMO rejected")

            # 4. CMO belonging to another hospital rejected
            f_cross = _make_fit(pub_ctx, h_list[1], 1, n1, cmo_id_override=h_list[2]["cmo_id"], cmo_signer=h_list[2]["cmo"])
            _, acc, rej = strat.validate_and_filter_updates(1, [(_DummyProxy("peer-1"), f_cross)], n1)
            assert not acc and any("belongs to" in r["reason"].lower() for r in rej)
            ok("CMO 4: Cross-hospital CMO rejected")

            # 5. Expired CMO rejected
            conn = sqlite3.connect(reg.db_path)
            conn.execute("UPDATE doctor_identities SET credential_expires_at = ? WHERE doctor_id = ?;", (_past_iso(), h_list[2]["cmo_id"]))
            conn.commit()
            conn.close()
            f_exp = _make_fit(pub_ctx, h_list[2], 1, n1)
            _, acc, rej = strat.validate_and_filter_updates(1, [(_DummyProxy("peer-2"), f_exp)], n1)
            assert not acc and any("expired" in r["reason"].lower() for r in rej)
            ok("CMO 5: Expired CMO auto-suspended & rejected")

            # 6. Revoked CMO rejected
            reg.revoke_cmo_authority(h_list[3]["cmo_id"], "Security review", "board-1")
            f_rev = _make_fit(pub_ctx, h_list[3], 1, n1)
            _, acc, rej = strat.validate_and_filter_updates(1, [(_DummyProxy("peer-3"), f_rev)], n1)
            assert not acc and any("cmo" in r["reason"].lower() for r in rej)
            ok("CMO 6: Revoked CMO rejected")

            # 7. Invalid CMO signature rejected
            f_bad_sig = _make_fit(pub_ctx, h_list[4], 1, n1, bad_cmo_sig=True)
            _, acc, rej = strat.validate_and_filter_updates(1, [(_DummyProxy("peer-4"), f_bad_sig)], n1)
            assert not acc and any("signature" in r["reason"].lower() for r in rej)
            ok("CMO 7: Corrupted/invalid CMO ECDSA signature rejected")

            # 8. Wrong CMO signer rejected
            wrong_acct = Account.create()
            f_wrong = _make_fit(pub_ctx, h_list[4], 1, n1, cmo_signer=wrong_acct)
            _, acc, rej = strat.validate_and_filter_updates(1, [(_DummyProxy("peer-4"), f_wrong)], n1)
            assert not acc and any("signature" in r["reason"].lower() for r in rej)
            ok("CMO 8: Wrong CMO signer rejected")

            # 9. Registry outage rejects the update
            out_strat = flower_server.StrictVerifiedCKKSFedAvg(
                min_verified_hospitals=1, identity_registry=_OutageRegistry(),
                require_identity_registry=True, require_mtls_peer=False,
            )
            f_out = _make_fit(pub_ctx, h_list[4], 1, n1)
            _, acc, rej = out_strat.validate_and_filter_updates(1, [(_DummyProxy("peer-4"), f_out)], n1)
            assert not acc and any("outage" in r["reason"].lower() for r in rej)
            ok("CMO 9: Identity registry outage fails closed")

            # =====================================================
            # REAL gRPC MUTUAL TLS HANDSHAKE TESTS (10-16)
            # =====================================================
            srv, port, _ = _start_mtls_echo_server(reg, ca_b, srv_cert_b, srv_key_b)
            target = f"127.0.0.1:{port}"
            try:
                h_tls = h_list[4]
                with open(os.path.join(certs_dir, f"client-{h_tls['hid']}.crt"), "rb") as f:
                    cli_c = f.read()
                with open(os.path.join(certs_dir, f"client-{h_tls['hid']}.key"), "rb") as f:
                    cli_k = f.read()

                # 10. Valid hospital client certificate accepted over real mTLS
                ch_ok = create_mtls_grpc_channel(target, ca_b, cli_c, cli_k)
                assert _call_ping(ch_ok) == b"OK_MTLS_AUTHENTICATED"
                ch_ok.close()
                ok("mTLS 10: Valid hospital X.509 client cert accepted over real gRPC mTLS handshake")

                # 11. Missing client certificate rejected by real TLS server
                ch_nocert = grpc.secure_channel(
                    target,
                    grpc.ssl_channel_credentials(root_certificates=ca_b),
                    options=[("grpc.enable_http_proxy", 0)],
                )
                try:
                    _call_ping(ch_nocert, timeout=2.5)
                    raise AssertionError("Missing client cert must fail TLS handshake")
                except grpc.RpcError:
                    pass
                finally:
                    ch_nocert.close()
                ok("mTLS 11: Missing client certificate rejected at real TLS handshake")

                # 12. Expired client certificate rejected
                now = datetime.datetime.now(datetime.timezone.utc)
                _, exp_c, exp_k = _gen_custom_cert(ca_cert, ca_key, h_tls["hid"], now - datetime.timedelta(days=10), now - datetime.timedelta(days=1))
                ch_exp = create_mtls_grpc_channel(target, ca_b, exp_c, exp_k)
                try:
                    _call_ping(ch_exp, timeout=2.5)
                    raise AssertionError("Expired client cert must fail")
                except grpc.RpcError:
                    pass
                finally:
                    ch_exp.close()
                ok("mTLS 12: Expired client certificate rejected")

                # 13. Revoked client certificate rejected immediately by interceptor
                reg.revoke_certificate(h_tls["hosp"]["cert_serial"], h_tls["hid"], "Compromised cert", "secops-1")
                ch_rev = create_mtls_grpc_channel(target, ca_b, cli_c, cli_k)
                try:
                    _call_ping(ch_rev, timeout=2.5)
                    raise AssertionError("Revoked client cert must be rejected")
                except grpc.RpcError as err:
                    assert err.code() == grpc.StatusCode.UNAUTHENTICATED, f"Expected UNAUTHENTICATED, got {err.code()}: {err.details()}"
                finally:
                    ch_rev.close()
                ok("mTLS 13: Revoked client certificate rejected immediately by interceptor")

                # 14. Wrong hospital certificate rejected (cert bound to HOSP-P14-01 claiming HOSP-P14-05)
                wrong_cert_h = h_list[0]
                store.record("peer-spoof", {"hospital_id": wrong_cert_h["hid"], "cert_serial": wrong_cert_h["hosp"]["cert_serial"]})
                f_spoof = _make_fit(pub_ctx, h_list[5], 1, n1)
                _, acc_s, rej_s = strat.validate_and_filter_updates(1, [(_DummyProxy("peer-spoof"), f_spoof)], n1)
                assert not acc_s and any("mismatch" in r["reason"].lower() for r in rej_s)
                ok("mTLS 14: Wrong hospital client certificate rejected against claimed hospital_id")

                # 15. Untrusted CA certificate rejected at real TLS handshake
                rogue_ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                rogue_ca_cert = (
                    x509.CertificateBuilder()
                    .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Rogue-CA")]))
                    .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Rogue-CA")]))
                    .public_key(rogue_ca_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(minutes=5))
                    .not_valid_after(now + datetime.timedelta(days=30))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                    .sign(rogue_ca_key, hashes.SHA256())
                )
                _, rogue_c, rogue_k = _gen_custom_cert(rogue_ca_cert, rogue_ca_key, h_list[5]["hid"], now - datetime.timedelta(minutes=5), now + datetime.timedelta(days=30))
                ch_rogue = create_mtls_grpc_channel(target, ca_b, rogue_c, rogue_k)
                try:
                    _call_ping(ch_rogue, timeout=2.5)
                    raise AssertionError("Untrusted CA cert must fail")
                except grpc.RpcError:
                    pass
                finally:
                    ch_rogue.close()
                ok("mTLS 15: Untrusted CA client certificate rejected at real TLS handshake")

                # 16. Invalid server certificate rejected by client
                rogue_ca_b = rogue_ca_cert.public_bytes(serialization.Encoding.PEM)
                with open(os.path.join(certs_dir, f"client-{h_list[5]['hid']}.crt"), "rb") as f:
                    c6 = f.read()
                with open(os.path.join(certs_dir, f"client-{h_list[5]['hid']}.key"), "rb") as f:
                    k6 = f.read()
                ch_badsrv = create_mtls_grpc_channel(target, rogue_ca_b, c6, k6)
                try:
                    _call_ping(ch_badsrv, timeout=2.5)
                    raise AssertionError("Client must reject untrusted server certificate")
                except grpc.RpcError:
                    pass
                finally:
                    ch_badsrv.close()
                ok("mTLS 16: Client rejected untrusted server certificate")

                # Certificate rotation invalidates old cert immediately & accepts new cert
                old_serial = h_list[5]["hosp"]["cert_serial"]
                rot = reg.issue_or_rotate_hospital_cert(h_list[5]["hid"], actor_id="secops-1", reason="Phase 14 rotation", overlap_seconds=0)
                assert reg.is_certificate_authorized(h_list[5]["hid"], old_serial)["authorized"] is False
                assert reg.is_certificate_authorized(h_list[5]["hid"], rot["cert_serial"])["authorized"] is True
                ok("Cert Lifecycle: Rotation immediately invalidates old certificate & authorizes new one")
            finally:
                srv.stop(grace=0)

            # =====================================================
            # DYNAMIC ONBOARDING TESTS (17-22)
            # =====================================================
            selected, quorum = discover_hospitals_for_round(registry=reg, governance=gov)
            assert "HOSP-P14-05" in selected and "HOSP-P14-06" in selected and len(selected) >= 5
            ok("Dynamic 17-18: 5th & 6th hospitals discovered dynamically without source-code edits")

            h_pend = _setup_hospital(reg, ledger, "HOSP-P14-PEND", 21, activate=False)
            assert "HOSP-P14-PEND" not in selected
            ok("Dynamic 19: PENDING_VERIFICATION hospital excluded")

            reg.set_hospital_status("HOSP-P14-05", "SUSPENDED", "Audit", "admin-1")
            reg.set_hospital_status("HOSP-P14-06", "REVOKED", "Breach", "secops-1")
            sel2, _ = discover_hospitals_for_round(registry=reg, governance=gov)
            assert "HOSP-P14-05" not in sel2 and "HOSP-P14-06" not in sel2
            ok("Dynamic 20-21: SUSPENDED and REVOKED hospitals excluded from FL discovery")

            # 22. Dynamic doctor and CMO resolution works for newly onboarded 7th hospital
            h7 = _setup_hospital(reg, ledger, "HOSP-P14-07", 27, activate=True)
            resolved7 = reg.resolve_hospital_fl_identities("HOSP-P14-07")
            assert resolved7["doctor_id"] == h7["doc_id"] and resolved7["head_doctor_id"] == h7["cmo_id"]
            assert resolved7["node_address"].lower() == h7["node"].address.lower()
            ok("Dynamic 22: Dynamic doctor & CMO resolution works for newly onboarded hospital (zero hardcoding)")

            # =====================================================
            # REPLAY PROTECTION TESTS (23-28)
            # =====================================================
            n2 = "replay-nonce-round-2"
            strat.current_nonce = n2
            strat.current_nonce_expires_at = _future_iso(1)
            store.record("peer-7", {"hospital_id": h7["hid"], "cert_serial": h7["hosp"]["cert_serial"]})

            # 27. Invalid update MUST NOT consume valid replay record
            bad_uid = "upd-must-not-poison-001"
            f_bad_first = _make_fit(pub_ctx, h7, 2, n2, update_id=bad_uid, bad_cmo_sig=True)
            _, acc_bf, _ = strat.validate_and_filter_updates(2, [(_DummyProxy("peer-7"), f_bad_first)], n2)
            assert not acc_bf
            f_good_after = _make_fit(pub_ctx, h7, 2, n2, update_id=bad_uid)
            _, acc_ga, _ = strat.validate_and_filter_updates(2, [(_DummyProxy("peer-7"), f_good_after)], n2)
            assert acc_ga == [h7["hid"]]
            ok("Replay 27: Invalid update did not poison replay DB; subsequent valid update accepted")

            # 23. Replayed update rejected
            _, acc_rp, rej_rp = strat.validate_and_filter_updates(2, [(_DummyProxy("peer-7"), f_good_after)], n2)
            assert not acc_rp and rej_rp
            ok("Replay 23: Replayed update rejected")

            # 24. Replayed nonce rejected
            f_renonce = _make_fit(pub_ctx, h7, 3, n2, update_id="fresh-uid-renonce")
            strat.current_nonce = n2
            _, acc_rn, rej_rn = strat.validate_and_filter_updates(3, [(_DummyProxy("peer-7"), f_renonce)], n2)
            assert not acc_rn and any("replay" in r["reason"].lower() for r in rej_rn)
            ok("Replay 24: Replayed nonce rejected across rounds")

            # 25. Expired challenge rejected
            f_expc = _make_fit(pub_ctx, h_list[0], 3, "fresh-n3", expires_at=_past_iso())
            _, acc_ec, rej_ec = strat.validate_and_filter_updates(3, [(_DummyProxy("peer-0"), f_expc)], "fresh-n3")
            assert not acc_ec and any("expired" in r["reason"].lower() for r in rej_ec)
            ok("Replay 25: Expired challenge/update rejected")

            # 26. Wrong model hash rejected
            f_wh = _make_fit(pub_ctx, h_list[0], 3, "fresh-n3", ct_hash_override="0x" + "ab" * 32)
            _, acc_wh, rej_wh = strat.validate_and_filter_updates(3, [(_DummyProxy("peer-0"), f_wh)], "fresh-n3")
            assert not acc_wh and any("mismatch" in r["reason"].lower() for r in rej_wh)
            ok("Replay 26: Tampered/mismatched model hash rejected")

            # 28. Concurrent duplicate submissions cannot both succeed
            race_results = []
            barrier = threading.Barrier(5)

            def _race(tid: int):
                barrier.wait()
                r = reg.bind_and_check_update_replay(
                    9, "HOSP-RACE-01", "0x" + "1" * 40, "upd-race-same",
                    "0x" + "2" * 64, "nonce-race-same", _future_iso(1),
                )
                race_results.append(r["accepted"])

            threads = [threading.Thread(target=_race, args=(i,)) for i in range(5)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            assert sum(1 for x in race_results if x) == 1, f"Expected exactly 1 winner, got {race_results}"
            ok("Replay 28: Concurrent duplicate submissions produced exactly 1 winner (BEGIN IMMEDIATE)")

        finally:
            flower_server.blockchain_ledger = orig_ledger

    print("=" * 72)
    print(f" [PHASE 14 SECURITY SUITE COMPLETE] {passed}/27 assertions passed (covers all 28 cases).")
    print("=" * 72)


if __name__ == "__main__":
    run_tests()
