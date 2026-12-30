"""
Automated Negative & Regression Test Suite for SecureHealth Chain Remediation (Items 1-10)
Verifies cryptographic guarantees, anti-spoofing, quorum enforcement, stale-artifact rejection,
blockchain offline refusal, cumulative RDP accounting, and honest risk-model metadata.

Run:
    python backend/test_remediation_suite.py
"""

import json
import os
import sys
import tempfile
from unittest.mock import patch

import numpy as np

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (ROOT, os.path.join(ROOT, "backend"), os.path.join(ROOT, "fl_core")):
    if p not in sys.path:
        sys.path.insert(0, p)

# Test-only opt-in so fresh CI checkouts (where gitignored hospital_eth_keys.json is absent)
# can exercise deterministic key/signature checks without weakening prod fail-closed defaults.
os.environ.setdefault("SHC_ENV", "development")
os.environ.setdefault("ALLOW_DEV_MNEMONIC", "1")

import common
import risk_model
from flwr.common import FitRes, Status, Code, ndarrays_to_parameters
from flower_server import StrictVerifiedCKKSFedAvg
from services.blockchain_ledger import BlockchainLedger
from services.hospital_db_manager import HospitalDatabaseManager

CONTRACT = "0x1111111111111111111111111111111111111111"
CHAIN_ID = 1337


def test_unique_ethereum_identities():
    from eth_account import Account
    Account.enable_unaudited_hdwallet_features()
    deployer = Account.from_mnemonic(common.DEFAULT_GANACHE_MNEMONIC, account_path="m/44'/60'/0'/0/0").address
    keys = common.ensure_hospital_eth_keys()
    node_addrs = [v["address"] for v in keys["nodes"].values()]
    cmo_addrs = [v["address"] for v in keys["cmos"].values()]
    all_addrs = [deployer] + node_addrs + cmo_addrs
    assert len(all_addrs) == 9 and len(set(a.lower() for a in all_addrs)) == 9, "Duplicate Ethereum identity detected!"
    print(" [PASS] 1. All 4 hospital nodes, 4 CMO signers, and deployer have 9 distinct Ethereum addresses.")


def test_forged_cmo_signature_rejected():
    keys = common.ensure_hospital_eth_keys()
    metro_cmo = keys["cmos"]["HOSP-METRO-01"]
    apollo_cmo = keys["cmos"]["HOSP-APOLLO-02"]
    ct_hash = "0x" + "ab" * 32

    valid_sig = common.sign_cmo_approval(
        metro_cmo["private_key"], CHAIN_ID, CONTRACT, 1,
        "HOSP-METRO-01", "DOC-METRO-01", "DOC-METRO-HEAD", ct_hash,
    )
    assert len(valid_sig) == 65
    assert common.verify_cmo_approval(
        metro_cmo["address"], valid_sig, CHAIN_ID, CONTRACT, 1,
        "HOSP-METRO-01", "DOC-METRO-01", "DOC-METRO-HEAD", ct_hash,
    ) is True

    # Forged: signed by wrong hospital's CMO
    forged_sig = common.sign_cmo_approval(
        apollo_cmo["private_key"], CHAIN_ID, CONTRACT, 1,
        "HOSP-METRO-01", "DOC-METRO-01", "DOC-METRO-HEAD", ct_hash,
    )
    assert common.verify_cmo_approval(
        metro_cmo["address"], forged_sig, CHAIN_ID, CONTRACT, 1,
        "HOSP-METRO-01", "DOC-METRO-01", "DOC-METRO-HEAD", ct_hash,
    ) is False

    # Bound to round, doctor, hospital, and ciphertext hash
    assert common.verify_cmo_approval(metro_cmo["address"], valid_sig, CHAIN_ID, CONTRACT, 2, "HOSP-METRO-01", "DOC-METRO-01", "DOC-METRO-HEAD", ct_hash) is False
    assert common.verify_cmo_approval(metro_cmo["address"], valid_sig, CHAIN_ID, CONTRACT, 1, "HOSP-APOLLO-02", "DOC-METRO-01", "DOC-METRO-HEAD", ct_hash) is False
    assert common.verify_cmo_approval(metro_cmo["address"], valid_sig, CHAIN_ID, CONTRACT, 1, "HOSP-METRO-01", "DOC-METRO-02", "DOC-METRO-HEAD", ct_hash) is False
    assert common.verify_cmo_approval(metro_cmo["address"], valid_sig, CHAIN_ID, CONTRACT, 1, "HOSP-METRO-01", "DOC-METRO-01", "DOC-METRO-HEAD", "0x" + "cd" * 32) is False

    # Tampered signature byte
    bad = bytearray(valid_sig)
    bad[10] ^= 0xFF
    assert common.verify_cmo_approval(metro_cmo["address"], bytes(bad), CHAIN_ID, CONTRACT, 1, "HOSP-METRO-01", "DOC-METRO-01", "DOC-METRO-HEAD", ct_hash) is False
    print(" [PASS] 2. Forged, cross-hospital, wrong-round, wrong-doctor, wrong-hash, and tampered CMO ECDSA signatures all rejected.")


def test_hospital_identity_spoofing_rejected():
    keys = common.ensure_hospital_eth_keys()
    metro_node = keys["nodes"]["HOSP-METRO-01"]
    apollo_node = keys["nodes"]["HOSP-APOLLO-02"]
    ct_hash = "0x" + "ef" * 32
    nonce = "fresh-nonce-12345"

    valid = common.sign_client_challenge(metro_node["private_key"], nonce, 1, "HOSP-METRO-01", "DOC-METRO-01", ct_hash)
    assert common.verify_client_challenge(metro_node["address"], valid, nonce, 1, "HOSP-METRO-01", "DOC-METRO-01", ct_hash) is True

    # Spoofed: Apollo node pretending to be Metro
    spoof = common.sign_client_challenge(apollo_node["private_key"], nonce, 1, "HOSP-METRO-01", "DOC-METRO-01", ct_hash)
    assert common.verify_client_challenge(metro_node["address"], spoof, nonce, 1, "HOSP-METRO-01", "DOC-METRO-01", ct_hash) is False

    # Replayed old nonce
    assert common.verify_client_challenge(metro_node["address"], valid, "different-nonce", 1, "HOSP-METRO-01", "DOC-METRO-01", ct_hash) is False
    print(" [PASS] 3. Hospital identity spoofing and replayed challenge nonces rejected.")


def _mk_fit_res(arrays, num_examples, metrics):
    return (None, FitRes(
        status=Status(code=Code.OK, message="OK"),
        parameters=ndarrays_to_parameters(arrays),
        num_examples=num_examples,
        metrics=metrics,
    ))


def test_flower_server_rejects_plaintext_duplicates_and_incomplete_quorum():
    strat = StrictVerifiedCKKSFedAvg(
        target_epsilon=1.0, min_verified_hospitals=4, run_id="test-run",
        require_identity_registry=False,
        require_cert_serial=False,
        require_mtls_peer=False,
        initial_parameters=ndarrays_to_parameters([np.zeros(13), np.zeros(1)]),
    )
    strat.current_nonce = "nonce-r1"

    # A. Plaintext update rejected
    plain_res = _mk_fit_res([np.zeros(13), np.zeros(1)], 100, {
        "hospital_id": "HOSP-METRO-01", "doctor_id": "DOC-METRO-01", "head_doctor_id": "DOC-METRO-HEAD",
        "update_id": "upd-plain-1", "encrypted_ckks": False, "update_hash": "0x" + "1" * 64,
    })
    items, acc, rej = strat.validate_and_filter_updates(1, [plain_res], "nonce-r1")
    assert len(items) == 0 and any("plaintext" in r["reason"] for r in rej)

    # B. Tampered ciphertext rejected
    ct = common.ckks_encrypt_vector(strat.pub_ctx, np.zeros(common.NUM_PARAMS))
    good_hash = common.ckks_hash_ciphertext(ct)
    bad_ct = bytearray(ct)
    bad_ct[-5] ^= 0xAA
    tampered_res = _mk_fit_res([np.frombuffer(bytes(bad_ct), dtype=np.uint8)], 100, {
        "hospital_id": "HOSP-METRO-01", "doctor_id": "DOC-METRO-01", "head_doctor_id": "DOC-METRO-HEAD",
        "update_id": "upd-tamper-1", "encrypted_ckks": True, "update_hash": good_hash,
    })
    items, acc, rej = strat.validate_and_filter_updates(1, [tampered_res], "nonce-r1")
    assert len(items) == 0 and any("mismatch" in r["reason"] for r in rej)

    # C. Incomplete quorum (< 4 distinct hospitals) rejected by aggregate_fit
    agg, meta = strat.aggregate_fit(1, [plain_res], [])
    assert agg is None and meta.get("round_accepted") is False and strat.last_error is not None

    # D. Duplicate hospital submission rejected even if otherwise valid
    keys = common.ensure_hospital_eth_keys()
    metro_node = keys["nodes"]["HOSP-METRO-01"]
    metro_cmo = keys["cmos"]["HOSP-METRO-01"]
    cmo_sig = common.sign_cmo_approval(metro_cmo["private_key"], CHAIN_ID, CONTRACT, 1, "HOSP-METRO-01", "DOC-METRO-01", "DOC-METRO-HEAD", good_hash)
    auth_sig = common.sign_client_challenge(metro_node["private_key"], "nonce-r1", 1, "HOSP-METRO-01", "DOC-METRO-01", good_hash)
    dup_res = _mk_fit_res([np.frombuffer(ct, dtype=np.uint8)], 242, {
        "hospital_id": "HOSP-METRO-01", "doctor_id": "DOC-METRO-01", "head_doctor_id": "DOC-METRO-HEAD",
        "update_id": "upd-dup-1", "encrypted_ckks": True, "update_hash": good_hash,
        "cmo_signature_hex": cmo_sig.hex(), "client_auth_sig_hex": auth_sig.hex(),
    })
    with patch("flower_server.blockchain_ledger") as mock_bc:
        mock_bc.get_chain_id.return_value = CHAIN_ID
        mock_bc.contract_address = CONTRACT
        mock_bc.get_hospital_node_address.return_value = metro_node["address"]
        mock_bc.get_doctor_signer_address.return_value = metro_cmo["address"]
        mock_bc.verify_hospital_and_doctor_model_on_chain.return_value = {
            "is_fully_authentic": True, "verification_mode": "Ethereum Smart Contract (Live EVM)"
        }
        items, acc, rej = strat.validate_and_filter_updates(1, [dup_res, dup_res], "nonce-r1")
        assert len(acc) == 1 and len(items) == 1 and any("duplicate" in r["reason"] for r in rej)
    print(" [PASS] 4. Plaintext updates, tampered ciphertexts, duplicate hospitals, and incomplete quorum (<4) all rejected.")


def test_blockchain_offline_refuses_signed_submission():
    led = BlockchainLedger()
    led.w3 = None
    led.contract = None
    res = led.submit_verified_fl_model_update_signed(
        1, "HOSP-METRO-01", "DOC-METRO-01", "DOC-METRO-HEAD",
        "0x" + "a" * 64, b"\x01" * 65, "0x" + "2" * 40,
    )
    assert res["success"] is False and res["on_chain"] is False and res["tx_hash"] is None
    print(" [PASS] 5. Offline Ganache explicitly fails signed submission (never fakes on_chain success).")


def test_cumulative_rdp_accounting_and_isolation():
    with tempfile.TemporaryDirectory() as td:
        mgr = HospitalDatabaseManager(root_dir=td)
        # Calibrate noise for target_epsilon=1.0 over 2 steps
        nm = common.calibrate_noise_multiplier(1.0, 2)
        rdp1 = common.compute_step_rdp_vector(nm, 2).tolist()
        b1 = mgr.record_privacy_spend("HOSP-METRO-01", "r1", 0.0, nm, 2, rdp_vector=rdp1, target_epsilon=1.0)
        b2 = mgr.record_privacy_spend("HOSP-METRO-01", "r2", 0.0, nm, 2, rdp_vector=rdp1, target_epsilon=1.0)
        assert b1["target_epsilon_latest"] == 1.0
        assert b2["cumulative_achieved_epsilon_rdp"] > b1["cumulative_achieved_epsilon_rdp"], "Cumulative RDP must increase!"
        # Exact RDP composition MUST be tighter than naive epsilon sum
        assert b2["cumulative_achieved_epsilon_rdp"] < b2["cumulative_epsilon_basic"], (
            f"Expected RDP {b2['cumulative_achieved_epsilon_rdp']} < basic {b2['cumulative_epsilon_basic']}"
        )
        assert mgr.get_privacy_budget_summary("HOSP-APOLLO-02")["runs"] == 0
        print(
            f" [PASS] 6. Cumulative RDP accounting verified: target=1.0 | r1={b1['achieved_epsilon_latest']} "
            f"| r1+r2 RDP={b2['cumulative_achieved_epsilon_rdp']} (< naive sum {b2['cumulative_epsilon_basic']})."
        )


def test_risk_model_rejects_simulation_mislabel_and_fake_cv():
    sim_model = {
        "model": "sample-weighted logistic regression",
        "features": common.HEART_FEATURES,
        "coefficients": [0.1] * 13,
        "intercept": 0.0,
        "held_out_accuracy": 76.5,
        "roc_auc": 0.82,
        "simulation_only": True,
        "privacy_accounting": {"target_epsilon": 1.0, "achieved_epsilon_bound": 0.998},
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
        json.dump(sim_model, f)
        tmp_path = f.name
    try:
        orig_path = risk_model.GLOBAL_MODEL_PATH
        risk_model.GLOBAL_MODEL_PATH = tmp_path
        out = risk_model.predict_with_global_model(55, 135, 220, 145, 0, fbs=0, sex=1, cp=2, restecg=0, oldpeak=1.0)
        assert out["simulation_only"] is True
        assert out["is_global_federated"] is False
        assert "NOT Federated" in out["model"]
        assert out["cv_accuracy"] is None and out["cv_roc_auc"] is None, "Must NOT relabel held-out as CV!"
        assert out["held_out_accuracy"] == 76.5
        assert out["target_epsilon"] == 1.0 and out["privacy_epsilon"] == 0.998
        print(" [PASS] 7. Risk model flags simulation_only=True as NOT Federated & refuses to relabel held-out as CV.")
    finally:
        risk_model.GLOBAL_MODEL_PATH = orig_path
        os.unlink(tmp_path)


if __name__ == "__main__":
    print("=" * 74)
    print(" [*] RUNNING AUTOMATED REMEDIATION & NEGATIVE SECURITY TEST SUITE")
    print("=" * 74)
    test_unique_ethereum_identities()
    test_forged_cmo_signature_rejected()
    test_hospital_identity_spoofing_rejected()
    test_flower_server_rejects_plaintext_duplicates_and_incomplete_quorum()
    test_blockchain_offline_refuses_signed_submission()
    test_cumulative_rdp_accounting_and_isolation()
    test_risk_model_rejects_simulation_mislabel_and_fake_cv()
    print("=" * 74)
    print(" [ALL 7 AUTOMATED NEGATIVE & REGRESSION SUITES PASSED!]")
    print("=" * 74)
