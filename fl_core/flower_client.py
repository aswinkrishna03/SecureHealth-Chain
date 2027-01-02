"""
SecureHealth Chain - Real Flower (flwr) Hospital Edge Client
Security properties:
1. Reads training data STRICTLY from backend/data/hospitals/<hospital_id>.db
2. Holds ONLY the CKKS PUBLIC context (never the secret key!)
3. Authenticates to Flower server over certificate-verified TLS gRPC + ECDSA challenge-response
   signed by THIS hospital's unique Ethereum node key (verified on-chain via getHospitalNodeAddress)
4. Anchors DP-SGD + CKKS ciphertext hash on Ganache strictly FROM this hospital's own unique
   Ethereum node address with a real 65-byte ECDSA CMO signature verified by Solidity `ecrecover`
5. Persists per-round RDP privacy vectors in this hospital's SQLite DB (target vs achieved epsilon)
6. Verifies & persists the redistributed global model locally inside this hospital's SQLite DB
"""

import argparse
import os
import re
import secrets
import sys
from typing import Dict, List, Optional, Tuple

import flwr as fl
import numpy as np
from sklearn.model_selection import train_test_split

_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_backend = os.path.join(_root, "backend")
_fl = os.path.dirname(__file__)
for p in (_fl, _backend):
    if p not in sys.path:
        sys.path.insert(0, p)

from common import (
    CERTS_DIR,
    DEFAULT_LOCAL_STEPS,
    NUM_PARAMS,
    ckks_encrypt_vector,
    ckks_hash_ciphertext,
    ensure_fl_tls_certs,
    ensure_hospital_eth_keys,
    evaluate_parameters,
    get_shc_env,
    hash_parameters,
    load_ckks_public_context,
    sign_client_challenge,
    sign_cmo_approval,
    sign_cmo_extended_approval,
    train_local_dp_logistic,
)
from mtls_transport import start_mtls_flower_client
from zkp_fedavg import commit_hospital_update, verify_fedavg_zkp
from services.site_scope import Site

SITE = Site.from_env(os.environ)
SITE.preflight()
from services.blockchain_ledger import blockchain_ledger
from services.hospital_db_manager import hospital_db_manager
from services.identity_registry import IdentityTrustRegistry, identity_registry as default_identity_registry


def _read_local_cert_serial(cert_path: str) -> str:
    if not cert_path or not os.path.isfile(cert_path):
        return ""
    try:
        from cryptography import x509
        with open(cert_path, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        return hex(cert.serial_number)
    except Exception:
        return ""


def _default_client_cert_paths(hospital_id: str, certs_dir: str = CERTS_DIR) -> Tuple[str, str]:
    safe = re.sub(r"[^A-Za-z0-9_-]", "", hospital_id.strip().upper())
    return (
        os.path.join(certs_dir, f"client-{safe}.crt"),
        os.path.join(certs_dir, f"client-{safe}.key"),
    )


def parameters_from_ndarrays(ndarrays: List[np.ndarray]) -> np.ndarray:
    coef = np.asarray(ndarrays[0], dtype=np.float64).reshape(-1)
    intercept = float(np.asarray(ndarrays[1], dtype=np.float64).reshape(-1)[0])
    return np.append(coef, intercept)


def ndarrays_from_parameters(params: np.ndarray) -> List[np.ndarray]:
    return [np.asarray(params[:-1], dtype=np.float64), np.asarray([params[-1]], dtype=np.float64)]


class HospitalFlowerClient(fl.client.NumPyClient):
    def __init__(
        self,
        hospital_id: str,
        epsilon: float = 1.0,
        local_steps: int = DEFAULT_LOCAL_STEPS,
        total_rounds: int = 2,
        identity_registry: Optional[IdentityTrustRegistry] = None,
        doctor_id: Optional[str] = None,
        client_cert_path: Optional[str] = None,
    ):
        SITE.require(hospital_id)
        self.hospital_id = hospital_id.strip().upper()
        self.target_epsilon = float(epsilon)
        self.local_steps = int(local_steps)
        self.total_dp_steps = int(local_steps * total_rounds)

        # Dynamically resolve hospital, attending doctor, and CMO from authoritative IdentityTrustRegistry
        # (NO hardcoded 4-hospital mapping, NO default fallback, NO fabricated IDs!)
        reg = identity_registry if identity_registry is not None else default_identity_registry
        self.registry = reg
        resolved = reg.resolve_hospital_fl_identities(self.hospital_id, doctor_id=doctor_id)
        self.doctor_id = resolved["doctor_id"]
        self.head_doctor_id = resolved["head_doctor_id"]
        if SITE.hospital:
            import tenseal as ts
            if any(os.path.exists(os.path.join(CERTS_DIR, name))
                   for name in ("ckks_secret.ctx", "server.key", "ca.key")):
                raise PermissionError("Custodian, CA and server keys must stay off the hospital worker.")
            with open(os.path.join(CERTS_DIR, "ckks_public.ctx"), "rb") as stream:
                self.ckks_pub_ctx = ts.context_from(stream.read())
            if self.ckks_pub_ctx.has_secret_key():
                raise PermissionError("A public CKKS context is required.")
        else:
            self.ckks_pub_ctx = load_ckks_public_context()

        default_cert, _ = _default_client_cert_paths(self.hospital_id)
        self.cert_serial = _read_local_cert_serial(client_cert_path or default_cert)

        eth_keys = ensure_hospital_eth_keys()
        node_entry = eth_keys.get("nodes", {}).get(self.hospital_id)
        cmo_entry = eth_keys.get("cmos", {}).get(self.hospital_id)
        if SITE.hospital and (set(eth_keys.get("nodes", {})) != {SITE.hospital}
                              or eth_keys.get("cmos")):
            raise PermissionError("Provision only the hospital node key. CMO signing is independent.")
        if not node_entry or (not SITE.hospital and not cmo_entry):
            raise PermissionError(
                f"Local Ethereum signing keys missing for dynamically onboarded hospital '{self.hospital_id}'. "
                "Provision node/CMO keys securely inside hospital_eth_keys.json (no fallback keys allowed)."
            )
        self.node_address = node_entry["address"]
        self.node_private_key = node_entry["private_key"]
        if self.node_address.lower() != str(resolved["node_address"]).lower():
            raise PermissionError(
                f"Local node key address does not match authoritative registry for '{self.hospital_id}'."
            )
        # Phase 16C: Training client MUST NOT hold the CMO private key by default!
        # Only permitted behind explicit dev-only flag (ALLOW_DEV_CMO_AUTOSIGN=1 in SHC_ENV=development).
        self.allow_dev_cmo_autosign = (
            get_shc_env() in ("development", "dev", "local")
            and os.environ.get("ALLOW_DEV_CMO_AUTOSIGN", "0") == "1"
        )
        self.cmo_address = resolved["cmo_signer_address"]
        self.cmo_private_key = None
        if self.allow_dev_cmo_autosign:
            self.cmo_private_key = cmo_entry["private_key"]
            if cmo_entry["address"].lower() != str(resolved["cmo_signer_address"]).lower():
                raise PermissionError(
                    f"Local dev CMO key address does not match authoritative registry for '{self.head_doctor_id}'."
                )

        # Phase 16E: Initial eligibility check; dataset is ALSO refreshed live before EVERY fit() round!
        self._refresh_eligible_dataset()
        print(
            f"[Flower Client {self.hospital_id}] node={self.node_address[:10]}... | "
            f"auto_sign_cmo={self.allow_dev_cmo_autosign} | "
            f"train={len(self.y_train)}, val={len(self.y_val)} from {os.path.basename(hospital_db_manager.db_path(hospital_id))}."
        )

    def _refresh_eligible_dataset(self) -> str:
        """Rebuilds eligible local dataset from DB (respecting live consent withdrawals!) and returns snapshot hash."""
        import hashlib as _hl
        X_list, y_list, breakdown = hospital_db_manager.load_local_training_matrix(self.hospital_id)
        if len(y_list) < 4 or len(set(y_list)) < 2:
            raise ValueError(f"Hospital {self.hospital_id} has insufficient real consented labeled records ({len(y_list)}).")
        X = np.asarray(X_list, dtype=np.float64)
        y = np.asarray(y_list, dtype=np.int64)
        stratify = y if min(np.bincount(y)) >= 2 else None
        self.x_train, self.x_val, self.y_train, self.y_val = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=stratify
        )
        snap = _hl.sha256(X.tobytes() + y.tobytes()).hexdigest()
        return "0x" + snap

    def get_parameters(self, config: Dict) -> List[np.ndarray]:
        return ndarrays_from_parameters(np.zeros(NUM_PARAMS, dtype=np.float64))

    def fit(self, parameters: List[np.ndarray], config: Dict) -> Tuple[List[np.ndarray], int, Dict]:
        server_round = int(config.get("server_round", 1))
        challenge_nonce = str(config.get("challenge_nonce", ""))
        update_expires_at = str(config.get("update_expires_at", ""))
        target_epsilon = float(config.get("epsilon", self.target_epsilon))
        update_id = secrets.token_hex(12)
        init_vec = parameters_from_ndarrays(parameters)

        if SITE.hospital:
            current = self.registry.resolve_hospital_fl_identities(self.hospital_id, doctor_id=self.doctor_id)
            if (current["head_doctor_id"] != self.head_doctor_id
                    or current["cmo_signer_address"].lower() != self.cmo_address.lower()
                    or current["node_address"].lower() != self.node_address.lower()):
                raise PermissionError("Site credentials changed. Reconnect with the approved identities.")

        # 0. Phase 16E: Refresh eligible dataset live before EVERY round (enforces consent withdrawals!)
        consent_snapshot_hash = self._refresh_eligible_dataset()

        # 1. Local DP-SGD training on private hospital DB
        trained = train_local_dp_logistic(
            self.x_train,
            self.y_train,
            initial_parameters=init_vec,
            steps=self.local_steps,
            epsilon=target_epsilon,
            total_dp_steps=self.total_dp_steps,
        )
        new_params = trained["parameters"]
        val_metrics = evaluate_parameters(self.x_val, self.y_val, new_params)

        # 2. Persist per-round RDP vector inside THIS hospital's isolated DB
        budget = hospital_db_manager.record_privacy_spend(
            self.hospital_id,
            round_label=f"flower-r{server_round}",
            epsilon_spent=trained["step_achieved_epsilon"],
            noise_multiplier=trained["noise_multiplier"],
            steps=self.local_steps,
            delta=trained["delta"],
            rdp_vector=trained["rdp_vector"],
            target_epsilon=target_epsilon,
        )

        # 3. Encrypt DP-noised weights with TenSEAL CKKS public context BEFORE transmission
        ct_bytes = ckks_encrypt_vector(self.ckks_pub_ctx, new_params)
        ct_hash = ckks_hash_ciphertext(ct_bytes)

        # 4. Real 65-byte ECDSA CMO signature — NEVER auto-signed unless explicit dev flag is enabled!
        # Independent approval continuation loop: persists exact encrypted artifact, waits for external CMO
        # decision in `model_lifecycle`, re-verifies consent snapshot + artifact SHA-256, NEVER retrains!
        chain_id = blockchain_ledger.get_chain_id()
        contract_addr = blockchain_ledger.contract_address or "0x0000000000000000000000000000000000000000"
        if not self.cmo_private_key:
            import time as _time
            from services.model_lifecycle import model_lifecycle as default_lc
            lc = getattr(self, "lifecycle_service", None) or default_lc
            artifacts_dir = getattr(self, "artifacts_dir", os.path.join(_fl, "pending_artifacts", self.hospital_id))
            os.makedirs(artifacts_dir, exist_ok=True)
            artifact_path = os.path.join(artifacts_dir, f"{update_id}.ckks.bin")
            with open(artifact_path, "wb") as af:
                af.write(ct_bytes)

            lc.create_update(
                run_id=str(config.get("run_id", f"r{server_round}")),
                round_number=server_round,
                hospital_id=self.hospital_id,
                doctor_id=self.doctor_id,
                parent_model_hash=str(config.get("parent_model_hash", "0x" + "0" * 64)),
                challenge_nonce=challenge_nonce,
                update_id=update_id,
                expires_at=update_expires_at or None,
            )
            lc.submit_for_approval(
                update_id=update_id,
                ciphertext_hash=ct_hash,
                sample_count=len(self.y_train),
                consent_snapshot_hash=consent_snapshot_hash,
                eval_metrics=val_metrics,
                privacy_summary=budget,
                dataset_provenance=os.path.basename(hospital_db_manager.db_path(self.hospital_id)),
                actor_id=self.doctor_id,
                artifact_path=artifact_path,
            )

            wait_timeout = float(getattr(self, "approval_timeout_seconds", config.get("approval_timeout_seconds", 0)))
            deadline = _time.monotonic() + max(0.0, wait_timeout)
            bundle = lc.get_approved_bundle(update_id)
            while bundle is None and _time.monotonic() < deadline:
                cur = lc.get_update(update_id)
                if cur and cur["state"] in ("REJECTED", "EXPIRED"):
                    raise PermissionError(f"CMO rejected or expired update {update_id}: {cur.get('rejection_reason')}")
                _time.sleep(0.25)
                bundle = lc.get_approved_bundle(update_id)

            if bundle is None:
                raise PermissionError(
                    f"Independent CMO authorization pending for update {update_id} (artifact persisted at {os.path.basename(artifact_path)}). "
                    "Approve via POST /api/lifecycle/cmo-decision before submitting."
                )

            # Re-verify consent did NOT change while awaiting CMO sign-off!
            live_snap = self._refresh_eligible_dataset()
            if live_snap != consent_snapshot_hash:
                lc.transition(update_id, "REJECTED", "consent-enforcer", detail="Consent changed while awaiting CMO approval")
                raise PermissionError(f"Update {update_id} invalidated: patient research consent changed during approval wait.")

            # Reload EXACT approved encrypted artifact (NEVER retrain or swap bytes!)
            with open(artifact_path, "rb") as af:
                ct_bytes = af.read()
            if ckks_hash_ciphertext(ct_bytes).lower() != str(bundle["update"]["ciphertext_hash"]).lower():
                lc.transition(update_id, "REJECTED", "integrity-guard", detail="Artifact tampered after CMO approval")
                raise PermissionError(f"Encrypted artifact integrity mismatch after CMO approval for {update_id}.")

            approval = bundle["approvals"][0]
            cmo_sig = bytes.fromhex(approval["signature_hex"])
            cmo_ext_sig = bytes.fromhex(approval["extended_signature_hex"]) if approval.get("extended_signature_hex") else b""
            lc.transition(update_id, "SUBMITTED", self.doctor_id, detail="Submitting approved encrypted artifact")
        else:
            cmo_sig = sign_cmo_approval(
                self.cmo_private_key, chain_id, contract_addr, server_round,
                self.hospital_id, self.doctor_id, self.head_doctor_id, ct_hash,
            )
            cmo_ext_sig = sign_cmo_extended_approval(
                self.cmo_private_key, chain_id, contract_addr, server_round,
                self.hospital_id, self.node_address, self.doctor_id, self.head_doctor_id,
                challenge_nonce, update_expires_at, ct_hash,
            )

        # 5. Hospital ECDSA challenge-response signature proving sender identity to Flower server
        client_auth_sig = sign_client_challenge(
            self.node_private_key, challenge_nonce, server_round,
            self.hospital_id, self.doctor_id, ct_hash,
        )

        # 6. Submit signed update strictly FROM this hospital's own unique node key (local raw-tx signing!)
        receipt = blockchain_ledger.submit_verified_fl_model_update_signed(
            server_round, self.hospital_id, self.doctor_id, self.head_doctor_id,
            ct_hash, cmo_sig, self.node_address, node_private_key=self.node_private_key,
        )
        if not receipt.get("success") or not receipt.get("on_chain"):
            raise RuntimeError(f"On-chain signed submission failed for {self.hospital_id}: {receipt.get('error')}")

        print(
            f"[Flower Client {self.hospital_id}] R#{server_round} | val_acc={val_metrics['accuracy']}% "
            f"CKKS={len(ct_bytes)}B hash={ct_hash[:12]}... block=#{receipt['block_number']} "
            f"| target_eps={target_epsilon} step_eps={trained['step_achieved_epsilon']} "
            f"cum_rdp_eps={budget['cumulative_achieved_epsilon_rdp']}"
        )

        ct_array = np.frombuffer(ct_bytes, dtype=np.uint8).copy()
        # Zero-knowledge Pedersen commitment over local DP-noised parameters (perfectly hiding;
        # secret blindings stay strictly inside this hospital process, NEVER sent to Central!)
        import json as _json
        zkp_bundle, zkp_blindings = commit_hospital_update(
            self.hospital_id, trained["params"], int(len(self.y_train))
        )
        self._last_zkp_blindings = zkp_blindings
        self._last_zkp_bundle = zkp_bundle

        fit_metrics = {
            "hospital_id": self.hospital_id,
            "zkp_commitment_json": _json.dumps(zkp_bundle, separators=(",", ":")),
            "doctor_id": self.doctor_id,
            "head_doctor_id": self.head_doctor_id,
            "node_address": self.node_address,
            "cert_serial": self.cert_serial,
            "update_id": update_id,
            "challenge_nonce": challenge_nonce,
            "update_expires_at": update_expires_at,
            "update_hash": ct_hash,
            "cmo_signature_hex": cmo_sig.hex(),
            "cmo_extended_sig_hex": cmo_ext_sig.hex(),
            "client_auth_sig_hex": client_auth_sig.hex(),
            "encrypted_ckks": True,
            "ciphertext_bytes": int(len(ct_bytes)),
            "tx_hash": str(receipt["tx_hash"]),
            "block_number": int(receipt["block_number"]),
            "local_accuracy": float(val_metrics["accuracy"]),
            "local_loss": float(val_metrics["loss"]),
            "local_roc_auc": float(val_metrics["roc_auc"] or 0.0),
            "target_epsilon": float(target_epsilon),
            "achieved_epsilon": float(trained["achieved_epsilon"]),
            "cumulative_achieved_epsilon_rdp": float(budget["cumulative_achieved_epsilon_rdp"]),
        }
        return [ct_array], int(len(self.y_train)), fit_metrics

    def evaluate(self, parameters: List[np.ndarray], config: Dict) -> Tuple[float, int, Dict]:
        server_round = int(config.get("server_round", 1))
        expected_hash = str(config.get("global_model_hash", ""))
        vec = parameters_from_ndarrays(parameters)
        # Independently verify Central's announced hash against the immutable blockchain record!
        chain_verify = blockchain_ledger.get_global_model_hash_on_chain(server_round)
        on_chain_hash = str(chain_verify.get("global_model_hash") or "")
        computed_hash = hash_parameters(vec)
        if (
            not chain_verify.get("on_chain")
            or not on_chain_hash
            or on_chain_hash.lower() != expected_hash.lower()
            or on_chain_hash.lower() != computed_hash.lower()
        ):
            metrics = evaluate_parameters(self.x_val, self.y_val, vec)
            return float(metrics["loss"]), int(len(self.y_val)), {
                "hospital_id": self.hospital_id,
                "accuracy": float(metrics["accuracy"]),
                "roc_auc": float(metrics["roc_auc"] or 0.0),
                "f1_score": float(metrics["f1_score"]),
                "global_hash_verified": False,
                "adoption_decision": "REJECTED_CHAIN_MISMATCH",
            }
        # Phase 11: Verify real secp256k1 Pedersen + Schnorr ZKP when present (or fail closed when REQUIRE_ZKP=1)
        require_zkp = os.getenv("REQUIRE_ZKP", "0").strip().lower() in ("1", "true", "yes")
        zkp_proof_raw = str(config.get("zkp_proof_json", "") or "").strip()
        zkp_bundles_raw = str(config.get("zkp_hospital_bundles_json", "") or "").strip()
        zkp_verified = None
        if zkp_proof_raw or zkp_bundles_raw or require_zkp:
            import json as _json
            try:
                if not zkp_proof_raw or not zkp_bundles_raw:
                    raise ValueError("Missing ZKP proof or hospital commitment bundles.")
                zkp_res = verify_fedavg_zkp(
                    _json.loads(zkp_proof_raw),
                    _json.loads(zkp_bundles_raw),
                    candidate_weights=vec,
                )
            except Exception as exc:
                zkp_res = {"valid": False, "reason": str(exc)}
            if not zkp_res.get("valid"):
                metrics = evaluate_parameters(self.x_val, self.y_val, vec)
                return float(metrics["loss"]), int(len(self.y_val)), {
                    "hospital_id": self.hospital_id,
                    "accuracy": float(metrics["accuracy"]),
                    "roc_auc": float(metrics["roc_auc"] or 0.0),
                    "f1_score": float(metrics["f1_score"]),
                    "global_hash_verified": False,
                    "zkp_verified": False,
                    "adoption_decision": "REJECTED_ZKP_INVALID",
                }
            zkp_verified = True
        # Phase 16G: Evaluate candidate locally BEFORE promoting to active model!
        decision = hospital_db_manager.evaluate_and_promote_candidate_model(
            self.hospital_id,
            round_number=server_round,
            expected_hash=expected_hash,
            candidate_vec=vec,
            x_val=self.x_val,
            y_val=self.y_val,
            blockchain_tx_hash=str(config.get("global_tx_hash", "")),
            blockchain_block=int(config.get("global_block", 0)) or None,
        )
        metrics = evaluate_parameters(self.x_val, self.y_val, vec)
        return float(metrics["loss"]), int(len(self.y_val)), {
            "hospital_id": self.hospital_id,
            "accuracy": float(metrics["accuracy"]),
            "roc_auc": float(metrics["roc_auc"] or 0.0),
            "f1_score": float(metrics["f1_score"]),
            "global_hash_verified": bool(decision.get("adopted")),
            "zkp_verified": zkp_verified,
            "adoption_decision": str(decision.get("decision")),
        }


def main():
    parser = argparse.ArgumentParser(description="SecureHealth Chain Flower Hospital Client (CKKS + Genuine mTLS + ECDSA)")
    parser.add_argument("--hospital-id", required=True)
    parser.add_argument("--server", default="127.0.0.1:8085")
    parser.add_argument("--epsilon", type=float, default=1.0)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--registry-db", default="")
    parser.add_argument("--doctor-id", default="")
    parser.add_argument("--client-cert", default="")
    parser.add_argument("--client-key", default="")
    parser.add_argument("--approval-timeout", type=float, default=180.0, help="Seconds to wait for independent human CMO approval.")
    args = parser.parse_args()

    SITE.require(args.hospital_id)
    if SITE.hospital and args.registry_db:
        parser.error("A site worker uses its bound identity registry.")
    # A site only receives its own client identity and the public CA.
    tls = {"ca_cert": os.path.join(CERTS_DIR, "ca.crt")} if SITE.hospital else ensure_fl_tls_certs()
    def_cert, def_key = _default_client_cert_paths(args.hospital_id)
    cert_path = args.client_cert or def_cert
    key_path = args.client_key or def_key
    if not os.path.isfile(cert_path) or not os.path.isfile(key_path):
        raise FileNotFoundError(
            f"mTLS client certificate/key missing for '{args.hospital_id}': {cert_path}, {key_path} (fail-closed)."
        )
    with open(tls["ca_cert"], "rb") as f:
        ca_cert_bytes = f.read()
    with open(cert_path, "rb") as f:
        client_cert_bytes = f.read()
    with open(key_path, "rb") as f:
        client_key_bytes = f.read()

    reg = IdentityTrustRegistry(db_path=args.registry_db) if args.registry_db else default_identity_registry
    client = HospitalFlowerClient(
        args.hospital_id,
        epsilon=args.epsilon,
        total_rounds=args.rounds,
        identity_registry=reg,
        doctor_id=args.doctor_id or None,
        client_cert_path=cert_path,
    )
    client.approval_timeout_seconds = float(args.approval_timeout)
    start_mtls_flower_client(
        server_address=args.server,
        client=client.to_client(),
        ca_cert_bytes=ca_cert_bytes,
        client_cert_bytes=client_cert_bytes,
        client_key_bytes=client_key_bytes,
    )


if __name__ == "__main__":
    with SITE.runtime_lock():
        main()
