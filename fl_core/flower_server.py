"""
SecureHealth Chain - Real Flower (flwr) Central Server
Strict security enforcement:
1. Certificate-verified TLS gRPC transport (no plaintext --insecure)
2. Fresh CSPRNG challenge_nonce per round; verifies client ECDSA signature against ON-CHAIN
   `getHospitalNodeAddress(hospital_id)` (never trusts self-reported Flower metadata!)
3. Verifies real 65-byte CMO ECDSA approval signature against ON-CHAIN `getDoctorSignerAddress(head_doctor_id)`
4. Recomputes SHA-256 over received CKKS ciphertext bytes (rejects plaintext & wire tampering)
5. Rejects duplicate hospitals in the same round and REJECTS incomplete rounds (< min_verified_hospitals distinct!)
6. Performs genuine TenSEAL CKKS homomorphic FedAvg (aggregate-only decryption)
7. Anchors global model hash on Ganache, writes fresh run manifest `fl_core/last_flower_run.json`,
   and distributes global weights + hash back to every participating hospital
"""

import argparse
import datetime
import json
import os
import secrets
import sys
from typing import Any, Dict, List, Optional, Tuple, Union

import flwr as fl
import numpy as np
from flwr.common import EvaluateRes, FitRes, Parameters, Scalar, ndarrays_to_parameters, parameters_to_ndarrays
from flwr.server.client_proxy import ClientProxy

_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_backend = os.path.join(_root, "backend")
_fl = os.path.dirname(__file__)
for p in (_fl, _backend):
    if p not in sys.path:
        sys.path.insert(0, p)

from common import (
    GLOBAL_MODEL_PATH,
    HEART_FEATURES,
    NUM_PARAMS,
    archive_global_model,
    ckks_hash_ciphertext,
    ensure_fl_tls_certs,
    hash_parameters,
    load_ckks_public_context,
    verify_client_challenge,
    verify_cmo_approval,
    verify_cmo_extended_approval,
)
from ckks_custodian import CKKSAggregateCustodian, aggregate_ciphertexts_homomorphic
from custodian_service import RemoteCKKSCustodianClient


def build_default_custodian(public_ctx=None, identity_registry=None):
    """
    Selects the isolated remote HTTP/HTTPS CKKS custodian whenever `CUSTODIAN_URL` is configured.
    Fails closed when `REQUIRE_REMOTE_CUSTODIAN=1` and `CUSTODIAN_URL` is missing so staging/
    production coordinators never fall back to local `ckks_secret.ctx` custody.
    """
    custodian_url = os.getenv("CUSTODIAN_URL", "").strip()
    require_remote = os.getenv("REQUIRE_REMOTE_CUSTODIAN", "0").strip().lower() in ("1", "true", "yes")
    if custodian_url:
        token = os.getenv("CUSTODIAN_API_TOKEN", "").strip()
        return RemoteCKKSCustodianClient(base_url=custodian_url, api_token=token)
    if require_remote:
        raise RuntimeError(
            "REQUIRE_REMOTE_CUSTODIAN=1 but CUSTODIAN_URL is not configured (fail-closed)."
        )
    return CKKSAggregateCustodian(public_ctx=public_ctx, identity_registry=identity_registry)
from mtls_transport import PeerCertStore, start_mtls_flower_server
from services.blockchain_ledger import blockchain_ledger
from services.identity_registry import IdentityTrustRegistry, identity_registry as default_identity_registry
from services.model_lifecycle import ModelUpdateLifecycleService, model_lifecycle as default_model_lifecycle

RUN_MANIFEST_PATH = os.path.join(_fl, "last_flower_run.json")
UPDATE_TTL_SECONDS = 900
MAX_AGGREGATE_DELTA_NORM = 250.0


def validate_candidate_global_model(
    candidate_vec: np.ndarray,
    parent_vec: Optional[np.ndarray] = None,
    max_delta_norm: float = MAX_AGGREGATE_DELTA_NORM,
    max_param_abs: float = 1e4,
) -> Dict[str, Any]:
    """Central candidate numerical/delta validation BEFORE publication (Phase 16F)."""
    vec = np.asarray(candidate_vec, dtype=np.float64).reshape(-1)
    if vec.shape != (NUM_PARAMS,):
        return {"decision": "QUARANTINED", "reason": f"Unexpected parameter length {vec.shape[0]} (expected {NUM_PARAMS})."}
    if not np.all(np.isfinite(vec)):
        return {"decision": "QUARANTINED", "reason": "Candidate aggregate contains NaN or Inf."}
    if float(np.max(np.abs(vec))) > float(max_param_abs):
        return {"decision": "QUARANTINED", "reason": f"Candidate magnitude exceeds limit ({max_param_abs})."}
    delta_norm = None
    if parent_vec is not None and np.asarray(parent_vec).shape == (NUM_PARAMS,):
        delta_norm = float(np.linalg.norm(vec - np.asarray(parent_vec, dtype=np.float64)))
        if delta_norm > float(max_delta_norm):
            return {"decision": "QUARANTINED", "reason": f"Aggregate delta L2 norm {delta_norm:.2f} exceeds {max_delta_norm}.", "delta_norm": round(delta_norm, 4)}
    return {"decision": "ACCEPTED", "reason": "Candidate passed numerical, dimension & delta checks.", "delta_norm": round(delta_norm, 4) if delta_norm is not None else None}


class StrictVerifiedCKKSFedAvg(fl.server.strategy.FedAvg):
    def __init__(
        self,
        target_epsilon: float = 1.0,
        min_verified_hospitals: int = 2,
        run_id: str = "",
        identity_registry: Optional[IdentityTrustRegistry] = None,
        require_identity_registry: bool = True,
        require_cert_serial: bool = True,
        require_mtls_peer: bool = True,
        verified_tls_peers: Optional[PeerCertStore] = None,
        custodian: Optional[CKKSAggregateCustodian] = None,
        lifecycle_service: Optional[ModelUpdateLifecycleService] = None,
        federation_id: str = "securehealth-main",
        *args,
        **kwargs,
    ):
        super().__init__(*args, **kwargs)
        self.target_epsilon = float(target_epsilon)
        self.min_verified_hospitals = int(min_verified_hospitals)
        self.run_id = run_id or secrets.token_hex(8)
        self.identity_registry = identity_registry if identity_registry is not None else default_identity_registry
        self.require_identity_registry = bool(require_identity_registry)
        self.require_cert_serial = bool(require_cert_serial)
        self.require_mtls_peer = bool(require_mtls_peer)
        self.verified_tls_peers = verified_tls_peers or PeerCertStore()
        # Coordinator holds ONLY the public CKKS context; decryption goes strictly through custodian!
        self.pub_ctx = load_ckks_public_context()
        self.custodian = custodian or build_default_custodian(
            public_ctx=self.pub_ctx,
            identity_registry=self.identity_registry if self.require_identity_registry else None,
        )
        self.lifecycle_service = lifecycle_service or default_model_lifecycle
        self.federation_id = federation_id
        self.current_nonce: str = ""
        self.current_nonce_expires_at: str = ""
        self.round_history: List[Dict] = []
        self.last_global_params: Optional[np.ndarray] = None
        self.last_global_meta: Dict = {}
        self.last_zkp_commitments: List[Dict[str, Any]] = []
        self.last_error: Optional[str] = None
        self._model_version_counter: int = 0

    def configure_fit(self, server_round, parameters, client_manager):
        self.current_nonce = secrets.token_urlsafe(24)
        self.current_nonce_expires_at = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=UPDATE_TTL_SECONDS)
        ).isoformat()
        parent_hash = self.last_global_meta.get("global_model_hash", "0x" + "0" * 64)
        cfg = super().configure_fit(server_round, parameters, client_manager)
        enriched = []
        for client, fit_ins in cfg:
            fit_ins.config["server_round"] = server_round
            fit_ins.config["run_id"] = self.run_id
            fit_ins.config["parent_model_hash"] = parent_hash
            fit_ins.config["epsilon"] = self.target_epsilon
            fit_ins.config["challenge_nonce"] = self.current_nonce
            fit_ins.config["update_expires_at"] = self.current_nonce_expires_at
            enriched.append((client, fit_ins))
        return enriched

    def configure_evaluate(self, server_round, parameters, client_manager):
        cfg = super().configure_evaluate(server_round, parameters, client_manager)
        enriched = []
        for client, eval_ins in cfg:
            eval_ins.config["server_round"] = server_round
            eval_ins.config["global_model_hash"] = self.last_global_meta.get("global_model_hash", "")
            eval_ins.config["global_tx_hash"] = str(self.last_global_meta.get("blockchain_tx_hash", ""))
            eval_ins.config["global_block"] = int(self.last_global_meta.get("blockchain_block") or 0)
            if self.last_global_meta.get("zkp_proof_json"):
                eval_ins.config["zkp_proof_json"] = str(self.last_global_meta["zkp_proof_json"])
            if self.last_global_meta.get("zkp_hospital_bundles"):
                eval_ins.config["zkp_hospital_bundles_json"] = json.dumps(
                    self.last_global_meta["zkp_hospital_bundles"], separators=(",", ":")
                )
            enriched.append((client, eval_ins))
        return enriched

    def validate_and_filter_updates(
        self, server_round: int, results: List[Tuple[ClientProxy, FitRes]], challenge_nonce: str
    ) -> Tuple[List[Tuple[int, bytes]], List[str], List[Dict]]:
        encrypted_items: List[Tuple[int, bytes]] = []
        accepted_hospitals: List[str] = []
        zkp_bundles: List[Dict[str, Any]] = []
        seen_hospitals = set()
        rejected: List[Dict] = []
        require_zkp = os.getenv("REQUIRE_ZKP", "0").strip().lower() in ("1", "true", "yes")

        chain_id = blockchain_ledger.get_chain_id()
        contract_addr = blockchain_ledger.contract_address or ""

        for client_proxy, fit_res in results:
            metrics = fit_res.metrics or {}
            hid = str(metrics.get("hospital_id", "")).strip().upper()
            doc_id = str(metrics.get("doctor_id", "")).strip()
            head_id = str(metrics.get("head_doctor_id", "")).strip()
            reported_node = str(metrics.get("node_address", "")).strip()
            reported_cert_serial = str(metrics.get("cert_serial", "")).strip() or None
            update_id = str(metrics.get("update_id", "")).strip()
            client_nonce = str(metrics.get("challenge_nonce", challenge_nonce)).strip()
            update_expires_at = str(metrics.get("update_expires_at", self.current_nonce_expires_at)).strip()
            declared_hash = str(metrics.get("update_hash", "")).strip()
            cmo_sig_hex = str(metrics.get("cmo_signature_hex", "")).strip()
            cmo_ext_sig_hex = str(metrics.get("cmo_extended_sig_hex", "")).strip()
            auth_sig_hex = str(metrics.get("client_auth_sig_hex", "")).strip()

            def _reject(reason: str):
                rejected.append({"hospital_id": hid, "reason": reason})
                if self.identity_registry is not None and hasattr(self.identity_registry, "_audit"):
                    try:
                        conn = self.identity_registry._connect()
                        self.identity_registry._audit(
                            conn, "FL_UPDATE_REJECTED", hid or "UNKNOWN", "REJECTED",
                            {"round": int(server_round), "update_id": update_id, "reason": reason[:200]},
                            None,
                        )
                        conn.commit()
                        conn.close()
                    except Exception:
                        pass

            # 0. Never accept leaked private keys in Flower metrics
            if any(k in metrics for k in ("node_private_key", "cmo_private_key", "private_key")):
                _reject("security violation: private key material sent in metrics")
                continue

            # 0b. Bind update strictly to the REAL OpenSSL-verified mTLS peer certificate (NEVER trust metric cert_serial alone!)
            verified_cert_serial = reported_cert_serial
            if self.require_mtls_peer and client_proxy is not None:
                tls_peer = self.verified_tls_peers.get(client_proxy.cid)
                if not tls_peer:
                    _reject("missing verified mTLS peer certificate binding for client connection")
                    continue
                if tls_peer["hospital_id"].upper() != hid:
                    _reject(f"mTLS certificate hospital mismatch (cert={tls_peer['hospital_id']}, claimed={hid})")
                    continue
                verified_cert_serial = tls_peer["cert_serial"]

            # 1. Reject duplicate hospital participation in the same round
            if not hid or hid in seen_hospitals:
                _reject("missing or duplicate hospital_id")
                continue

            # 1b. Require challenge nonce match & fresh update binding fields
            if not challenge_nonce or client_nonce != challenge_nonce:
                _reject("challenge nonce mismatch or replay")
                continue
            if not update_id:
                _reject("missing unique update_id")
                continue

            # 2. Reject plaintext / non-CKKS updates
            if not bool(metrics.get("encrypted_ckks", False)):
                _reject("plaintext update rejected (CKKS required)")
                continue
            nds = parameters_to_ndarrays(fit_res.parameters)
            if not nds or nds[0].dtype != np.uint8:
                _reject("invalid ciphertext encoding")
                continue
            ct_bytes = nds[0].tobytes()
            if len(ct_bytes) < 64 or len(ct_bytes) > 10 * 1024 * 1024:
                _reject("invalid or oversized CKKS ciphertext payload")
                continue

            # 3. Recompute SHA-256 over exact received CKKS ciphertext bytes
            recomputed_hash = ckks_hash_ciphertext(ct_bytes)
            if recomputed_hash.lower() != declared_hash.lower():
                _reject("ciphertext SHA-256 mismatch (tampered)")
                continue

            # 3b. FAIL-CLOSED runtime check against authoritative IdentityTrustRegistry
            # Catches hospitals suspended, revoked, expired, or unverified AFTER launcher start!
            reg_node_addr = ""
            if self.require_identity_registry:
                if self.identity_registry is None:
                    _reject("identity registry unavailable (fail-closed)")
                    continue
                try:
                    reg_auth = self.identity_registry.is_hospital_node_authorized(
                        hid, reported_node, cert_serial=verified_cert_serial, require_cert=self.require_cert_serial
                    )
                    if reg_auth.get("authorized") and verified_cert_serial:
                        cert_auth = self.identity_registry.is_certificate_authorized(hid, verified_cert_serial)
                        if not cert_auth.get("authorized"):
                            reg_auth = cert_auth
                except Exception as exc:
                    _reject(f"identity registry outage (fail-closed): {exc}")
                    continue
                if not reg_auth.get("authorized"):
                    _reject(f"registry rejected hospital: {reg_auth.get('reason')}")
                    continue
                reg_node_addr = str(reg_auth.get("node_address") or "")

            # 4. Authenticate client via ECDSA challenge-response against authoritative nodeAddress
            #    (and ON-CHAIN getHospitalNodeAddress when live EVM is queried)
            on_chain_node = blockchain_ledger.get_hospital_node_address(hid)
            if reg_node_addr and on_chain_node and reg_node_addr.lower() != on_chain_node.lower():
                _reject("node address mismatch between registry and blockchain")
                continue
            expected_node = on_chain_node or reg_node_addr
            try:
                auth_sig = bytes.fromhex(auth_sig_hex)
            except ValueError:
                auth_sig = b""
            if not expected_node or not verify_client_challenge(
                expected_node, auth_sig, challenge_nonce, server_round, hid, doc_id, recomputed_hash
            ):
                _reject("client ECDSA authentication failed (identity spoofing?)")
                continue

            # 5. STRICT FAIL-CLOSED CMO AUTHORIZATION (NO optional bypass for missing CMOs!)
            on_chain_cmo = blockchain_ledger.get_doctor_signer_address(head_id)
            if self.require_identity_registry:
                if self.identity_registry is None:
                    _reject("identity registry unavailable during CMO verification (fail-closed)")
                    continue
                try:
                    cmo_check = self.identity_registry.verify_cmo_authorization_detailed(
                        head_id, hid, on_chain_cmo or ""
                    )
                except Exception as exc:
                    _reject(f"identity registry outage during CMO check (fail-closed): {exc}")
                    continue
                if not cmo_check.get("authorized"):
                    _reject(f"CMO authorization rejected: {cmo_check.get('reason')}")
                    continue
                expected_cmo = cmo_check.get("signer_address") or on_chain_cmo
            else:
                expected_cmo = on_chain_cmo

            if not expected_cmo:
                _reject("missing authorized CMO signer address")
                continue

            # 5b. Verify real 65-byte CMO ECDSA approval signature against expected signer & exact digest
            try:
                cmo_sig = bytes.fromhex(cmo_sig_hex)
            except ValueError:
                cmo_sig = b""
            if not verify_cmo_approval(
                expected_cmo, cmo_sig, chain_id, contract_addr, server_round, hid, doc_id, head_id, recomputed_hash
            ):
                _reject("invalid or forged CMO ECDSA signature")
                continue

            # 5c. If extended approval signature provided, verify it binds node_address, challenge_nonce & expiry
            if cmo_ext_sig_hex:
                try:
                    ext_sig = bytes.fromhex(cmo_ext_sig_hex)
                except ValueError:
                    ext_sig = b""
                if not verify_cmo_extended_approval(
                    expected_cmo, ext_sig, chain_id, contract_addr, server_round,
                    hid, expected_node, doc_id, head_id, challenge_nonce, update_expires_at, recomputed_hash,
                ):
                    _reject("invalid extended CMO approval binding (node/nonce/expiry mismatch)")
                    continue

            # 6. Full 4-point on-chain verification gate (requires live EVM commitment!)
            gate = blockchain_ledger.verify_hospital_and_doctor_model_on_chain(hid, doc_id, head_id, recomputed_hash)
            if not gate.get("is_fully_authentic") or "Live EVM" not in str(gate.get("verification_mode", "")):
                _reject(f"failed live on-chain 4-point gate: {gate}")
                continue

            # 7. Atomically bind update ONLY AFTER all identity, cert, signature & on-chain checks pass
            #    (failed validations NEVER poison the replay database!)
            if self.require_identity_registry and self.identity_registry is not None:
                try:
                    replay_res = self.identity_registry.bind_and_check_update_replay(
                        server_round, hid, expected_node, update_id,
                        recomputed_hash, challenge_nonce, update_expires_at,
                    )
                except Exception as exc:
                    _reject(f"replay check outage (fail-closed): {exc}")
                    continue
                if not replay_res.get("accepted"):
                    _reject(replay_res.get("reason", "replayed or expired update"))
                    continue

            zkp_raw = str(metrics.get("zkp_commitment_json", "") or "").strip()
            parsed_zkp = None
            if zkp_raw:
                try:
                    cand_zkp = json.loads(zkp_raw)
                    if (
                        isinstance(cand_zkp, dict)
                        and cand_zkp.get("hospital_id") == hid
                        and int(cand_zkp.get("num_params", 0)) == NUM_PARAMS
                        and isinstance(cand_zkp.get("commitments"), list)
                        and len(cand_zkp["commitments"]) == NUM_PARAMS
                    ):
                        parsed_zkp = cand_zkp
                    else:
                        raise ValueError("malformed ZKP commitment bundle")
                except Exception as exc:
                    _reject(f"invalid ZKP commitment: {exc}")
                    continue
            elif require_zkp:
                _reject("missing required Pedersen ZKP commitment (REQUIRE_ZKP=1)")
                continue

            seen_hospitals.add(hid)
            accepted_hospitals.append(hid)
            encrypted_items.append((int(fit_res.num_examples), ct_bytes))
            if parsed_zkp is not None:
                zkp_bundles.append(parsed_zkp)
            print(f"[Flower Gate] R#{server_round} ACCEPTED {hid} (update={update_id[:10]}..., node={expected_node[:10]}..., CMO={expected_cmo[:10]}..., CKKS={len(ct_bytes)}B)")

        self.last_zkp_commitments = zkp_bundles
        return encrypted_items, accepted_hospitals, rejected

    def aggregate_fit(
        self,
        server_round: int,
        results: List[Tuple[ClientProxy, FitRes]],
        failures: List[Union[Tuple[ClientProxy, FitRes], BaseException]],
    ) -> Tuple[Optional[Parameters], Dict[str, Scalar]]:
        encrypted_items, accepted_hospitals, rejected = self.validate_and_filter_updates(
            server_round, results, self.current_nonce
        )
        for r in rejected:
            print(f"[Flower Gate] R#{server_round} REJECTED {r['hospital_id']}: {r['reason']}")

        # STRICT QUORUM: reject incomplete round if fewer than min_verified_hospitals distinct hospitals passed!
        if len(set(accepted_hospitals)) < self.min_verified_hospitals:
            msg = f"Round #{server_round} REJECTED (incomplete quorum: {len(set(accepted_hospitals))}/{self.min_verified_hospitals} verified hospitals)."
            print(f"[Flower Server] {msg}")
            self.last_error = msg
            return None, {
                "accepted_count": len(accepted_hospitals),
                "rejected_count": len(rejected),
                "round_accepted": False,
            }

        # 1. Pure homomorphic aggregation using ONLY public CKKS context (capped influence weighting)
        parent_hash = self.last_global_meta.get("global_model_hash", "0x" + "0" * 64)
        agg_ct_bytes, total_weight = aggregate_ciphertexts_homomorphic(self.pub_ctx, encrypted_items)

        # 2. Request quorum-gated aggregate-only decryption from isolated CKKSAggregateCustodian
        try:
            global_vec = self.custodian.decrypt_verified_aggregate(
                agg_ct_bytes,
                round_number=server_round,
                accepted_hospitals=accepted_hospitals,
                min_quorum=self.min_verified_hospitals,
                requester_id=f"flower-coord-{self.run_id}",
            )
        except Exception as exc:
            msg = f"Round #{server_round} REJECTED by CKKS custodian: {exc}"
            print(f"[Flower Server] {msg}")
            self.last_error = msg
            return None, {"accepted_count": len(accepted_hospitals), "round_accepted": False, "reason": str(exc)}

        # 3. Central candidate validation BEFORE blockchain publication (Phase 16F)
        val_check = validate_candidate_global_model(global_vec, parent_vec=self.last_global_params)
        if val_check["decision"] != "ACCEPTED":
            msg = f"Round #{server_round} {val_check['decision']}: {val_check['reason']}"
            print(f"[Flower Server] {msg}")
            self.last_error = msg
            return None, {"accepted_count": len(accepted_hospitals), "round_accepted": False, "validation_decision": val_check["decision"]}

        self.last_global_params = global_vec
        global_hash = hash_parameters(global_vec)
        receipt = blockchain_ledger.publish_global_fl_model(server_round, global_hash)
        if not receipt.get("on_chain"):
            msg = f"Round #{server_round} REJECTED: failed to anchor global model hash on live Ganache."
            print(f"[Flower Server] {msg}")
            self.last_error = msg
            return None, {"accepted_count": len(accepted_hospitals), "round_accepted": False}

        # 4. Record immutable global model publication history (Phase 16H)
        self._model_version_counter += 1
        try:
            self.lifecycle_service.publish_global_model_immutable(
                federation_id=self.federation_id,
                run_id=self.run_id,
                model_version=self._model_version_counter,
                round_number=server_round,
                parent_model_hash=parent_hash,
                candidate_model_hash=global_hash,
                participant_ids=accepted_hospitals,
                validation_decision="ACCEPTED",
                blockchain_tx_hash=receipt.get("tx_hash"),
                blockchain_block=receipt.get("block_number"),
            )
        except Exception as pub_err:
            print(f"[Flower Server] Publication history note: {pub_err}")

        meta = {
            "round": server_round,
            "model_version": self._model_version_counter,
            "parent_model_hash": parent_hash,
            "accepted_hospitals": accepted_hospitals,
            "rejected_hospitals": rejected,
            "global_model_hash": global_hash,
            "blockchain_block": receipt.get("block_number"),
            "blockchain_tx_hash": receipt.get("tx_hash"),
            "on_chain": True,
            "total_weight": total_weight,
            "validation": val_check,
            "zkp_commitments_count": len(self.last_zkp_commitments),
            "zkp_hospital_bundles": list(self.last_zkp_commitments),
            "ckks_total_bytes": sum(len(ct) for _, ct in encrypted_items),
        }
        self.last_global_meta = meta
        self.round_history.append(meta)
        print(
            f"[Flower Server] R#{server_round} CKKS FedAvg complete | accepted={accepted_hospitals} "
            f"| global_hash={global_hash[:14]}... | block=#{receipt.get('block_number')}"
        )

        agg_params = ndarrays_to_parameters([global_vec[:-1], np.asarray([global_vec[-1]], dtype=np.float64)])
        return agg_params, {
            "accepted_count": len(accepted_hospitals),
            "rejected_count": len(rejected),
            "round_accepted": True,
            "global_model_hash": global_hash,
            "blockchain_block": int(receipt.get("block_number") or 0),
        }

    def aggregate_evaluate(
        self,
        server_round: int,
        results: List[Tuple[ClientProxy, EvaluateRes]],
        failures: List[Union[Tuple[ClientProxy, EvaluateRes], BaseException]],
    ) -> Tuple[Optional[float], Dict[str, Scalar]]:
        loss_agg, _ = super().aggregate_evaluate(server_round, results, failures)
        if not results or self.last_global_params is None or not self.last_global_meta:
            return loss_agg, {}
        total = sum(r.num_examples for _, r in results)
        w_acc = sum(r.num_examples * float(r.metrics.get("accuracy", 0.0)) for _, r in results) / max(1, total)
        w_auc = sum(r.num_examples * float(r.metrics.get("roc_auc", 0.0)) for _, r in results) / max(1, total)
        w_f1 = sum(r.num_examples * float(r.metrics.get("f1_score", 0.0)) for _, r in results) / max(1, total)
        verified_dist = sum(1 for _, r in results if r.metrics.get("global_hash_verified"))
        last_meta = self.last_global_meta
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

        payload = {
            "model": "Canonical 13-Feature Logistic Regression (Flower CKKS + DP-SGD FedAvg)",
            "features": HEART_FEATURES,
            "coefficients": self.last_global_params[:-1].tolist(),
            "intercept": float(self.last_global_params[-1]),
            "held_out_accuracy": round(w_acc, 2),
            "roc_auc": round(w_auc, 4),
            "f1_score": round(w_f1, 2),
            "eval_samples": int(total),
            "simulation_only": False,
            "run_id": self.run_id,
            "round": server_round,
            "dataset": f"Flower Multi-Hospital FedAvg ({len(last_meta['accepted_hospitals'])} isolated hospital DBs)",
            "participating_hospitals": last_meta["accepted_hospitals"],
            "global_model_hash": last_meta["global_model_hash"],
            "blockchain_block": last_meta["blockchain_block"],
            "blockchain_tx_hash": last_meta["blockchain_tx_hash"],
            "on_chain": True,
            "distributed_verified_count": verified_dist,
            "homomorphic_encryption": "TenSEAL CKKS (poly_modulus_degree=8192, aggregate-only decryption)",
            "transport_security": "TLS gRPC (local CA) + per-hospital ECDSA challenge-response auth",
            "cmo_signature_mode": "EIP-191 ECDSA (Solidity ecrecover)",
            "privacy_accounting": {
                "target_epsilon": self.target_epsilon,
                "delta": 1e-5,
                "accounting": "Persisted per-hospital Gaussian RDP vectors (see each hospital DB privacy_budget_log)",
            },
            "aggregation": "Flower StrictVerifiedCKKSFedAvg over isolated hospital databases",
            "updated_at": now_iso,
        }
        with open(GLOBAL_MODEL_PATH, "w", encoding="utf-8") as gf:
            json.dump(payload, gf, indent=2)
        archive_global_model(payload)

        manifest = {
            "run_id": self.run_id,
            "status": "SUCCESS",
            "round": server_round,
            "accepted_hospitals": last_meta["accepted_hospitals"],
            "rejected_hospitals": last_meta["rejected_hospitals"],
            "distinct_accepted_count": len(set(last_meta["accepted_hospitals"])),
            "required_quorum": int(self.min_verified_hospitals),
            "distributed_verified_count": verified_dist,
            "held_out_accuracy": round(w_acc, 2),
            "roc_auc": round(w_auc, 4),
            "f1_score": round(w_f1, 2),
            "global_model_hash": last_meta["global_model_hash"],
            "blockchain_block": last_meta["blockchain_block"],
            "blockchain_tx_hash": last_meta["blockchain_tx_hash"],
            "on_chain": True,
            "updated_at": now_iso,
        }
        with open(RUN_MANIFEST_PATH, "w", encoding="utf-8") as mf:
            json.dump(manifest, mf, indent=2)
        print(f"[Flower Server] R#{server_round} Eval -> acc={w_acc:.2f}% auc={w_auc:.4f} f1={w_f1:.2f}% | distributed_verified={verified_dist}/{len(results)}")
        return loss_agg, {"accuracy": round(w_acc, 2), "roc_auc": round(w_auc, 4), "f1_score": round(w_f1, 2), "distributed_verified_count": verified_dist}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", default="127.0.0.1:8085")
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--min-clients", type=int, default=2, help="Minimum distinct verified hospitals required for FedAvg quorum.")
    parser.add_argument("--expected-clients", type=int, default=0, help="Wait for this many launched hospital clients to connect before sampling Round 1 (defaults to --min-clients).")
    parser.add_argument("--epsilon", type=float, default=1.0)
    parser.add_argument("--run-id", default="")
    parser.add_argument("--registry-db", default="")
    args = parser.parse_args()
    expected = max(int(args.min_clients), int(args.expected_clients or args.min_clients))

    tls = ensure_fl_tls_certs()
    with open(tls["ca_cert"], "rb") as f:
        ca_bytes = f.read()
    with open(tls["server_cert"], "rb") as f:
        srv_cert_bytes = f.read()
    with open(tls["server_key"], "rb") as f:
        srv_key_bytes = f.read()

    reg = IdentityTrustRegistry(db_path=args.registry_db) if args.registry_db else default_identity_registry
    peer_store = PeerCertStore()
    init_params = ndarrays_to_parameters([np.zeros(NUM_PARAMS - 1, dtype=np.float64), np.zeros(1, dtype=np.float64)])
    run_id = args.run_id or secrets.token_hex(8)
    strategy = StrictVerifiedCKKSFedAvg(
        target_epsilon=args.epsilon,
        min_verified_hospitals=args.min_clients,
        run_id=run_id,
        identity_registry=reg,
        require_identity_registry=True,
        require_cert_serial=True,
        require_mtls_peer=True,
        verified_tls_peers=peer_store,
        initial_parameters=init_params,
        fraction_fit=1.0,
        fraction_evaluate=1.0,
        min_fit_clients=expected,
        min_evaluate_clients=args.min_clients,
        min_available_clients=expected,
    )
    print(f"[*] FLOWER CENTRAL FL SERVER (GENUINE mTLS + STRICT CMO + ECDSA + CKKS) on {args.address} | run_id={run_id} | quorum={args.min_clients} | expected={expected}")
    start_mtls_flower_server(
        server_address=args.address,
        config=fl.server.ServerConfig(num_rounds=args.rounds),
        strategy=strategy,
        ca_cert_bytes=ca_bytes,
        server_cert_bytes=srv_cert_bytes,
        server_key_bytes=srv_key_bytes,
        identity_registry=reg,
        peer_store=peer_store,
    )
    if strategy.last_error or len(strategy.round_history) < args.rounds:
        print(f"[Flower Server ERROR] {strategy.last_error or 'Fewer rounds completed than requested.'}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
