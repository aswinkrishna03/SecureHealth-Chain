"""
SecureHealth Chain - Real Flower (flwr) Central Server
With:
  - REAL certificate-verified TLS gRPC transport (no plaintext --insecure!)
  - REAL TenSEAL CKKS homomorphic FedAvg (aggregates encrypted ciphertexts directly!)
  - 4-point on-chain verification gate (binds exact ciphertext SHA-256 hash to hospital + doctor + CMO)
  - Global model hash committed to Ethereum Ganache & redistributed to every hospital DB

    python fl_core/flower_server.py --address 127.0.0.1:8085 --rounds 2 --min-clients 4
"""

import argparse
import datetime
import json
import os
import sys
from typing import Dict, List, Optional, Tuple, Union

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
    ckks_hash_ciphertext,
    ckks_homomorphic_fedavg,
    ensure_fl_tls_certs,
    hash_parameters,
    load_ckks_public_context,
    load_ckks_secret_context,
)
from services.blockchain_ledger import blockchain_ledger


class VerifiedCKKSBlockchainFedAvg(fl.server.strategy.FedAvg):
    def __init__(self, target_epsilon: float = 1.0, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.target_epsilon = float(target_epsilon)
        self.pub_ctx = load_ckks_public_context()
        # Trust model note: in this single-host prototype, the custodian secret key is loaded
        # strictly for aggregate-only decryption after homomorphic summation. Production requires
        # an external HSM/KMS or threshold multi-party decryption.
        self.sec_ctx = load_ckks_secret_context()
        self.round_history: List[Dict] = []
        self.last_global_params: Optional[np.ndarray] = None
        self.last_global_meta: Dict = {}

    def configure_fit(self, server_round, parameters, client_manager):
        cfg = super().configure_fit(server_round, parameters, client_manager)
        enriched = []
        for client, fit_ins in cfg:
            fit_ins.config["server_round"] = server_round
            fit_ins.config["epsilon"] = self.target_epsilon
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
            enriched.append((client, eval_ins))
        return enriched

    def aggregate_fit(
        self,
        server_round: int,
        results: List[Tuple[ClientProxy, FitRes]],
        failures: List[Union[Tuple[ClientProxy, FitRes], BaseException]],
    ) -> Tuple[Optional[Parameters], Dict[str, Scalar]]:
        if not results:
            return None, {}

        encrypted_items: List[Tuple[int, bytes]] = []
        accepted_hospitals: List[str] = []
        rejected_hospitals: List[str] = []
        total_ct_bytes = 0

        for client, fit_res in results:
            metrics = fit_res.metrics or {}
            hid = str(metrics.get("hospital_id", ""))
            doc_id = str(metrics.get("doctor_id", ""))
            head_id = str(metrics.get("head_doctor_id", ""))
            declared_hash = str(metrics.get("update_hash", ""))
            is_ckks = bool(metrics.get("encrypted_ckks", False))

            if not is_ckks:
                rejected_hospitals.append(hid)
                print(f"[Flower Gate] Round #{server_round} REJECTED {hid}: plaintext update rejected (CKKS required).")
                continue

            nds = parameters_to_ndarrays(fit_res.parameters)
            if not nds or nds[0].dtype != np.uint8:
                rejected_hospitals.append(hid)
                print(f"[Flower Gate] Round #{server_round} REJECTED {hid}: invalid ciphertext encoding.")
                continue
            ct_bytes = nds[0].tobytes()

            # 1. Recompute SHA-256 directly on received CKKS ciphertext bytes (wire tamper check!)
            recomputed_hash = ckks_hash_ciphertext(ct_bytes)
            hash_matches = (recomputed_hash.lower() == declared_hash.lower())

            # 2. 4-Point Live On-Chain Verification Gate (includes hospital-bound commitment check!)
            gate = blockchain_ledger.verify_hospital_and_doctor_model_on_chain(hid, doc_id, head_id, recomputed_hash)
            is_authentic = bool(hash_matches and gate.get("is_fully_authentic", False))

            if is_authentic:
                encrypted_items.append((int(fit_res.num_examples), ct_bytes))
                accepted_hospitals.append(hid)
                total_ct_bytes += len(ct_bytes)
                print(f"[Flower Gate] Round #{server_round} ACCEPTED {hid} (CKKS {len(ct_bytes)}B) hash={recomputed_hash[:14]}...")
            else:
                rejected_hospitals.append(hid)
                print(
                    f"[Flower Gate] Round #{server_round} REJECTED {hid} | "
                    f"hash_match={hash_matches} hosp={gate.get('is_hospital_verified')} "
                    f"doc={gate.get('is_doctor_verified')} cmo={gate.get('is_head_doctor_approved')} "
                    f"committed={gate.get('is_model_hash_committed')}"
                )

        if not encrypted_items:
            print(f"[Flower Server] Round #{server_round}: NO verified CKKS updates accepted!")
            return None, {"accepted_count": 0, "rejected_count": len(rejected_hospitals)}

        # Homomorphic sample-count weighted FedAvg directly on encrypted CKKS ciphertexts!
        global_vec = ckks_homomorphic_fedavg(self.pub_ctx, self.sec_ctx, encrypted_items)
        self.last_global_params = global_vec
        global_hash = hash_parameters(global_vec)
        receipt = blockchain_ledger.publish_global_fl_model(server_round, global_hash)

        meta = {
            "round": server_round,
            "accepted_hospitals": accepted_hospitals,
            "rejected_hospitals": rejected_hospitals,
            "global_model_hash": global_hash,
            "blockchain_block": receipt.get("block_number"),
            "blockchain_tx_hash": receipt.get("tx_hash"),
            "on_chain": bool(receipt.get("on_chain", False)),
            "ckks_total_bytes": total_ct_bytes,
        }
        self.last_global_meta = meta
        self.round_history.append(meta)

        print(
            f"[Flower Server] Round #{server_round} CKKS Homomorphic FedAvg complete | "
            f"accepted={accepted_hospitals} | ct_total={total_ct_bytes}B | "
            f"global_hash={global_hash[:14]}... | block=#{receipt.get('block_number')} (on_chain={meta['on_chain']})"
        )

        agg_params = ndarrays_to_parameters([global_vec[:-1], np.asarray([global_vec[-1]], dtype=np.float64)])
        return agg_params, {
            "accepted_count": len(accepted_hospitals),
            "rejected_count": len(rejected_hospitals),
            "global_model_hash": global_hash,
            "blockchain_block": int(receipt.get("block_number") or 0),
            "ckks_ciphertext_bytes": total_ct_bytes,
        }

    def aggregate_evaluate(
        self,
        server_round: int,
        results: List[Tuple[ClientProxy, EvaluateRes]],
        failures: List[Union[Tuple[ClientProxy, EvaluateRes], BaseException]],
    ) -> Tuple[Optional[float], Dict[str, Scalar]]:
        loss_agg, _ = super().aggregate_evaluate(server_round, results, failures)
        if results and self.last_global_params is not None:
            total = sum(r.num_examples for _, r in results)
            w_acc = sum(r.num_examples * float(r.metrics.get("accuracy", 0.0)) for _, r in results) / max(1, total)
            w_auc = sum(r.num_examples * float(r.metrics.get("roc_auc", 0.0)) for _, r in results) / max(1, total)
            w_f1 = sum(r.num_examples * float(r.metrics.get("f1_score", 0.0)) for _, r in results) / max(1, total)
            verified_count = sum(1 for _, r in results if r.metrics.get("global_hash_verified"))
            print(
                f"[Flower Server] Round #{server_round} Global Eval -> "
                f"acc={w_acc:.2f}% | auc={w_auc:.4f} | f1={w_f1:.2f}% | "
                f"global_hash_verified={verified_count}/{len(results)} hospitals"
            )
            last_meta = self.last_global_meta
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
                "round": server_round,
                "dataset": f"Flower Multi-Hospital FedAvg ({len(results)} isolated hospital DBs)",
                "participating_hospitals": last_meta.get("accepted_hospitals", []),
                "global_model_hash": last_meta.get("global_model_hash"),
                "blockchain_block": last_meta.get("blockchain_block"),
                "blockchain_tx_hash": last_meta.get("blockchain_tx_hash"),
                "on_chain": last_meta.get("on_chain", False),
                "homomorphic_encryption": "TenSEAL CKKS (poly_modulus_degree=8192, aggregate-only decryption)",
                "transport_security": "TLS gRPC (certificate-verified local CA)",
                "privacy_accounting": {
                    "target_epsilon": self.target_epsilon,
                    "delta": 1e-5,
                    "accounting": "DP-SGD per-example clipping with Gaussian RDP (per-hospital cumulative spend persisted in hospital DB)",
                },
                "aggregation": "Flower VerifiedCKKSBlockchainFedAvg over isolated hospital databases",
                "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }
            with open(GLOBAL_MODEL_PATH, "w", encoding="utf-8") as gf:
                json.dump(payload, gf, indent=2)

            return loss_agg, {
                "accuracy": round(w_acc, 2),
                "roc_auc": round(w_auc, 4),
                "f1_score": round(w_f1, 2),
                "distributed_verified_count": verified_count,
            }
        return loss_agg, {}


def main():
    parser = argparse.ArgumentParser(description="SecureHealth Chain Flower Central FL Server (CKKS + TLS)")
    parser.add_argument("--address", default="127.0.0.1:8085", help="Listen address host:port")
    parser.add_argument("--rounds", type=int, default=2, help="Number of FedAvg rounds")
    parser.add_argument("--min-clients", type=int, default=4, help="Minimum connected hospital clients")
    parser.add_argument("--epsilon", type=float, default=1.0, help="Target DP epsilon")
    args = parser.parse_args()

    tls = ensure_fl_tls_certs()
    with open(tls["ca_cert"], "rb") as f:
        ca_bytes = f.read()
    with open(tls["server_cert"], "rb") as f:
        srv_cert_bytes = f.read()
    with open(tls["server_key"], "rb") as f:
        srv_key_bytes = f.read()

    init_params = ndarrays_to_parameters([
        np.zeros(NUM_PARAMS - 1, dtype=np.float64),
        np.zeros(1, dtype=np.float64),
    ])
    strategy = VerifiedCKKSBlockchainFedAvg(
        target_epsilon=args.epsilon,
        initial_parameters=init_params,
        fraction_fit=1.0,
        fraction_evaluate=1.0,
        min_fit_clients=args.min_clients,
        min_evaluate_clients=args.min_clients,
        min_available_clients=args.min_clients,
    )
    print("=" * 72)
    print(f" [*] FLOWER CENTRAL FL SERVER (TLS + CKKS) listening on {args.address}")
    print(f" [*] Rounds: {args.rounds} | Min Hospitals: {args.min_clients} | Target ε: {args.epsilon}")
    print("=" * 72)
    fl.server.start_server(
        server_address=args.address,
        config=fl.server.ServerConfig(num_rounds=args.rounds),
        strategy=strategy,
        certificates=(ca_bytes, srv_cert_bytes, srv_key_bytes),
    )


if __name__ == "__main__":
    main()
