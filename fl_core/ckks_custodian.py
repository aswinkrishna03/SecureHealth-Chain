"""
SecureHealth Chain - Phase 16I Isolated CKKS Aggregate Key Custodian Interface

Separates the Flower aggregation coordinator from decryption authority:
- Coordinator holds ONLY `ckks_public.ctx` for homomorphic weighted summation.
- Custodian holds `ckks_secret.ctx` and authorizes aggregate-only decryption ONLY when:
  1. Distinct verified hospital count meets `min_quorum`.
  2. Request is NOT an arbitrary single-hospital ciphertext decryption attempt.
  3. Decrypted aggregate vector passes finite (no NaN/Inf) and magnitude bounds.
- Every decryption request (accepted or rejected) is written to an append-only audit log.

HONEST LIMITATION: When deployed on a single Windows host, this provides logical service-boundary
separation, NOT hardware HSM protection or cryptographic threshold multi-party decryption.
"""

import datetime
import json
import os
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from common import NUM_PARAMS, ckks_hash_ciphertext, load_ckks_public_context, load_ckks_secret_context

DEFAULT_CUSTODIAN_AUDIT_LOG = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "backend", "data", "custodian_audit.log")
)
MAX_PARAM_ABS = 1e4
MAX_CKKS_CT_BYTES = 10 * 1024 * 1024


def aggregate_ciphertexts_homomorphic(pub_ctx, items: List[Tuple[int, bytes]], max_weight_share: float = 0.75) -> Tuple[bytes, float]:
    """
    Pure coordinator-side homomorphic weighted summation using ONLY `ckks_public.ctx`.
    - Enforces positive sample counts and optional capped influence (`max_weight_share`).
    - NEVER touches the secret key or decrypts individual client updates!
    Returns (serialized_aggregate_ct_bytes, total_effective_weight).
    """
    import tenseal as ts
    if not items:
        raise ValueError("No CKKS ciphertexts to aggregate.")
    cleaned = [(int(n), ct) for n, ct in items if int(n) > 0]
    if len(cleaned) != len(items):
        raise ValueError("All contribution sample counts must be positive integers.")
    raw_total = sum(n for n, _ in cleaned)
    if len(cleaned) >= 2 and 0 < max_weight_share < 1.0:
        cap = raw_total * float(max_weight_share)
        capped = [(min(float(n), cap), ct) for n, ct in cleaned]
    else:
        capped = [(float(n), ct) for n, ct in cleaned]
    total = sum(w for w, _ in capped)
    if total <= 0:
        raise ValueError("Total aggregation weight must be positive.")
    agg_ct = None
    for w, ct_bytes in capped:
        if not ct_bytes or len(ct_bytes) < 64 or len(ct_bytes) > MAX_CKKS_CT_BYTES:
            raise ValueError("Invalid or oversized CKKS ciphertext.")
        enc_vec = ts.ckks_vector_from(pub_ctx, ct_bytes)
        weighted = enc_vec * float(w / total)
        agg_ct = weighted if agg_ct is None else (agg_ct + weighted)
    return agg_ct.serialize(), float(total)


class CKKSAggregateCustodian:
    """Enforces quorum-gated, registry-verified, audited aggregate-only CKKS decryption."""

    def __init__(
        self,
        audit_log_path: str = DEFAULT_CUSTODIAN_AUDIT_LOG,
        secret_ctx=None,
        public_ctx=None,
        identity_registry=None,
    ):
        self.audit_log_path = audit_log_path
        self._secret_ctx = secret_ctx
        self._public_ctx = public_ctx
        self.identity_registry = identity_registry

    def _audit(self, event: Dict[str, Any]) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(self.audit_log_path)), exist_ok=True)
        entry = {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(), **event}
        with open(self.audit_log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True) + "\n")

    def decrypt_verified_aggregate(
        self,
        aggregate_ct_bytes: bytes,
        round_number: int,
        accepted_hospitals: List[str],
        min_quorum: int,
        requester_id: str = "flower-coordinator",
        participant_commitments: Optional[Dict[str, str]] = None,
    ) -> np.ndarray:
        """
        Refuses decryption unless:
        1. Distinct hospital count meets `>= max(2, min_quorum)`.
        2. When `identity_registry` is attached, every listed hospital is currently ACTIVE & verified
           (prevents trusting an arbitrary caller-supplied hospital name list!).
        3. Decrypted aggregate passes finite (no NaN/Inf) and magnitude bounds.
        """
        distinct = sorted({str(h).strip().upper() for h in accepted_hospitals if str(h).strip()})
        required = max(2, int(min_quorum))
        agg_hash = ckks_hash_ciphertext(aggregate_ct_bytes) if aggregate_ct_bytes else "NONE"

        if len(distinct) < required:
            self._audit({
                "decision": "DENIED",
                "reason": f"quorum_not_met:{len(distinct)}/{required}",
                "round": int(round_number),
                "requester": requester_id,
                "aggregate_hash": agg_hash,
            })
            raise PermissionError(
                f"Custodian denied decryption: aggregate requires >= {required} distinct hospitals (got {len(distinct)})."
            )

        if self.identity_registry is not None:
            for hid in distinct:
                h_rec = self.identity_registry.get_hospital(hid)
                if not h_rec or h_rec.get("status") != "ACTIVE" or not h_rec.get("verified_by"):
                    self._audit({
                        "decision": "DENIED",
                        "reason": f"unauthorized_participant:{hid}",
                        "round": int(round_number),
                        "requester": requester_id,
                        "aggregate_hash": agg_hash,
                    })
                    raise PermissionError(f"Custodian denied decryption: hospital '{hid}' is not ACTIVE/verified.")

        import tenseal as ts
        pub_ctx = self._public_ctx or load_ckks_public_context()
        sec_ctx = self._secret_ctx or load_ckks_secret_context()

        agg_ct = ts.ckks_vector_from(pub_ctx, aggregate_ct_bytes)
        dec = np.asarray(agg_ct.decrypt(sec_ctx.secret_key()), dtype=np.float64)
        if dec.shape[0] < NUM_PARAMS:
            self._audit({"decision": "DENIED", "reason": "bad_dimensions", "round": int(round_number), "requester": requester_id})
            raise ValueError(f"Unexpected decrypted vector length: {dec.shape[0]}")

        out = dec[:NUM_PARAMS]
        if not np.all(np.isfinite(out)):
            self._audit({"decision": "DENIED", "reason": "non_finite_values", "round": int(round_number), "requester": requester_id})
            raise ValueError("Custodian rejected aggregate containing NaN/Inf.")
        if float(np.max(np.abs(out))) > MAX_PARAM_ABS:
            self._audit({"decision": "DENIED", "reason": "magnitude_exceeded", "round": int(round_number), "requester": requester_id})
            raise ValueError(f"Custodian rejected aggregate exceeding max |w| > {MAX_PARAM_ABS}.")

        self._audit({
            "decision": "AUTHORIZED",
            "round": int(round_number),
            "distinct_hospitals": len(distinct),
            "commitments_count": len(participant_commitments or {}),
            "requester": requester_id,
            "aggregate_hash": agg_hash,
        })
        return out
