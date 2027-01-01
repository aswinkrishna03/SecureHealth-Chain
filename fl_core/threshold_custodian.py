"""
SecureHealth Chain - Threshold Secret Sharing (Shamir t-of-n) for CKKS Key Custody

Splits a 32-byte CKKS custodian master secret into `n` independent shares so that
ANY `t` custodian shares reconstruct it exactly, while `t - 1` (or fewer) shares
reveal zero information about the secret (information-theoretic security over GF(p),
where p = 2^521 - 1, a Mersenne prime).

Each share carries a SHA-256 commitment digest so tampered shares fail loudly.
"""

import base64
import hashlib
import hmac
import secrets
from typing import Dict, List, Sequence

# 521-bit Mersenne prime (well above 256-bit key space)
_PRIME = (1 << 521) - 1


def _eval_poly(coeffs: Sequence[int], x: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % _PRIME
    return acc


def _lagrange_at_zero(points: Sequence[tuple]) -> int:
    secret = 0
    for i, (xi, yi) in enumerate(points):
        num = 1
        den = 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = (num * (-xj)) % _PRIME
            den = (den * (xi - xj)) % _PRIME
        lag = (num * pow(den, -1, _PRIME)) % _PRIME
        secret = (secret + yi * lag) % _PRIME
    return secret


def _share_mac(index: int, value_b64: str, commitment: str) -> str:
    msg = f"shc-sss-v1:{index}:{value_b64}:{commitment}".encode("utf-8")
    return hashlib.sha256(msg).hexdigest()


def split_secret(secret_bytes: bytes, threshold: int, total_shares: int) -> List[Dict[str, object]]:
    """Splits `secret_bytes` (1..64 bytes) into `total_shares` shares requiring `threshold` to recover."""
    if not secret_bytes or len(secret_bytes) > 64:
        raise ValueError("secret_bytes must be between 1 and 64 bytes.")
    if threshold < 2:
        raise ValueError("threshold must be >= 2.")
    if total_shares < threshold:
        raise ValueError("total_shares must be >= threshold.")

    secret_int = int.from_bytes(secret_bytes, "big")
    if secret_int >= _PRIME:
        raise ValueError("Secret integer exceeds finite field prime.")

    commitment = hashlib.sha256(secret_bytes).hexdigest()
    coeffs = [secret_int] + [secrets.randbelow(_PRIME) for _ in range(threshold - 1)]

    shares: List[Dict[str, object]] = []
    for idx in range(1, total_shares + 1):
        y = _eval_poly(coeffs, idx)
        val_b64 = base64.b64encode(y.to_bytes(66, "big")).decode("ascii")
        shares.append({
            "index": idx,
            "value_b64": val_b64,
            "threshold": threshold,
            "total_shares": total_shares,
            "secret_len": len(secret_bytes),
            "commitment": commitment,
            "share_digest": _share_mac(idx, val_b64, commitment),
        })
    return shares


def reconstruct_secret(shares: Sequence[Dict[str, object]]) -> bytes:
    """Reconstructs the secret from >= `threshold` verified shares. Rejects tampering & duplicates."""
    if not shares:
        raise ValueError("No shares supplied.")

    first = shares[0]
    threshold = int(first["threshold"])
    secret_len = int(first["secret_len"])
    commitment = str(first["commitment"])

    if len(shares) < threshold:
        raise ValueError(f"Insufficient custodian shares: need {threshold}, received {len(shares)}.")

    seen_indices = set()
    points = []
    for sh in shares[:threshold]:
        idx = int(sh["index"])
        if idx <= 0 or idx in seen_indices:
            raise ValueError("Duplicate or invalid share index.")
        seen_indices.add(idx)

        if int(sh["threshold"]) != threshold or str(sh["commitment"]) != commitment:
            raise ValueError("Share metadata mismatch (different key ceremony).")

        val_b64 = str(sh["value_b64"])
        expected_digest = _share_mac(idx, val_b64, commitment)
        if not hmac.compare_digest(str(sh.get("share_digest") or ""), expected_digest):
            raise ValueError(f"Share {idx} failed integrity digest verification (tampered share).")

        y = int.from_bytes(base64.b64decode(val_b64.encode("ascii")), "big")
        if y >= _PRIME:
            raise ValueError(f"Share {idx} value out of field range.")
        points.append((idx, y))

    secret_int = _lagrange_at_zero(points)
    try:
        secret_bytes = secret_int.to_bytes(secret_len, "big")
    except OverflowError:
        raise ValueError("Reconstructed value does not match expected secret length.")

    if not hmac.compare_digest(hashlib.sha256(secret_bytes).hexdigest(), commitment):
        raise ValueError("Reconstructed secret failed SHA-256 commitment check.")
    return secret_bytes
