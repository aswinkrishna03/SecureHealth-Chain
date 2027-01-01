"""
SecureHealth Chain - Signed X.509 v2 Certificate Revocation List (CRL) Helper

Provides genuine cryptographic X.509 CRL generation, signing, refresh, and
verification bound to the CA certificate (`ca.crt` / `ca.key`) using `cryptography`.

Production note: host the CA private key on an offline/dedicated PKI service
(e.g. HashiCorp Vault PKI or step-ca) and distribute the signed `.crl` file
to coordinators and hospital nodes.
"""

import datetime
import os
from typing import Iterable, Optional, Tuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def _load_ca(ca_cert_path: str, ca_key_path: Optional[str] = None) -> Tuple[x509.Certificate, Optional[object]]:
    with open(ca_cert_path, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())
    ca_key = None
    if ca_key_path:
        with open(ca_key_path, "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), password=None)
    return ca_cert, ca_key


def generate_crl(
    ca_cert_path: str,
    ca_key_path: str,
    revoked_serials: Iterable[int],
    crl_out_path: str,
    validity_days: int = 7,
) -> dict:
    """Builds and signs a PEM X.509 v2 CRL listing `revoked_serials`."""
    ca_cert, ca_key = _load_ca(ca_cert_path, ca_key_path)
    now = datetime.datetime.now(datetime.timezone.utc)
    next_update = now + datetime.timedelta(days=max(1, int(validity_days)))

    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(next_update)
    )
    serial_set = sorted({int(s) for s in revoked_serials if int(s) > 0})
    for serial in serial_set:
        revoked_cert = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(now)
            .build()
        )
        builder = builder.add_revoked_certificate(revoked_cert)

    crl = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    pem = crl.public_bytes(serialization.Encoding.PEM)
    os.makedirs(os.path.dirname(os.path.abspath(crl_out_path)), exist_ok=True)
    with open(crl_out_path, "wb") as f:
        f.write(pem)
    return {
        "crl_path": crl_out_path,
        "revoked_count": len(serial_set),
        "last_update": now.isoformat(),
        "next_update": next_update.isoformat(),
    }


def revoke_and_refresh_crl(
    ca_cert_path: str,
    ca_key_path: str,
    crl_path: str,
    serial_to_revoke: int,
    validity_days: int = 7,
) -> dict:
    """Adds a certificate serial to an existing signed CRL (creating one if absent) and re-signs."""
    existing_serials = set()
    if os.path.isfile(crl_path):
        with open(crl_path, "rb") as f:
            old_crl = x509.load_pem_x509_crl(f.read())
        for entry in old_crl:
            existing_serials.add(int(entry.serial_number))
    existing_serials.add(int(serial_to_revoke))
    return generate_crl(ca_cert_path, ca_key_path, existing_serials, crl_path, validity_days=validity_days)


def verify_cert_against_crl(
    leaf_cert_path: str,
    ca_cert_path: str,
    crl_path: str,
    now: Optional[datetime.datetime] = None,
) -> dict:
    """
    Fail-closed verification of a leaf X.509 certificate against:
    1. Trusted CA signature & validity period
    2. Signed CRL authenticity (verified against CA public key)
    3. CRL freshness (`last_update <= now < next_update`)
    4. Leaf serial absence from the revoked list
    """
    check_time = now or datetime.datetime.now(datetime.timezone.utc)
    try:
        ca_cert, _ = _load_ca(ca_cert_path)
        with open(leaf_cert_path, "rb") as f:
            leaf = x509.load_pem_x509_certificate(f.read())
        with open(crl_path, "rb") as f:
            crl = x509.load_pem_x509_crl(f.read())
    except OSError as exc:
        return {"valid": False, "reason": f"Missing PKI artifact: {exc}"}
    except Exception as exc:
        return {"valid": False, "reason": f"Malformed PKI artifact: {exc}"}

    # 1. Verify CA signature on leaf
    if not (ca_cert.not_valid_before_utc <= check_time < ca_cert.not_valid_after_utc):
        return {"valid": False, "reason": "CA certificate is outside its validity period."}
    if not (leaf.not_valid_before_utc <= check_time < leaf.not_valid_after_utc):
        return {"valid": False, "reason": "Leaf certificate is outside its validity period."}
    try:
        leaf.verify_directly_issued_by(ca_cert)
    except Exception:
        return {"valid": False, "reason": "Leaf certificate was not issued by the trusted CA."}

    # 2. Verify CRL signature against CA public key
    try:
        pub = ca_cert.public_key()
        if hasattr(pub, "verify"):
            if crl.signature_hash_algorithm is not None:
                pub.verify(
                    crl.signature,
                    crl.tbs_certlist_bytes,
                    padding.PKCS1v15(),
                    crl.signature_hash_algorithm,
                )
            else:
                return {"valid": False, "reason": "Unsupported CRL signature algorithm."}
    except InvalidSignature:
        return {"valid": False, "reason": "CRL signature verification against CA failed (tampered CRL)."}
    except Exception as exc:
        return {"valid": False, "reason": f"CRL verification error: {exc}"}

    # 3. Verify CRL freshness
    if not (crl.last_update_utc <= check_time < crl.next_update_utc):
        return {"valid": False, "reason": "CRL is stale or not yet valid."}

    # 4. Check revocation
    if crl.get_revoked_certificate_by_serial_number(leaf.serial_number) is not None:
        return {"valid": False, "reason": f"Certificate serial {leaf.serial_number} is REVOKED in CRL."}

    return {"valid": True, "serial_number": leaf.serial_number, "reason": "Certificate valid and not revoked."}
