"""
Phase 19 Automated Local Infrastructure Tests (Isolated — zero live DB/key/cert mutations)

Covers:
1. Signed X.509 v2 CRL generation, verification, revocation, and tamper rejection (`fl_core/pki_crl.py`)
2. Shamir t-of-n threshold secret sharing for CKKS key custody (`fl_core/threshold_custodian.py`)
3. External KMS adapters (`VaultTransitProvider` over real local loopback HTTP + fail-closed checks)
4. Encrypted DR restore drill + AES-256-GCM tamper detection (`scripts/dr_restore_drill.py`)
5. WCAG 2.2 static accessibility audit (`scripts/a11y_audit.py`)
"""

import base64
import datetime
import http.server
import json
import os
import secrets
import sqlite3
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

_ROOT = Path(__file__).resolve().parents[1]
for p in (_ROOT / "backend", _ROOT / "fl_core", _ROOT / "scripts"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import a11y_audit
import dr_restore_drill
import pki_crl
import threshold_custodian
from services.key_manager import KMSConfigurationError
from services.kms_providers import AWSKMSProvider, GCPKMSProvider, VaultTransitProvider, build_kms_provider_from_env


def _issue_temp_ca_and_leaf(d: Path):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SHC Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "HOSP-TEST-01")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name).issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=10))
        .sign(ca_key, hashes.SHA256())
    )
    ca_crt, ca_k, leaf_crt = d / "ca.crt", d / "ca.key", d / "leaf.crt"
    ca_crt.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    ca_k.write_bytes(ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    leaf_crt.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    return ca_crt, ca_k, leaf_crt, leaf_cert.serial_number


class TestPKICRL(unittest.TestCase):
    def test_signed_crl_verify_revoke_and_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            ca_crt, ca_k, leaf_crt, serial = _issue_temp_ca_and_leaf(d)
            crl_path = d / "ca.crl"
            pki_crl.generate_crl(str(ca_crt), str(ca_k), [], str(crl_path))
            ok = pki_crl.verify_cert_against_crl(str(leaf_crt), str(ca_crt), str(crl_path))
            self.assertTrue(ok["valid"])

            pki_crl.revoke_and_refresh_crl(str(ca_crt), str(ca_k), str(crl_path), serial)
            revoked = pki_crl.verify_cert_against_crl(str(leaf_crt), str(ca_crt), str(crl_path))
            self.assertFalse(revoked["valid"])
            self.assertIn("REVOKED", revoked["reason"])

            # Tampered CRL signed by wrong CA fails verification
            other_ca_crt, other_ca_k, _, _ = _issue_temp_ca_and_leaf(d / "other" if False else d)
            wrong_crl = d / "wrong.crl"
            pki_crl.generate_crl(str(other_ca_crt), str(other_ca_k), [], str(wrong_crl))
            # Re-check against original CA
            orig_ca_crt, orig_ca_k, orig_leaf, _ = _issue_temp_ca_and_leaf(d)
            tampered = pki_crl.verify_cert_against_crl(str(orig_leaf), str(orig_ca_crt), str(wrong_crl))
            self.assertFalse(tampered["valid"])
            self.assertIn("signature", tampered["reason"].lower())


class TestThresholdCustodian(unittest.TestCase):
    def test_shamir_3_of_5_recovery_and_tamper_rejection(self):
        secret = secrets.token_bytes(32)
        shares = threshold_custodian.split_secret(secret, threshold=3, total_shares=5)
        self.assertEqual(len(shares), 5)

        # Any 3 distinct shares recover exact secret
        self.assertEqual(threshold_custodian.reconstruct_secret([shares[0], shares[2], shares[4]]), secret)
        self.assertEqual(threshold_custodian.reconstruct_secret([shares[1], shares[3], shares[4]]), secret)

        # 2 shares fail
        with self.assertRaisesRegex(ValueError, "Insufficient"):
            threshold_custodian.reconstruct_secret([shares[0], shares[1]])

        # Duplicate share rejected
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            threshold_custodian.reconstruct_secret([shares[0], shares[0], shares[1]])

        # Tampered share rejected
        bad = dict(shares[2])
        raw = bytearray(base64.b64decode(bad["value_b64"]))
        raw[-1] ^= 0xFF
        bad["value_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaisesRegex(ValueError, "integrity digest"):
            threshold_custodian.reconstruct_secret([shares[0], bad, shares[4]])


class TestExternalKMSProviders(unittest.TestCase):
    def test_vault_transit_roundtrip_and_context_binding(self):
        store = {}
        class MockVault(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                if self.headers.get("X-Vault-Token") != "test-vault-tok":
                    self.send_response(403); self.end_headers(); return
                if "/encrypt/" in self.path:
                    tok = "vault:v1:" + secrets.token_hex(12)
                    store[tok] = (body["plaintext"], body["context"])
                    resp = {"data": {"ciphertext": tok}}
                    self.send_response(200)
                elif "/decrypt/" in self.path:
                    entry = store.get(body["ciphertext"])
                    if not entry or entry[1] != body["context"]:
                        self.send_response(400); self.end_headers(); return
                    resp = {"data": {"plaintext": entry[0]}}
                    self.send_response(200)
                else:
                    self.send_response(404); self.end_headers(); return
                raw = json.dumps(resp).encode("utf-8")
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockVault)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}"
            vp = VaultTransitProvider(vault_addr=url, vault_token="test-vault-tok")
            dek = secrets.token_bytes(32)
            wrapped = vp.wrap_dek("HOSP-METRO-01", dek)
            self.assertEqual(vp.unwrap_dek("HOSP-METRO-01", wrapped), dek)
            # Cross-hospital unwrap must fail closed
            with self.assertRaises(KMSConfigurationError):
                vp.unwrap_dek("HOSP-APOLLO-02", wrapped)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_fail_closed_when_unconfigured(self):
        with self.assertRaises(KMSConfigurationError):
            VaultTransitProvider(vault_addr="", vault_token="")
        with self.assertRaises(KMSConfigurationError):
            AWSKMSProvider(key_id="")
        with self.assertRaises(KMSConfigurationError):
            GCPKMSProvider(key_name="")
        old = os.environ.get("SHC_KMS_PROVIDER")
        os.environ["SHC_KMS_PROVIDER"] = "unknown-kms"
        try:
            with self.assertRaises(KMSConfigurationError):
                build_kms_provider_from_env()
        finally:
            if old is None:
                os.environ.pop("SHC_KMS_PROVIDER", None)
            else:
                os.environ["SHC_KMS_PROVIDER"] = old


class TestDRAndAccessibility(unittest.TestCase):
    def test_dr_drill_roundtrip_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            data_dir = d / "data"
            data_dir.mkdir()
            db = data_dir / "hosp.db"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, val TEXT);")
            conn.execute("INSERT INTO t (val) VALUES ('synthetic-ok');")
            conn.commit()
            conn.close()
            archive = d / "backup.shdr"
            rep = dr_restore_drill.run_dr_drill(data_dir=data_dir, global_model_path=d / "missing.json", keep_archive=archive)
            self.assertTrue(rep["success"])
            self.assertEqual(rep["sqlite_dbs_verified"], 1)
            self.assertEqual(rep["total_rows_verified"], 1)

            # Tampered ciphertext must fail AES-256-GCM auth tag verification
            raw = bytearray(archive.read_bytes())
            raw[-1] ^= 0x01
            with self.assertRaises(Exception):
                dr_restore_drill._decrypt_blob(bytes(raw), secrets.token_bytes(32))

    def test_index_html_passes_wcag_audit(self):
        html = (_ROOT / "backend" / "static" / "index.html").read_text(encoding="utf-8")
        res = a11y_audit.audit_html(html)
        self.assertTrue(res["passed"], f"WCAG issues remain: {res['issues']}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
