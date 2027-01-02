"""
Phase 6 Distributed Federated Learning Verification Suite
Verifies that `flower_server.py` cleanly delegates CKKS aggregate decryption to
an isolated remote `custodian_service.py` process via `RemoteCKKSCustodianClient`
without the coordinator ever touching `ckks_secret.ctx`.
"""

import os
import secrets
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import numpy as np

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FL_CORE = os.path.join(ROOT, "fl_core")
BACKEND = os.path.join(ROOT, "backend")
for p in (ROOT, FL_CORE, BACKEND):
    if p not in sys.path:
        sys.path.insert(0, p)

import custodian_service
import flower_server
from ckks_custodian import CKKSAggregateCustodian, aggregate_ciphertexts_homomorphic
from common import NUM_PARAMS


class Phase6DistributedFLTests(unittest.TestCase):
    def test_build_default_custodian_selection_and_fail_closed(self):
        tok = secrets.token_urlsafe(32)
        with patch.dict(os.environ, {"REQUIRE_REMOTE_CUSTODIAN": "1", "CUSTODIAN_URL": ""}, clear=False):
            with self.assertRaises(RuntimeError):
                flower_server.build_default_custodian()

        with patch.dict(
            os.environ,
            {
                "SHC_ENV": "staging",
                "CUSTODIAN_URL": "http://ckks-custodian:8090",
                "CUSTODIAN_API_TOKEN": tok,
                "REQUIRE_REMOTE_CUSTODIAN": "1",
                "ALLOW_INTERNAL_HTTP_CUSTODIAN": "1",
            },
            clear=False,
        ):
            client = flower_server.build_default_custodian()
            self.assertIsInstance(client, custodian_service.RemoteCKKSCustodianClient)
            self.assertEqual(client.base_url, "http://ckks-custodian:8090")

        # Production refuses plaintext HTTP without explicit override
        with patch.dict(
            os.environ,
            {"SHC_ENV": "production", "ALLOW_INTERNAL_HTTP_CUSTODIAN": "0"},
            clear=False,
        ):
            with self.assertRaises(RuntimeError):
                custodian_service.RemoteCKKSCustodianClient("http://custodian.internal:8090", tok)

    def test_end_to_end_remote_ckks_aggregation_and_denials(self):
        import tenseal as ts

        sec_ctx = ts.context(
            ts.SCHEME_TYPE.CKKS,
            poly_modulus_degree=8192,
            coeff_mod_bit_sizes=[60, 40, 40, 60],
        )
        sec_ctx.generate_galois_keys()
        sec_ctx.global_scale = 2**40
        pub_ctx = ts.context_from(sec_ctx.serialize(save_secret_key=False))

        w_a = np.linspace(-0.15, 0.35, NUM_PARAMS, dtype=np.float64)
        w_b = np.linspace(0.25, -0.20, NUM_PARAMS, dtype=np.float64)
        ct_a = ts.ckks_vector(pub_ctx, w_a.tolist()).serialize()
        ct_b = ts.ckks_vector(pub_ctx, w_b.tolist()).serialize()
        agg_ct, total_w = aggregate_ciphertexts_homomorphic(pub_ctx, [(120, ct_a), (80, ct_b)])
        self.assertEqual(total_w, 200.0)
        expected = (120.0 * w_a + 80.0 * w_b) / 200.0

        token = secrets.token_urlsafe(32)
        with tempfile.TemporaryDirectory() as td:
            audit_path = os.path.join(td, "custodian_audit.log")
            cust = CKKSAggregateCustodian(
                audit_log_path=audit_path,
                secret_ctx=sec_ctx,
                public_ctx=pub_ctx,
            )
            server, port = custodian_service.create_custodian_server(
                host="127.0.0.1", port=0, custodian=cust, api_token=token
            )
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                client = custodian_service.RemoteCKKSCustodianClient(
                    base_url=f"http://127.0.0.1:{port}",
                    api_token=token,
                    allow_internal_http=True,
                )
                self.assertEqual(client.health()["status"], "ok")

                # Valid 2-hospital weighted aggregate succeeds without local secret_ctx
                dec = client.decrypt_verified_aggregate(
                    agg_ct,
                    round_number=11,
                    accepted_hospitals=["HOSP-METRO-01", "HOSP-APOLLO-02"],
                    min_quorum=2,
                    requester_id="flower-coord-test",
                    participant_commitments={"HOSP-METRO-01": "0xaa", "HOSP-APOLLO-02": "0xbb"},
                )
                self.assertEqual(dec.shape[0], NUM_PARAMS)
                self.assertLess(float(np.max(np.abs(dec - expected))), 1e-3)

                # Below-quorum denied cleanly as PermissionError
                with self.assertRaises(PermissionError):
                    client.decrypt_verified_aggregate(
                        agg_ct,
                        round_number=12,
                        accepted_hospitals=["HOSP-METRO-01"],
                        min_quorum=2,
                    )

                # Wrong token denied cleanly as PermissionError
                bad_client = custodian_service.RemoteCKKSCustodianClient(
                    base_url=f"http://127.0.0.1:{port}",
                    api_token="z" * 40,
                    allow_internal_http=True,
                )
                with self.assertRaises(PermissionError):
                    bad_client.decrypt_verified_aggregate(
                        agg_ct,
                        round_number=13,
                        accepted_hospitals=["HOSP-METRO-01", "HOSP-APOLLO-02"],
                        min_quorum=2,
                    )
            finally:
                server.shutdown()
                server.server_close()
                t.join(timeout=3)

    def test_custodian_mtls_https_enforces_client_cert(self):
        import datetime
        import ipaddress
        import ssl
        import urllib.error
        import urllib.request
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SHC-Custodian-CA")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )

        def _issue(cn: str, is_server: bool = False):
            k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            b = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
                .issuer_name(ca_name)
                .public_key(k.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=1))
            )
            if is_server:
                b = b.add_extension(
                    x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]),
                    critical=False,
                )
            return k, b.sign(ca_key, hashes.SHA256())

        srv_key, srv_cert = _issue("127.0.0.1", is_server=True)
        cli_key, cli_cert = _issue("flower-coordinator", is_server=False)

        with tempfile.TemporaryDirectory() as td:
            def _save(name, obj, is_key=False):
                path = os.path.join(td, name)
                data = (
                    obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
                    if is_key else obj.public_bytes(serialization.Encoding.PEM)
                )
                with open(path, "wb") as f:
                    f.write(data)
                return path

            ca_p = _save("ca.crt", ca_cert)
            srv_c = _save("srv.crt", srv_cert)
            srv_k = _save("srv.key", srv_key, is_key=True)
            cli_c = _save("cli.crt", cli_cert)
            cli_k = _save("cli.key", cli_key, is_key=True)

            tok = secrets.token_urlsafe(32)
            cust = CKKSAggregateCustodian(audit_log_path=os.path.join(td, "audit.log"))
            server, port = custodian_service.create_custodian_server(
                host="127.0.0.1", port=0, custodian=cust, api_token=tok,
                tls_cert_path=srv_c, tls_key_path=srv_k, tls_ca_path=ca_p,
            )
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # Valid mTLS client succeeds
                client = custodian_service.RemoteCKKSCustodianClient(
                    base_url=f"https://127.0.0.1:{port}",
                    api_token=tok,
                    tls_ca_path=ca_p,
                    tls_client_cert_path=cli_c,
                    tls_client_key_path=cli_k,
                )
                self.assertEqual(client.health()["status"], "ok")

                # Client WITHOUT certificate is rejected during TLS handshake
                no_cert_ctx = ssl.create_default_context(cafile=ca_p)
                with self.assertRaises((ssl.SSLError, urllib.error.URLError, OSError)):
                    urllib.request.urlopen(f"https://127.0.0.1:{port}/health", timeout=5, context=no_cert_ctx)
            finally:
                server.shutdown()
                server.server_close()
                t.join(timeout=3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
