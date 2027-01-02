"""
Phase 3 Infrastructure & Managed Security Verification Suite

Exercises:
1. Authenticated CKKS Aggregate Custodian HTTP service (`fl_core/custodian_service.py`)
   including real TenSEAL CKKS 2-hospital encrypted aggregation, auth, quorum, size cap, and audit log.
2. Live signed X.509 CRL enforcement inside `MutualTLSAuthInterceptor` (`fl_core/mtls_transport.py`).
3. Production WSGI adapter (`backend/wsgi.py`) + validated `X-Request-ID` + expanded `/api/readiness`.
4. Static validation of Dockerfile, requirements-prod.txt, all 3 Compose topologies, and Nginx configs.
"""

import base64
import datetime
import io
import json
import os
import secrets
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

import numpy as np
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND = os.path.join(ROOT, "backend")
FL_CORE = os.path.join(ROOT, "fl_core")
for p in (ROOT, BACKEND, FL_CORE):
    if p not in sys.path:
        sys.path.insert(0, p)

import custodian_service
from ckks_custodian import CKKSAggregateCustodian, aggregate_ciphertexts_homomorphic
from common import NUM_PARAMS
from mtls_transport import MutualTLSAuthInterceptor
from pki_crl import generate_crl


def _generate_ca_and_leaf(tmp_dir: str):
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SHC-Test-CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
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
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=7))
        .sign(ca_key, hashes.SHA256())
    )
    ca_cert_path = os.path.join(tmp_dir, "ca.crt")
    ca_key_path = os.path.join(tmp_dir, "ca.key")
    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
    with open(ca_cert_path, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))
    with open(ca_key_path, "wb") as f:
        f.write(
            ca_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    return ca_cert_path, ca_key_path, leaf_cert, leaf_pem


class CustodianServiceTests(unittest.TestCase):
    def test_token_validation_fails_closed(self):
        with self.assertRaises(RuntimeError):
            custodian_service.validate_custodian_token("", mode="production")
        with self.assertRaises(RuntimeError):
            custodian_service.validate_custodian_token("short-token", mode="staging")
        tok = secrets.token_urlsafe(32)
        self.assertEqual(custodian_service.validate_custodian_token(tok, mode="staging"), tok)

    def test_authenticated_real_ckks_custodian_http(self):
        import tenseal as ts

        sec_ctx = ts.context(
            ts.SCHEME_TYPE.CKKS,
            poly_modulus_degree=8192,
            coeff_mod_bit_sizes=[60, 40, 40, 60],
        )
        sec_ctx.generate_galois_keys()
        sec_ctx.global_scale = 2**40
        pub_ctx = ts.context_from(sec_ctx.serialize(save_secret_key=False))

        w1 = np.linspace(-0.2, 0.4, NUM_PARAMS, dtype=np.float64)
        w2 = np.linspace(0.1, -0.3, NUM_PARAMS, dtype=np.float64)
        ct1 = ts.ckks_vector(pub_ctx, w1.tolist()).serialize()
        ct2 = ts.ckks_vector(pub_ctx, w2.tolist()).serialize()
        agg_ct, _ = aggregate_ciphertexts_homomorphic(pub_ctx, [(100, ct1), (100, ct2)])
        agg_b64 = base64.b64encode(agg_ct).decode("ascii")
        expected = (w1 + w2) / 2.0

        with tempfile.TemporaryDirectory() as td:
            audit_path = os.path.join(td, "custodian_audit.log")
            token = secrets.token_urlsafe(32)
            cust = CKKSAggregateCustodian(
                audit_log_path=audit_path,
                secret_ctx=sec_ctx,
                public_ctx=pub_ctx,
            )
            server, port = custodian_service.create_custodian_server(
                host="127.0.0.1", port=0, custodian=cust, api_token=token
            )
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                # Health check
                with urllib.request.urlopen(f"{base}/health", timeout=5) as r:
                    self.assertEqual(r.status, 200)
                    self.assertEqual(json.loads(r.read().decode())["status"], "ok")

                def post_decrypt(payload, auth_header=None):
                    headers = {"Content-Type": "application/json"}
                    if auth_header:
                        headers["Authorization"] = auth_header
                    req = urllib.request.Request(
                        f"{base}/decrypt-aggregate",
                        data=json.dumps(payload).encode("utf-8"),
                        headers=headers,
                        method="POST",
                    )
                    try:
                        with urllib.request.urlopen(req, timeout=10) as resp:
                            return resp.status, json.loads(resp.read().decode())
                    except urllib.error.HTTPError as err:
                        return err.code, json.loads(err.read().decode())

                payload = {
                    "aggregate_ct_b64": agg_b64,
                    "round_number": 7,
                    "accepted_hospitals": ["HOSP-A", "HOSP-B"],
                    "min_quorum": 2,
                    "requester_id": "test-coord",
                }
                # Missing auth -> 401
                code, _ = post_decrypt(payload)
                self.assertEqual(code, 401)
                # Wrong token -> 401
                code, _ = post_decrypt(payload, "Bearer " + "x" * 40)
                self.assertEqual(code, 401)
                # Bad base64 -> 400
                code, _ = post_decrypt(dict(payload, aggregate_ct_b64="!!!bad!!!"), f"Bearer {token}")
                self.assertEqual(code, 400)
                # Below quorum -> 403
                code, _ = post_decrypt(dict(payload, accepted_hospitals=["HOSP-A"]), f"Bearer {token}")
                self.assertEqual(code, 403)
                # Valid 2-hospital CKKS aggregate -> 200
                code, body = post_decrypt(payload, f"Bearer {token}")
                self.assertEqual(code, 200)
                self.assertTrue(body["success"])
                decrypted = np.asarray(body["weights"], dtype=np.float64)
                self.assertEqual(decrypted.shape[0], NUM_PARAMS)
                self.assertLess(float(np.max(np.abs(decrypted - expected))), 1e-3)

                # Verify audit log captured both DENIED and AUTHORIZED
                with open(audit_path, "r", encoding="utf-8") as f:
                    entries = [json.loads(line) for line in f if line.strip()]
                decisions = {e["decision"] for e in entries}
                self.assertIn("DENIED", decisions)
                self.assertIn("AUTHORIZED", decisions)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


class MTLSCRLTests(unittest.TestCase):
    def test_crl_allows_valid_and_rejects_revoked_and_missing(self):
        with tempfile.TemporaryDirectory() as td:
            ca_cert_path, ca_key_path, leaf_cert, leaf_pem = _generate_ca_and_leaf(td)
            clean_crl = os.path.join(td, "clean.crl")
            revoked_crl = os.path.join(td, "revoked.crl")
            bad_crl = os.path.join(td, "bad.crl")
            generate_crl(ca_cert_path, ca_key_path, [], clean_crl)
            generate_crl(ca_cert_path, ca_key_path, [leaf_cert.serial_number], revoked_crl)
            with open(bad_crl, "wb") as f:
                f.write(b"not-a-valid-crl")

            # Clean CRL permits cert
            ok = MutualTLSAuthInterceptor(identity_registry=object(), crl_path=clean_crl, ca_cert_path=ca_cert_path)
            ok._check_crl_bytes(leaf_pem)

            # Revoked serial blocked
            rev = MutualTLSAuthInterceptor(identity_registry=object(), crl_path=revoked_crl, ca_cert_path=ca_cert_path)
            with self.assertRaises(PermissionError):
                rev._check_crl_bytes(leaf_pem)

            # Corrupted CRL fails closed
            bad = MutualTLSAuthInterceptor(identity_registry=object(), crl_path=bad_crl, ca_cert_path=ca_cert_path)
            with self.assertRaises(PermissionError):
                bad._check_crl_bytes(leaf_pem)

            # REQUIRE_CRL without path fails closed
            missing = MutualTLSAuthInterceptor(identity_registry=object(), crl_path="", require_crl=True)
            with self.assertRaises(PermissionError):
                missing._check_crl_bytes(leaf_pem)


class WSGIAdapterTests(unittest.TestCase):
    def test_wsgi_health_metrics_readiness_and_request_id(self):
        os.environ["DISABLE_OUTBOX_WORKER"] = "1"
        os.environ.setdefault("SHC_ENV", "development")
        import importlib
        import backend.wsgi as wsgi_mod

        importlib.reload(wsgi_mod)

        from unittest.mock import MagicMock
        server = MagicMock()
        server.DEPLOYMENT_MODE = "production"
        server.db_service.probe_database.return_value = False
        with self.assertRaises(RuntimeError):
            wsgi_mod._start_runtime(server)
        server.SITE.runtime_lock.return_value.__exit__.assert_called_once()
        server.db_service.probe_database.return_value = True
        server.delivery_enabled.return_value = False
        with wsgi_mod._start_runtime(server):
            server.start_anchor_worker.assert_not_called()
            server.anchor_outbox_worker.start.assert_not_called()
        server.delivery_enabled.return_value = True
        stop, thread = MagicMock(), MagicMock()
        server.start_anchor_worker.return_value = (stop, thread)
        with wsgi_mod._start_runtime(server):
            server.anchor_outbox_worker.start.assert_called_once()
            stop.set.assert_not_called()
        stop.set.assert_called_once()
        thread.join.assert_called_once()
        server.anchor_outbox_worker.stop.assert_called_once()

        def call_wsgi(path: str, extra_env=None):
            captured = {}

            def start_response(status, headers):
                captured["status"] = status
                captured["headers"] = {k.lower(): v for k, v in headers}

            env = {
                "REQUEST_METHOD": "GET",
                "PATH_INFO": path,
                "QUERY_STRING": "",
                "SERVER_NAME": "127.0.0.1",
                "SERVER_PORT": "5000",
                "REMOTE_ADDR": "127.0.0.1",
                "wsgi.input": io.BytesIO(b""),
            }
            if extra_env:
                env.update(extra_env)
            body = b"".join(wsgi_mod.application(env, start_response))
            return captured["status"], captured["headers"], json.loads(body.decode("utf-8"))

        st, hdrs, data = call_wsgi("/api/health", {"HTTP_X_REQUEST_ID": "trace-abc12345"})
        self.assertTrue(st.startswith("200"))
        self.assertEqual(hdrs.get("x-request-id"), "trace-abc12345")
        self.assertEqual(data["status"], "ok")

        class UnreadableBody:
            def read(self, size):
                raise AssertionError("Oversized bodies must be rejected before buffering")
        for value, expected in (("8388609", "413"), ("-1", "400"), ("oops", "400")):
            status, _, _ = call_wsgi("/api/health", {"CONTENT_LENGTH": value, "wsgi.input": UnreadableBody()})
            self.assertTrue(status.startswith(expected))
        self.assertTrue(call_wsgi("/api/health", {"CONTENT_LENGTH": "8"})[0].startswith("400"))
        self.assertTrue(call_wsgi("/api/health", {"HTTP_TRANSFER_ENCODING":"chunked"})[0].startswith("400"))

        # Malformed request ID must be replaced, never echoed
        st, hdrs, _ = call_wsgi("/api/health", {"HTTP_X_REQUEST_ID": "bad id!@"})
        self.assertTrue(st.startswith("200"))
        self.assertNotEqual(hdrs.get("x-request-id"), "bad id!@")
        self.assertGreaterEqual(len(hdrs.get("x-request-id", "")), 8)

        # Metrics gated behind admin auth
        st, _, _ = call_wsgi("/api/metrics")
        self.assertTrue(st.startswith("401"))

        # Readiness exposes Phase 3 posture fields
        _, _, rdata = call_wsgi("/api/readiness")
        for field in (
            "deployment_mode",
            "rate_limit_backend",
            "redis_configured",
            "kms_provider",
            "crl_configured",
            "sqlcipher_available",
            "json_logs_enabled",
        ):
            self.assertIn(field, rdata)


class InfraConfigTests(unittest.TestCase):
    def test_dockerfile_compose_and_nginx_hardening(self):
        with open(os.path.join(ROOT, "Dockerfile"), "r", encoding="utf-8") as f:
            dockerfile = f.read()
        with open(os.path.join(ROOT, ".dockerignore"), encoding="utf8") as ctx:
            allowed = set(ctx.read().splitlines())
        for required in ("backend/requirements-prod.txt", "backend/wsgi.py"):
            self.assertIn("!" + required, allowed)
        self.assertIn("requirements-prod.txt", dockerfile)
        self.assertIn("gunicorn", dockerfile)
        self.assertIn("backend.wsgi:application", dockerfile)
        self.assertIn("USER securehealth", dockerfile)
        self.assertIn("--workers", dockerfile)

        for fname in ("docker-compose.yml", "docker-compose.staging-2hospitals.yml", "docker-compose.site.yml"):
            with open(os.path.join(ROOT, fname), "r", encoding="utf-8") as f:
                cfg = yaml.safe_load(f.read())
            self.assertIsInstance(cfg, dict)
            self.assertIn("services", cfg)

        with open(os.path.join(ROOT, "docker-compose.staging-2hospitals.yml"), "r", encoding="utf-8") as f:
            staging_raw = f.read()
            staging = yaml.safe_load(staging_raw)
        self.assertNotIn("custodian standby", staging_raw.lower())
        self.assertIn("redis", staging["services"])
        self.assertIn("custodian_service.py", " ".join(staging["services"]["ckks-custodian"]["command"]))
        self.assertIn("CUSTODIAN_API_TOKEN", staging["services"]["ckks-custodian"]["environment"])
        self.assertIn("no-new-privileges:true", staging["services"]["central"]["security_opt"])
        self.assertIn("ALL", staging["services"]["central"]["cap_drop"])
        self.assertIn("redis_net", staging["networks"])
        self.assertTrue(staging["networks"]["redis_net"].get("internal"))

        with open(os.path.join(ROOT, "docker-compose.yml"), "r", encoding="utf-8") as f:
            dev_compose = yaml.safe_load(f.read())
        self.assertIn("no-new-privileges:true", dev_compose["services"]["central"]["security_opt"])
        self.assertIn("ALL", dev_compose["services"]["central"]["cap_drop"])

        for nfile in ("securehealth.docker.conf", "securehealth.conf"):
            with open(os.path.join(ROOT, "deploy", "nginx", nfile), "r", encoding="utf-8") as f:
                conf = f.read()
            self.assertIn("server_tokens off;", conf)
            self.assertIn("location = /api/metrics", conf)
            self.assertIn("deny all;", conf)
            self.assertIn("X-Request-ID $request_id", conf)
            self.assertIn("Permissions-Policy", conf)
            self.assertIn("Content-Security-Policy", conf)


if __name__ == "__main__":
    unittest.main(verbosity=2)
