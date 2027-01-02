"""Production launcher, service outage and site readiness regression tests."""
import hashlib
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

from production_entry import prepare, check_manifest
from services.auth_security import LoginRateLimiter
from services.runtime_infra import APIRateLimiter, RateLimitUnavailable
from services.site_health import site_readiness


class LauncherTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = dict(SHC_ENV="production", SHC_SITE_ID="HOSP-CI", SHC_SITE_STORE_ID=str(uuid.uuid4()),
                        MYSQL_HOST="mysql", MYSQL_USER="site", MYSQL_DATABASE="accounts", REQUIRE_REDIS="1",
                        REQUIRE_CLAMAV="1", CLAMAV_HOST="scanner", PUBLIC_BASE_URL="https://site.example.invalid",
                        FORCE_HTTPS="1")
        for name in ("mysql_password", "kms_master_kek", "mfa_encryption_key"):
            (self.root / name).write_text(secrets.token_hex(32) + "\n")
        (self.root / "redis_url").write_text("rediss://:" + secrets.token_hex(18) + "@cache.invalid/0")
        (self.root / "ganache_url").write_text("https://registry.invalid")

    def test_launch_does_not_import_bootstrap_or_root_secrets(self):
        for key in ("bootstrap_admin_email", "bootstrap_admin_password", "mysql_root_password"):
            (self.root / key).write_text(secrets.token_hex(24))
        live = prepare(self.env, self.root, "serve")
        self.assertNotIn("MYSQL_PASSWORD", self.env)
        self.assertEqual(len(live["MYSQL_PASSWORD"]), 64)
        self.assertNotIn("MYSQL_ROOT_PASSWORD", live)
        self.assertNotIn("BOOTSTRAP_ADMIN_PASSWORD", live)
        self.assertIn("BOOTSTRAP_ADMIN_PASSWORD", prepare(self.env, self.root, "bootstrap"))

    def test_missing_and_conflicting_inputs(self):
        for key, value in (("MYSQL_USER", "root"), ("MYSQL_PASSWORD", "inline"), ("SHC_ENV", "development"),
                           ("REQUIRE_REDIS", "0"), ("DISABLE_OUTBOX_WORKER", "1"), ("REQUIRE_CLAMAV", "0"),
                           ("BOOTSTRAP_ADMIN_EMAIL", "inline"), ("ENABLE_DEMO_SEED", "1")):
            with self.subTest(key=key), self.assertRaises((ValueError, RuntimeError)):
                prepare({**self.env, key: value}, self.root, "serve")
        for command in ("bootstrap", "shell"):
            with self.assertRaises(ValueError):
                prepare(self.env, self.root, command)

    def test_private_transport_and_independent_credentials(self):
        for key, value in (("redis_url", "redis://cache.invalid"), ("redis_url", "rediss://cache.invalid"),
                           ("ganache_url", "http://node.invalid"), ("ganache_url", "https://user@node.invalid"),
                           ("mysql_password", (self.root / "kms_master_kek").read_text()),
                           ("mysql_password", "two\nlines")):
            path = self.root / key
            original = path.read_text()
            path.write_text(value)
            with self.subTest(key=key), self.assertRaises(ValueError):
                prepare(self.env, self.root, "verify")
            path.write_text(original)

    def test_changed_registry_manifest(self):
        path = self.root / "manifest"
        path.write_bytes(b"{}")
        checksum = hashlib.sha256(path.read_bytes()).hexdigest()
        check_manifest(path, checksum)
        path.write_bytes(b"[]")
        with self.assertRaises(ValueError):
            check_manifest(path, checksum)


class OutageTests(unittest.TestCase):
    @patch.dict(os.environ, {"DISABLE_API_RATE_LIMIT": "0", "REQUIRE_REDIS": "1"})
    def test_mandatory_store_fails_closed_even_after_startup(self):
        store = Mock(active=True)
        store.is_locked.side_effect = store._client.pipeline.side_effect = RuntimeError("sensitive endpoint")
        auth = LoginRateLimiter(redis_store=store)
        api = APIRateLimiter(store)
        for active in (True, False):
            store.active = active
            for check in (lambda: auth.is_locked("local", "user"), lambda: api.check("/api/ehr/list", "local")):
                with self.assertRaises(RateLimitUnavailable) as raised:
                    check()
                self.assertNotIn("sensitive", str(raised.exception))
        self.assertFalse(api._buckets)
        self.assertEqual(api.check("/api/health", "local"), (True, 0))

    @patch.dict(os.environ, {"DISABLE_API_RATE_LIMIT": "0", "REQUIRE_REDIS": "0"})
    def test_optional_store_preserves_development_limits(self):
        store = Mock(active=False)
        auth = LoginRateLimiter(max_attempts=1, redis_store=store)
        auth.record_failure("local", "user")
        self.assertTrue(auth.is_locked("local", "user")[0])
        api = APIRateLimiter(store)
        self.assertTrue(api.check("/api/auth/login", "local", 1)[0])
        self.assertTrue(api._buckets)

    @patch("services.site_health.local_store", return_value=True)
    def test_ready_only_for_right_hospital_and_dependencies(self, local):
        site, registry, ledger, scanner = Mock(hospital="H1"), Mock(), Mock(), Mock(return_value=True)
        ledger.ehr_target.return_value = (12, "contract")
        ledger.contract_address = "contract"
        ledger.w3.eth.chain_id = 12
        ledger.w3.eth.get_code.return_value = b"code"
        registry.discover_active_verified_hospitals.return_value = [{"hospital_id": "H1"}]

        def check():
            return site_readiness(site, Mock(), Mock(), registry, ledger, scanner, lambda: True, Mock())

        self.assertTrue(check()["ready"])
        registry.discover_active_verified_hospitals.return_value = [{"hospital_id": "H2"}]
        ledger.w3.eth.chain_id = 13
        scanner.side_effect = RuntimeError("sensitive endpoint")
        result = check()
        self.assertFalse(result["ready"])
        self.assertEqual({k for k, ok in result["checks"].items() if not ok}, {"site_active", "registry", "scanner"})
        self.assertNotIn("sensitive", str(result))
        site.hospital = ""
        self.assertFalse(check()["ready"])


if __name__ == "__main__":
    unittest.main()
