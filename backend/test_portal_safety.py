"""Offline configuration and frontend consistency tests. No live stores."""
import re
import unittest
from pathlib import Path

import os
import tempfile
from unittest.mock import Mock, patch
from services.deployment import check_deployment, doctor_access_allowed, tls_credentials_valid
from services.auth_security import get_allowed_origins, is_exact_allowed_origin
from services.malware_scanner import clamd_ready


class DeploymentTests(unittest.TestCase):
    def setUp(self):
        self.settings = dict(SHC_ENV="production", MYSQL_PASSWORD="test-fixture",
                             FORCE_HTTPS="1", PUBLIC_BASE_URL="https://hospital.example",
                             KMS_MASTER_KEK="k" * 44, MFA_ENCRYPTION_KEY="m" * 44,
                             CLAMAV_HOST="scanner")

    def test_explicit_development(self):
        env = {"SHC_ENV": "development"}
        self.assertEqual(check_deployment(env), "development")
        self.assertEqual(env["SECUREHEALTH_ENV"], "development")

    def test_reject_unsafe_modes(self):
        for env in [{}, {"SHC_ENV": "invalid"},
                    {**self.settings, "SECUREHEALTH_ENV": "development"}]:
            with self.assertRaises(RuntimeError):
                check_deployment(env)

    def test_required_settings(self):
        for mode in ("staging", "production"):
            settings = {**self.settings, "SHC_ENV": mode}
            self.assertEqual(check_deployment(settings), mode)
            for field in ("PUBLIC_BASE_URL", "CLAMAV_HOST", "MYSQL_PASSWORD",
                          "MFA_ENCRYPTION_KEY", "KMS_MASTER_KEK", "FORCE_HTTPS"):
                with self.subTest(field=field, mode=mode), self.assertRaises(RuntimeError):
                    check_deployment({**settings, field: ""})

    def test_no_demo_or_reused_keys(self):
        for override in [{"ENABLE_DEMO_SEED":"1"}, {"DISABLE_API_RATE_LIMIT":"1"}, {"ALLOW_DEV_MNEMONIC":"1"},
                         {"MFA_ENCRYPTION_KEY": self.settings["KMS_MASTER_KEK"]},
                         {"PUBLIC_BASE_URL":"http://hospital.example"}]:
            with self.assertRaises(RuntimeError):
                check_deployment({**self.settings, **override})


    def test_secure_origins_only(self):
        for url in ("http://portal.test", "https://portal.test:invalid", "https://user@portal.test",
                    "https://portal.test/path", "https://portal.test:0", "https://a.test?x"):
            with self.subTest(url=url), self.assertRaises(RuntimeError):
                check_deployment({**self.settings, "ALLOWED_ORIGINS": url})
        with patch.dict(os.environ, self.settings, clear=True):
            self.assertEqual(get_allowed_origins(5000), {"https://hospital.example"})
            self.assertFalse(is_exact_allowed_origin("http://localhost:5000", 5000))
            self.assertTrue(is_exact_allowed_origin("https://hospital.example/signin", 5000))

    def test_current_clinical_privileges(self):
        registry = Mock()
        registry.discover_active_verified_hospitals.return_value = [{"hospital_id": "A"}]
        registry.has_clinical_privileges.return_value = {"allowed": True}
        self.assertTrue(doctor_access_allowed(registry, "A", "D"))
        self.assertFalse(doctor_access_allowed(registry, "B", "D"))
        registry.has_clinical_privileges.return_value = {"allowed": False}
        self.assertFalse(doctor_access_allowed(registry, "A", "D"))

    def test_no_silent_provisioning_or_heuristic_readiness(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertFalse(tls_credentials_valid(directory))
            self.assertEqual(list(Path(directory).iterdir()), [])
            for name in ("server.crt", "ca.crt", "server.key"):
                (Path(directory) / name).write_text("invalid")
            self.assertFalse(tls_credentials_valid(directory))
        with patch.dict(os.environ, {"CLAMAV_HOST": ""}):
            self.assertFalse(clamd_ready())


class PortalTests(unittest.TestCase):
    def test_responsive_dialog_semantics_and_registration_fields(self):
        root = Path(__file__).parent / "static"
        html = (root / "index.html").read_text(encoding="utf8")
        js = (root / "workflows.js").read_text(encoding="utf8")
        self.assertEqual(html.count('role="dialog" aria-modal="true"'), 8)
        for name in ("reg-hosp-legal", "reg-hosp-licence", "reg-hosp-evidence", "reg-hosp-node",
                     "asn-doc-evidence", "asn-doc-council"):
            self.assertIn(f'id="{name}"', html)
            self.assertIn(f"byId('{name}')", js)
        self.assertNotIn("asn-doc-cmo", html + js)

    def test_scripts_and_events(self):
        root = Path(__file__).parent / "static"
        html = (root / "index.html").read_text(encoding="utf8")
        scripts = (root / "workflows.js").read_text(encoding="utf8")
        self.assertNotRegex(html, r'<script(?![^>]*src="/static/)')
        self.assertNotRegex(html + scripts, r'\son(?:click|input|change|submit)="')
        for src in re.findall(r'<script[^>]+src="/static/([^"]+)"',html):
            self.assertTrue((root / src).is_file())
        actions = set(re.findall(r'data-(?:click|input|change|submit)="(\w+)"', html+scripts))
        self.assertGreater(len(actions), 50)
        for name in actions:
            self.assertIn('case "' + name + '":', scripts)


if __name__ == "__main__":
    unittest.main()

