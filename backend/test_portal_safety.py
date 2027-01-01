"""Offline configuration and frontend consistency tests. No live stores."""
import re
import unittest
from pathlib import Path

from services.deployment import check_deployment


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
        for override in [{"ENABLE_DEMO_SEED":"1"}, {"ALLOW_DEV_MNEMONIC":"1"},
                         {"MFA_ENCRYPTION_KEY": self.settings["KMS_MASTER_KEK"]},
                         {"PUBLIC_BASE_URL":"http://hospital.example"}]:
            with self.assertRaises(RuntimeError):
                check_deployment({**self.settings, **override})


class PortalTests(unittest.TestCase):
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

