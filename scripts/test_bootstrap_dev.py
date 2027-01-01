"""Offline setup regression tests. No database, wallet or RPC required."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import bootstrap_dev as dev


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        (self.root / "backend").mkdir()
        (self.root / ".env.example").write_bytes((dev.ROOT / ".env.example").read_bytes())
        self.enterContext(patch.multiple(dev, ROOT=self.root, BACKEND=self.root / "backend"))
        self.enterContext(patch.dict(os.environ, {}, clear=True))

    def test_no_creation_during_preview(self):
        self.assertFalse(dev.configuration(False)[1])
        self.assertFalse((self.root / ".env").exists())

    def test_create_once(self):
        settings, exists = dev.configuration(True)
        self.assertTrue(exists)
        self.assertEqual(len({settings[k] for k in dev.SECRETS}), 3)
        for k in dev.DISABLED:
            self.assertEqual(settings[k], "0")
        self.assertEqual(settings, dev.configuration(True)[0])

    def test_refuse_conflicting_modes_before_creation(self):
        for source in ("SHC_ENV", "SECUREHEALTH_ENV", "APP_ENV"):
            for mode in ("production", "staging", "prod"):
                with self.subTest(source=source, mode=mode), patch.dict(os.environ, {source: mode}):
                    with self.assertRaises(ValueError):
                        dev.configuration(True)
                    self.assertFalse((self.root / ".env").exists())

    def test_do_not_shadow_existing_configuration(self):
        source = self.root / "backend/.env"
        for contents in ("SHC_ENV=staging\n", "SECUREHEALTH_ENV=production\n",
                         "SHC_ENV=production\nSHC_ENV=development\n", "ENABLE_DEMO_SEED=1\n"):
            source.write_text(contents)
            with self.assertRaises(ValueError):
                dev.configuration(True)
            self.assertEqual(contents, source.read_text())
            self.assertFalse((self.root / ".env").exists())

    def test_exclusive_creation_never_replaces_keys(self):
        key = self.root / "ca.key"
        dev.private_write(key, b"fixture")
        with self.assertRaises(FileExistsError):
            dev.private_write(key, b"replacement")
        self.assertEqual(key.read_bytes(), b"fixture")


if __name__ == "__main__":
    unittest.main()
