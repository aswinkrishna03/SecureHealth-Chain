"""Site boundary regression tests that never import the application's database singletons."""
from contextlib import closing
from pathlib import Path
import secrets
import sqlite3
import tempfile
import unittest
import uuid

from services.site_scope import SCHEMA, ScopeDenied, Site, StoreUnavailable


class SiteTests(unittest.TestCase):
    def setUp(self):
        self.env = dict(SHC_SITE_ID="HOSP-AA", SHC_SITE_STORE_ID=str(uuid.uuid4()),
                        KMS_MASTER_KEK=secrets.token_hex(32))
        self.site = Site.from_env(self.env)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.data = Path(temp.name)
        (self.data / ".site").write_text(self.site.store, encoding="ascii")
        for path, component in self.site.files(self.data):
            path.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(path)) as conn:
                conn.execute(SCHEMA)
                conn.execute("INSERT INTO shc_site_binding VALUES (1, ?, ?, ?)",
                             (self.site.hospital, self.site.store, component))
                conn.commit()

    def test_empty_configuration_legacy_unbound(self):
        self.assertFalse(Site.from_env({}).hospital)

    def test_invalid_config(self):
        for options in ({"SHC_SITE_ID": ""}, {"SHC_SITE_STORE_ID": ""}, {"HOSPITAL_ID": "OTHER"},
                        {"SHC_SITE_ID": "CENTRAL-HQ"}, {"SHC_SITE_ID": "AA/"}, {"SHC_SITE_ID": "CON"},
                        {"SHC_SITE_STORE_ID": "unknown"}, {"KMS_MASTER_KEK": ""}):
            with self.subTest(field=next(iter(options))), self.assertRaises(StoreUnavailable):
                Site.from_env({**self.env, **options})

    def test_role_isolation(self):
        for field in ("hospital_id", "expected_hospital_id", "target_hospital_id"):
            with self.assertRaises(ScopeDenied):
                self.site.check_request({field: ["HOSP-AA", "HOSP-B"]}, query=True)
            with self.assertRaises(ScopeDenied):
                self.site.check_request({field: "HOSP-AA/"})
        self.site.check_request({"hospital_id": "HOSP-AA"})
        with self.assertRaises(ScopeDenied):
            self.site.check_request({"hospitals": ["HOSP-AA", "HOSP-B"]})

    def test_store_cannot_revert_to_unbound(self):
        self.site.preflight(self.data)
        with self.assertRaises(StoreUnavailable):
            Site().preflight(self.data)
        with self.assertRaises(StoreUnavailable):
            Site().open_sqlite(self.data / "identity_registry.db", "registry")

    def test_component_mismatch(self):
        with self.assertRaises(StoreUnavailable):
            self.site.open_sqlite(self.data / "identity_registry.db", "clinical")

    def test_no_implicit_replacement(self):
        path = self.site.files(self.data)[0][0]
        path.unlink()
        with self.assertRaises(StoreUnavailable):
            self.site.preflight(self.data)
        self.assertFalse(path.exists())

    def test_incorrect_binding(self):
        with closing(sqlite3.connect(self.data / "identity_registry.db")) as conn:
            conn.execute("UPDATE shc_site_binding SET store_id=?", (str(uuid.uuid4()),))
            conn.commit()
        with self.assertRaises(StoreUnavailable):
            self.site.preflight(self.data)

    def test_different_hospital(self):
        with self.assertRaises(StoreUnavailable):
            Site("HOSP-B", self.site.store).open_sqlite(self.data / "identity_registry.db", "registry")

    def test_volume_not_empty(self):
        with self.assertRaises(StoreUnavailable):
            self.site.provision(self.data, None)
        self.site.preflight(self.data)


if __name__ == "__main__":
    unittest.main()
