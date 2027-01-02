"""One institution per deployment. Explicit provisioning never adopts existing data."""
import argparse
import os
import re
import sqlite3
import uuid
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path

DATA = Path(__file__).resolve().parents[1] / "data"
BINDING = "SELECT hospital_id, store_id, component FROM shc_site_binding"
SCHEMA = """CREATE TABLE shc_site_binding (
    id INTEGER PRIMARY KEY CHECK (id = 1), hospital_id VARCHAR(64) NOT NULL,
    store_id CHAR(36) NOT NULL, component VARCHAR(16) NOT NULL)"""


class ScopeDenied(PermissionError):
    """An action was requested outside the configured hospital."""


class StoreUnavailable(RuntimeError):
    """Storage identity could not be established."""


@dataclass(frozen=True)
class Site:
    hospital: str = ""
    store: str = ""

    @classmethod
    def from_env(cls, env):
        hid, store = env.get("SHC_SITE_ID", ""), env.get("SHC_SITE_STORE_ID", "")
        if not hid and not store:
            return cls()
        if (not re.fullmatch(r"[A-Z0-9][A-Z0-9_-]{0,63}", hid) or hid == "CENTRAL-HQ"
                or re.fullmatch(r"CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9]", hid)
                or not re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", store)
                or uuid.UUID(store).version != 4):
            raise StoreUnavailable("Set SHC_SITE_ID and a unique lowercase UUIDv4 SHC_SITE_STORE_ID together.")
        if env.get("HOSPITAL_ID", hid) != hid:
            raise StoreUnavailable("Worker configuration differs from this hospital.")
        for flag in ("ENABLE_DEMO_SEED", "ALLOW_DEV_CMO_AUTOSIGN", "SECUREHEALTH_ENABLE_TAMPER_DEMO",
                     "ALLOW_DEV_MNEMONIC", "ALLOW_LEGACY_CONTRACT_PATHS"):
            if env.get(flag, "0").strip().lower() not in ("", "0", "false", "off", "no"):
                raise StoreUnavailable("Disable demonstration features for site deployments.")
        if len(env.get("KMS_MASTER_KEK", "")) < 32:
            raise StoreUnavailable("Supply the site's persistent master key.")
        return cls(hid, store)

    def require(self, hospital_id):
        if self.hospital and hospital_id != self.hospital:
            raise ScopeDenied("This operation is outside the configured hospital.")

    def check_request(self, params, query=False):
        if not self.hospital:
            return
        for key in ("hospital_id", "expected_hospital_id", "target_hospital_id"):
            if key in params:
                for value in params[key] if query else [params[key]]:
                    self.require(value)
        if "hospitals" in params:
            if not isinstance(params["hospitals"], list):
                raise ScopeDenied()
            for value in params["hospitals"]:
                self.require(value)

    def check_rows(self, rows, component):
        found = [tuple(row.values()) if isinstance(row, dict) else tuple(row) for row in rows]
        if found != [(self.hospital, self.store, component)]:
            raise StoreUnavailable("Incorrect hospital, volume or database component.")

    def open_sqlite(self, path, component):
        path = Path(path)
        if not self.hospital:
            conn = sqlite3.connect(path)
            if conn.execute("SELECT 1 FROM sqlite_master WHERE name='shc_site_binding'").fetchone():
                conn.close()
                raise StoreUnavailable("A site store requires explicit site configuration.")
            return conn
        if path.is_symlink() or not path.is_file():
            raise StoreUnavailable("Site store missing. Restore its original volume.")
        try:
            conn = sqlite3.connect(path.resolve().as_uri() + "?mode=rw", uri=True)
            try:
                self.check_rows(conn.execute(BINDING).fetchmany(2), component)
                return conn
            except Exception:
                conn.close()
                raise
        except sqlite3.Error as exc:
            raise StoreUnavailable("Cannot validate site storage.") from exc

    def check_mysql(self, conn):
        with closing(conn.cursor()) as cursor:
            if not self.hospital:
                cursor.execute("SHOW TABLES LIKE 'shc_site_binding'")
                if cursor.fetchone():
                    raise StoreUnavailable("A site database requires explicit site configuration.")
                return
            cursor.execute(BINDING)
            self.check_rows(cursor.fetchall(), "accounts")

    def files(self, data):
        return ((data / "hospitals" / (self.hospital + ".db"), "clinical"),
                (data / "identity_registry.db", "registry"))

    @contextmanager
    def runtime_lock(self, data=DATA, exclusive=False):
        """Portal and worker share a read lock. A backup needs the entire quiet site."""
        if not self.hospital:
            yield
            return
        self.preflight(data)
        with closing(sqlite3.connect(data / ".runtime-lock", timeout=1)) as lock:
            lock.execute("BEGIN EXCLUSIVE" if exclusive else "BEGIN")
            lock.execute("SELECT count(*) FROM sqlite_master").fetchone()
            yield

    def preflight(self, data=DATA):
        if (data / ".restore-pending").exists():
            raise StoreUnavailable("Restored site is quarantined pending operator review.")
        if self.hospital:
            try:
                marker = data / ".site"
                if marker.is_symlink() or marker.read_text(encoding="ascii").strip() != self.store:
                    raise StoreUnavailable("Incorrect hospital volume.")
            except (OSError, UnicodeError) as exc:
                raise StoreUnavailable("Missing hospital volume marker.") from exc
            for path, component in self.files(data):
                with closing(self.open_sqlite(path, component)):
                    pass
        elif (data / ".site").exists():
            raise StoreUnavailable("This volume requires explicit site configuration.")

    def provision(self, data, conn):
        if not self.hospital:
            raise StoreUnavailable("Explicit site settings required.")
        data = Path(data)
        data.mkdir(mode=0o700, parents=True, exist_ok=True)
        if data.is_symlink() or any(p.is_symlink() or not p.is_dir() or any(p.iterdir())
                                    for p in data.iterdir()):
            raise StoreUnavailable("Provisioning requires a new, empty data volume.")
        with closing(conn.cursor()) as cursor:
            cursor.execute("SHOW TABLES")
            if cursor.fetchall():
                raise StoreUnavailable("Provisioning requires an empty dedicated MySQL schema.")
            # Do not auto-repair partial provisioning or rebind a restored volume.
            with (data / ".site").open("x", encoding="ascii") as marker:
                marker.write(self.store + "\n")
            for path, component in self.files(data):
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                path.touch(mode=0o600, exist_ok=False)
                with closing(sqlite3.connect(path)) as local:
                    local.execute(SCHEMA)
                    local.execute("INSERT INTO shc_site_binding VALUES (1, ?, ?, ?)",
                                  (self.hospital, self.store, component))
                    local.commit()
            cursor.execute(SCHEMA + " ENGINE=InnoDB")
            cursor.execute("INSERT INTO shc_site_binding VALUES (1, %s, %s, 'accounts')",
                           (self.hospital, self.store))
            conn.commit()
        self.preflight(data)
        self.check_mysql(conn)


def main():
    import pymysql
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--provision", action="store_true", help="Bind empty stores once. Default is check only.")
    args = parser.parse_args()
    site = Site.from_env(os.environ)
    if not site.hospital or not all(os.getenv("MYSQL_" + field) for field in ("DATABASE", "HOST", "USER", "PASSWORD")):
        parser.error("Provide site and dedicated MySQL settings via the process environment.")
    if os.environ["MYSQL_USER"].lower() == "root":
        parser.error("Use a dedicated database user.")
    with closing(pymysql.connect(host=os.environ["MYSQL_HOST"], port=int(os.getenv("MYSQL_PORT", "3306")),
                                 user=os.environ["MYSQL_USER"], password=os.environ["MYSQL_PASSWORD"],
                                 database=os.environ["MYSQL_DATABASE"], connect_timeout=5)) as conn:
        if args.provision:
            site.provision(DATA, conn)
        else:
            site.preflight()
            site.check_mysql(conn)
    import sys
    sys.path.insert(0, str(DATA.parent))
    from services.key_manager import hospital_key_manager
    if args.provision:
        hospital_key_manager.provision_site_key(site.hospital)
    hospital_key_manager.get_active_dek(site.hospital)
    print("Hospital accounts, clinical, key and identity stores match the configured site.")


if __name__ == "__main__":
    try:
        main()
    except StoreUnavailable as exc:
        raise SystemExit(str(exc)) from None
    except Exception:
        raise SystemExit("Site validation failed. Check configuration and storage before starting services.") from None
