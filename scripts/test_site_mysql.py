"""Run against a new temporary MySQL 8 server and two fresh source copies, never an installed schema."""
import argparse
import contextlib
import os
from pathlib import Path
import secrets
import sqlite3
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid

import pymysql

REPO = Path(__file__).resolve().parents[1]


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextlib.contextmanager
def database(mysql, tmp):
    exe = mysql / "bin" / ("mysqld.exe" if os.name == "nt" else "mysqld")
    args = [str(exe), "--no-defaults", "--basedir=" + str(mysql), "--datadir=" + str(tmp / "db"), "--console"]
    sql = tmp / "setup.sql"
    root_password = secrets.token_hex(24)
    passwords = {key: secrets.token_hex(24) for key in ("alpha", "beta")}
    with sql.open("x", encoding="ascii") as f:
        os.chmod(sql, 0o600)
        print("ALTER USER 'root'@'localhost' IDENTIFIED BY '%s';" % root_password, file=f)
        print("CREATE USER 'fixture_shutdown'@'127.0.0.1' IDENTIFIED BY '%s';" % root_password, file=f)
        print("GRANT SHUTDOWN ON *.* TO 'fixture_shutdown'@'127.0.0.1';", file=f)
        for key, password in passwords.items():
            print("CREATE DATABASE shc_%s CHARACTER SET utf8mb4;" % key, file=f)
            print("CREATE DATABASE recovery_%s CHARACTER SET utf8mb4;" % key, file=f)
            print("CREATE USER '%s'@'127.0.0.1' IDENTIFIED BY '%s';" % (key, password), file=f)
            print("GRANT ALL ON recovery_%s.* TO '%s'@'127.0.0.1';" % (key, key), file=f)
            print("GRANT ALL ON shc_%s.* TO '%s'@'127.0.0.1';" % (key, key), file=f)
    endpoint = port()
    with (tmp / "mysql.log").open("wb") as log:
        subprocess.run(args + ["--initialize-insecure"], cwd=tmp, stdout=log, stderr=log, check=True, timeout=120)
        proc = subprocess.Popen(args + ["--bind-address=127.0.0.1", "--mysqlx=OFF", "--skip-name-resolve",
                                        "--local-infile=OFF", "--secure-file-priv=NULL", "--port=" + str(endpoint),
                                        "--init-file=" + str(sql)], cwd=tmp, stdout=log, stderr=log)
        try:
            for _ in range(120):
                if proc.poll() is not None:
                    raise RuntimeError("Disposable MySQL failed to start.")
                try:
                    pymysql.connect(host="127.0.0.1", port=endpoint, user="alpha",
                                    password=passwords["alpha"], database="shc_alpha", connect_timeout=2).close()
                    break
                except pymysql.MySQLError:
                    time.sleep(.5)
            else:
                raise TimeoutError("MySQL startup timeout.")
            sql.unlink()
            yield endpoint, passwords
        finally:
            if proc.poll() is None:
                try:
                    with pymysql.connect(host="127.0.0.1", port=endpoint, user="fixture_shutdown",
                                         password=root_password, connect_timeout=2) as conn:
                        conn.cursor().execute("SHUTDOWN")
                    proc.wait(30)
                except Exception as exc:
                    print("MySQL shutdown failed", type(exc).__name__, flush=True)
                    if os.name == "nt" and proc.poll() is None:
                        subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], check=True)
                    elif proc.poll() is None:
                        proc.terminate()
                    proc.wait(30)
                    raise


def drill(tmp, folder, env, key):
    archive, destination = tmp / (key + ".shc"), tmp / (key + "-restored")
    command = [sys.executable, "backend/site_recovery.py"]
    target_db = "recovery_" + key
    def invoke(*args, reject=False, **override):
        proc = subprocess.run(command + list(args), cwd=folder, env={**env, **override},
                              capture_output=True, timeout=90, text=True)
        if reject:
            assert proc.returncode != 0, "Expected the recovery tool to fail closed."
        else:
            if proc.returncode:
                raise AssertionError(proc.stderr[-280:])
            assert "Validated 1 clinical records and 1 encrypted reports" in proc.stdout
    lock = folder / "backend/data/.runtime-lock"
    with contextlib.closing(sqlite3.connect(lock)) as conn:
        conn.execute("BEGIN")
        conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        invoke("backup", archive, reject=True)
        assert not archive.exists()
    invoke("backup", archive)
    before = archive.read_bytes()
    assert b"Synthetic integration fixture" not in before
    invoke("backup", archive, reject=True)
    assert before == archive.read_bytes()
    invoke("verify", archive)
    invoke("verify", archive, reject=True, BACKUP_ENCRYPTION_KEY=secrets.token_hex(32))
    invoke("verify", archive, reject=True, KMS_MASTER_KEK=secrets.token_hex(32))
    invoke("verify", archive, reject=True, MFA_ENCRYPTION_KEY=secrets.token_hex(32))
    damaged = tmp / (key + "-broken.shc")
    damaged.write_bytes(before[:-1] + bytes([before[-1] ^ 1]))
    invoke("restore", damaged, "--schema", target_db, "--into", destination, reject=True)
    assert not destination.exists()
    invoke("restore", archive, "--schema", env["MYSQL_DATABASE"], "--into", destination, reject=True)
    assert not destination.exists()
    start = time.monotonic()
    invoke("restore", archive, "--schema", target_db, "--into", destination)
    elapsed = time.monotonic() - start
    invoke("restore", archive, "--schema", target_db, "--into", destination, reject=True)
    invoke("restore", archive, "--schema", target_db, "--into", tmp / "occupied", reject=True)
    data = destination / "backend/data"
    assert (data / ".restore-pending").is_file()
    with contextlib.closing(sqlite3.connect(data / "hospitals" / (env["SHC_SITE_ID"]+".db"))) as conn:
        assert conn.execute("SELECT count(*) FROM ehr_versions").fetchone()[0] == 2
        assert conn.execute("SELECT count(*) FROM clinical_writes").fetchone()[0] == 3
        assert conn.execute("SELECT count(*) FROM patient_reports").fetchone()[0] == 1
        assert conn.execute("SELECT record_sharing_consent FROM patient_consents").fetchone()[0] == 0
    with contextlib.closing(sqlite3.connect(data / "identity_registry.db")) as conn:
        assert conn.execute("SELECT status FROM doctor_identities").fetchone()[0] == "SUSPENDED"
    with pymysql.connect(host="127.0.0.1", port=int(env["MYSQL_PORT"]), user=key,
                         password=env["MYSQL_PASSWORD"], database=target_db) as db, db.cursor() as cur:
        for table, expected in (("users", 5), ("user_sessions", 0), ("password_reset_tokens", 0),
                                ("mfa_challenges", 0), ("site_doctors", 1), ("site_invitations", 1)):
            cur.execute("SELECT COUNT(*) FROM " + table)
            assert cur.fetchone()[0] == expected, table
        cur.execute("SELECT component FROM shc_site_binding")
        assert cur.fetchone()[0] == "recovery_hold"
    print("PASS offline-only archive, tamper detection, wrong keys, overwrite protection")
    print(f"PASS quarantined restore of accounts, clinical versions, report, withdrawal, suspension and jobs ({elapsed:.2f}s)")


def run(mysql):
    with tempfile.TemporaryDirectory(prefix="shc-isolated-") as tmp_name:
        tmp = Path(tmp_name)
        with database(mysql.resolve(), tmp) as (endpoint, passwords):
            for key, password in passwords.items():
                folder = tmp / key
                for package in ("backend", "backend/services", "fl_core"):
                    (folder / package).mkdir(parents=True, exist_ok=True)
                    for file in (REPO / package).glob("*.py"):
                        shutil.copyfile(file, folder / package / file.name)
                env = {k: v for k, v in os.environ.items() if k.upper() in {
                    "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE", "LOCALAPPDATA",
                    "APPDATA", "VIRTUAL_ENV", "SYSTEMDRIVE", "PATHEXT", "COMSPEC", "PROGRAMFILES"}}
                env.update(SHC_ENV="development", SECUREHEALTH_ENV="development", ENABLE_DEMO_SEED="0",
                           DISABLE_DEMO_SEED="1", ALLOW_DEV_CMO_AUTOSIGN="0", ALLOW_DEV_MNEMONIC="0",
                           GANACHE_URL="http://127.0.0.1:1", MYSQL_HOST="127.0.0.1", MYSQL_PORT=str(endpoint),
                           MYSQL_USER=key, MYSQL_PASSWORD=password, MYSQL_DATABASE="shc_" + key,
                           SHC_SITE_ID="HOSP-" + key.upper(), SHC_SITE_STORE_ID=str(uuid.uuid4()),
                           BOOTSTRAP_ADMIN_EMAIL="operator@example.test", BOOTSTRAP_ADMIN_PASSWORD="W7!" + secrets.token_hex(20),
                           BACKUP_ENCRYPTION_KEY=secrets.token_hex(32), KMS_MASTER_KEK=secrets.token_hex(32), MFA_ENCRYPTION_KEY=secrets.token_hex(32),
                           SHC_TEST_ROOT=str(tmp), PYTHONUTF8="1")
                for command in (["backend/services/site_scope.py", "--provision"], ["backend/services/site_scope.py"],
                                ["backend/test_site_http.py"]):
                    subprocess.run([sys.executable, "-u"] + command, cwd=folder, env=env, check=True, timeout=150)
                drill(tmp, folder, env, key)
                worker_check = """
import sys
sys.path.insert(0, "fl_core")
from flower_client import SITE, HospitalFlowerClient, hospital_db_manager
from services.site_scope import ScopeDenied
assert len(hospital_db_manager.list_ehrs(SITE.hospital)) == 1
assert hospital_db_manager.list_ehrs(SITE.hospital)[0]["version"] == 2
assert not hospital_db_manager.load_local_training_matrix(SITE.hospital)[0]
try:
    HospitalFlowerClient("OTHER")
except ScopeDenied:
    print("PASS separate Flower process reads local correction and rejects a different site")
else:
    raise AssertionError("Expected hospital rejection")
"""
                subprocess.run([sys.executable, "-c", worker_check], cwd=folder,
                               env=env, check=True, timeout=90)
                for override in ({"KMS_MASTER_KEK": secrets.token_hex(32)}, {"SHC_SITE_STORE_ID": str(uuid.uuid4())}):
                    result = subprocess.run([sys.executable, "backend/services/site_scope.py"], cwd=folder,
                                            env={**env, **override}, capture_output=True, timeout=25)
                    assert result.returncode != 0
                print("PASS wrong master key and wrong store ID refused by preflight")
                # The first hospital's component files must not be usable by the second.
                if key == "beta":
                    sys.path.insert(0, str(REPO / "backend"))
                    from services.site_scope import Site, StoreUnavailable
                    site = Site.from_env(env)
                    try:
                        site.open_sqlite(tmp / "alpha/backend/data/identity_registry.db", "registry")
                    except StoreUnavailable:
                        print("PASS second hospital refuses the first hospital's registry")
                    else:
                        raise AssertionError("Expected store mismatch")
                    with pymysql.connect(host="127.0.0.1", port=endpoint, user="alpha",
                                         password=passwords["alpha"], database="shc_alpha") as conn:
                        try:
                            site.check_mysql(conn)
                        except StoreUnavailable:
                            print("PASS incorrect MySQL schema binding rejected")
                        else:
                            raise AssertionError("Expected MySQL mismatch")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mysql-basedir", type=Path, required=True)
    run(parser.parse_args().mysql_basedir)
