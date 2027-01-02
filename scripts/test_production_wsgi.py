"""Local production-mode smoke test using Waitress, temporary MySQL and a private site."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid

from test_site_mysql import REPO, database, port


def run(mysql, packages):
    with tempfile.TemporaryDirectory(prefix="shc-production-") as scratch:
        root = Path(scratch)
        with database(mysql, root) as (db_port, passwords):
            folder = root / "site"
            for package in ("backend", "backend/services", "fl_core", "backend/static"):
                dest = folder / package
                dest.mkdir(parents=True, exist_ok=True)
                for file in (REPO / package).glob("*"):
                    if file.is_file() and file.suffix in (".py", ".html", ".js", ".css", ".png"):
                        shutil.copyfile(file, dest / file.name)
            env = {k: v for k, v in os.environ.items() if k.upper() in {
                "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE",
                "LOCALAPPDATA", "APPDATA", "VIRTUAL_ENV", "SYSTEMDRIVE", "PATHEXT", "COMSPEC"}}
            if packages:
                env["PYTHONPATH"] = str(packages.resolve())
            env.update(SHC_ENV="production", SECUREHEALTH_ENV="production", SHC_SITE_ID="TEST-DEPLOY",
                       SHC_SITE_STORE_ID=str(uuid.uuid4()), MYSQL_HOST="127.0.0.1", MYSQL_PORT=str(db_port),
                       MYSQL_DATABASE="shc_alpha", MYSQL_USER="alpha", MYSQL_PASSWORD=passwords["alpha"],
                       MFA_ENCRYPTION_KEY=secrets.token_hex(32), KMS_MASTER_KEK=secrets.token_hex(32),
                       PUBLIC_BASE_URL="https://deploy.example.invalid", FORCE_HTTPS="1",
                       ENABLE_DEMO_SEED="0", DISABLE_DEMO_SEED="1", ALLOW_DEV_MNEMONIC="0",
                       ALLOW_DEV_CMO_AUTOSIGN="0", REQUIRE_CLAMAV="1", CLAMAV_HOST="127.0.0.1",
                       CLAMAV_PORT="1", GANACHE_URL="http://127.0.0.1:1", SHC_JSON_LOGS="1",
                       NO_PROXY="127.0.0.1,localhost", PYTHONUTF8="1")
            def command(args, *, reject=False, **kwargs):
                result = subprocess.run([sys.executable, *args], cwd=folder, env={**env, **kwargs},
                                        capture_output=True, timeout=60)
                assert (result.returncode != 0) == reject, ("Unexpected exit", args[0], result.returncode)
            command(["backend/services/site_scope.py", "--provision"])
            command(["backend/services/site_scope.py"])
            command(["-c", "import backend.wsgi"], reject=True, MYSQL_PASSWORD="")
            command(["-c", "import backend.wsgi"], reject=True, SHC_SITE_STORE_ID=str(uuid.uuid4()))
            command(["-c", "import backend.wsgi"], reject=True, REQUIRE_REDIS="1")
            print("PASS production startup rejected missing DB credentials, mismatched store and absent required Redis")

            http_port = port()
            origin = "http://127.0.0.1:" + str(http_port)
            client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            def get(path, status):
                try:
                    result = client.open(origin + path, timeout=8)
                except urllib.error.HTTPError as exc:
                    result = exc
                with result as response:
                    assert response.status == status, (path.split("?")[0], response.status, status)
                    if path.startswith("/api/"):
                        return json.loads(response.read())
                    return response.read()

            def serve():
                output = root / "http.log"
                with output.open("ab") as log:
                    proc = subprocess.Popen([sys.executable, "-m", "waitress", "--listen=127.0.0.1:"+str(http_port),
                                             "backend.wsgi:application"], cwd=folder, env=env,
                                             stdout=log, stderr=subprocess.STDOUT)
                    try:
                        for _ in range(160):
                            if proc.poll() is not None:
                                raise AssertionError("Production WSGI server exited before health check")
                            try:
                                assert get("/api/health", 200)["status"] == "ok"
                                break
                            except urllib.error.URLError:
                                time.sleep(.25)
                        else:
                            raise AssertionError("Timed out waiting for WSGI")
                        assert b"SecureHealth" in get("/", 200)
                        assert b"refreshClinicWorkspace" in get("/static/clinical_ops.js", 200)
                        get("/api/metrics?marker=private-query-fixture", 401)
                        get("/api/ehr/list", 401)
                        result = get("/api/readiness/site", 503)
                        checks = result["checks"]
                        assert not result["ready"] and checks["accounts"] and checks["clinical_store"]
                        assert checks["delivery_worker"] and checks["rate_limits"]
                        assert not checks["site_active"] and not checks["scanner"] and not checks["registry"]
                        assert not get("/api/readiness", 503)["ready"]
                        print("PASS production Waitress on loopback, real MySQL, static portal, 401 access checks and 503 dependency holds")
                        return result
                    finally:
                        if proc.poll() is None:
                            proc.terminate()
                        proc.wait(20)
            first = serve()
            command(["backend/services/site_scope.py"])
            assert serve() == first
            logs = (root / "http.log").read_bytes()
            for sensitive in [env[k] for k in ("MYSQL_PASSWORD","KMS_MASTER_KEK","MFA_ENCRYPTION_KEY")] + ["private-query-fixture"]:
                assert sensitive.encode() not in logs
            print("PASS restart with original storage bindings, no fixture secrets or query marker in HTTP logs")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without optimization.")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mysql-basedir", type=Path, required=True)
    parser.add_argument("--packages", type=Path, help="Optional isolated Waitress package directory")
    args = parser.parse_args()
    run(args.mysql_basedir.resolve(), args.packages)
