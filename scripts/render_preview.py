"""Disposable, gated Render preview only. No production or clinical volumes are used."""
import hashlib
import hmac
from http.cookies import SimpleCookie, CookieError
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs
import uuid

FORM = b"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecureHealth Chain | Private preview</title>
<style>
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#e8f2ee;color:#113b3a;font:16px/1.55 system-ui}
main{background:white;border-radius:18px;max-width:25rem;margin:1rem;padding:clamp(1.35rem,5vw,2.5rem)}
small{font-weight:700;letter-spacing:.13em;color:#01685c}h1{line-height:1.2}label{font-weight:600}
input,button{box-sizing:border-box;width:100%;display:block;font:inherit;border:1px solid #6b8481;padding:.8rem;
border-radius:8px;margin:.6rem 0 1rem}button{background:#046354;color:white;cursor:pointer;font-weight:600}
</style></head><body><main><small>SECUREHEALTH CHAIN</small><h1>Private preview</h1>
<p>Use fictional details only. Do not enter patient information or real account credentials.
Test data may disappear when the service restarts.</p>
<form action="/preview-unlock" method="post"><label>Preview access code
<input type="password" name="code" required autocomplete="off" maxlength="100"></label>
<button>Continue to sign in</button></form></main></body></html>"""


def gated(portal, hostname, digest):
    if not re.fullmatch(r"[a-z0-9-]+\.onrender\.com", hostname) or not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("Invalid preview host or code configuration")
    ticket = secrets.token_urlsafe(40)
    name = "__Host-shc-preview"

    def preview(env, start_response):
        def reply(status, body=b"", headers=()):
            start_response(status, [
                ("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "private, no-store"),
                ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                                            "form-action 'self'; frame-ancestors 'none'"), *headers])
            return [body]

        path, method = env.get("PATH_INFO"), env["REQUEST_METHOD"]
        if path == "/_preview_health" and method in ("GET", "HEAD"):
            return reply("200 OK", b"ok")
        if env.get("HTTP_HOST") != hostname:
            return reply("403 Forbidden")
        if path == "/preview-unlock" and method == "POST":
            size = env.get("CONTENT_LENGTH") or "0"
            if (env.get("HTTP_ORIGIN") != "https://" + hostname or not re.fullmatch("[0-9]{1,3}", size)
                    or not 0 < int(size) <= 256):
                return reply("403 Forbidden")
            data = env["wsgi.input"].read(int(size))
            code = parse_qs(data.decode("latin1")).get("code", [""])[0]
            if not hmac.compare_digest(hashlib.sha256(code.encode()).hexdigest(), digest):
                return reply("403 Forbidden", FORM)
            cookie = name + "=" + ticket + "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800"
            return reply("303 See Other", headers=(("Location", "/"), ("Set-Cookie", cookie)))
        try:
            cookies = SimpleCookie(env.get("HTTP_COOKIE", ""))
            authorized = name in cookies and hmac.compare_digest(cookies[name].value.encode(), ticket.encode())
        except CookieError:
            authorized = False
        if not authorized:
            return reply("401 Unauthorized", FORM)
        del cookies[name]
        env["HTTP_COOKIE"] = "; ".join(item.OutputString() for item in cookies.values())

        def private(status, headers, *args):
            filtered = [(k, v) for k, v in headers if k.lower() != "cache-control"]
            return start_response(status, [*filtered, ("Cache-Control", "private, no-store")], *args)

        return portal(env, private)
    return preview


def application():
    from backend.wsgi import application as portal
    return gated(portal, os.environ["PREVIEW_HOST"], os.environ["PREVIEW_CODE_SHA256"])


def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(15)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def run():
    import pymysql
    hostname = os.environ["RENDER_EXTERNAL_HOSTNAME"]
    digest = os.environ["PREVIEW_CODE_SHA256"]
    password = os.environ.pop("PREVIEW_ADMIN_PASSWORD")
    port = int(os.environ["PORT"])
    gated(None, hostname, digest)
    if len(password) < 32 or not 1024 <= port <= 65535 or port == 3306:
        raise SystemExit("Invalid preview configuration")
    os.umask(0o077)
    # A new private tree for every run, even across restarts on the same instance.
    with tempfile.TemporaryDirectory(prefix="shc-review-") as tmp:
        root = Path(tmp)
        app = root / "app"
        for folder in ("backend", "fl_core", "blockchain/build"):
            shutil.copytree(Path("/app") / folder, app / folder,
                            ignore=shutil.ignore_patterns("data", "qrcodes", "models", "certs", ".env"))
        for folder in ("backend/static/qrcodes", "fl_core/models", "fl_core/pending_artifacts"):
            (app / folder).mkdir(parents=True, exist_ok=True)
        base = {k: os.environ[k] for k in ("PATH", "HOME", "LANG", "PYTHONDONTWRITEBYTECODE",
                "PYTHONUNBUFFERED", "OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS") if k in os.environ}
        db_password = secrets.token_hex(32)
        env = dict(base, SHC_ENV="staging", SECUREHEALTH_ENV="staging", SHC_SITE_ID="PREVIEW",
                   SHC_SITE_STORE_ID=str(uuid.uuid4()), PUBLIC_BASE_URL="https://" + hostname,
                   PREVIEW_HOST=hostname, PREVIEW_CODE_SHA256=digest, MYSQL_PASSWORD=db_password,
                   MYSQL_USER="preview", MYSQL_DATABASE="shc_preview", MYSQL_HOST="127.0.0.1",
                   MYSQL_PORT="3306", FORCE_HTTPS="1", KMS_MASTER_KEK=secrets.token_hex(32),
                   MFA_ENCRYPTION_KEY=secrets.token_hex(32), GANACHE_URL="http://127.0.0.1:1",
                   CLAMAV_HOST="127.0.0.1", CLAMAV_PORT="1", REQUIRE_CLAMAV="1",
                   ENABLE_DEMO_SEED="0", DISABLE_DEMO_SEED="1", SHC_JSON_LOGS="1")
        datadir = "--datadir=" + str(root / "db")
        subprocess.run(["mariadb-install-db", "--no-defaults", datadir, "--skip-test-db",
                        "--auth-root-authentication-method=socket"], check=True, env=base, timeout=90)
        sql = root / "init.sql"
        sql.write_text("CREATE DATABASE shc_preview CHARACTER SET utf8mb4;\n"
                       "CREATE USER 'preview'@'127.0.0.1' IDENTIFIED BY '" + db_password + "';\n"
                       "GRANT ALL ON shc_preview.* TO 'preview'@'127.0.0.1';\n", encoding="ascii")
        db = subprocess.Popen(["mariadbd", "--no-defaults", datadir, "--bind-address=127.0.0.1",
                               "--skip-name-resolve", "--port=3306", "--socket=" + str(root / "db.sock"),
                               "--pid-file=" + str(root / "db.pid"), "--init-file=" + str(sql),
                               "--innodb-buffer-pool-size=32M", "--key-buffer-size=4M", "--max-connections=20",
                               "--local-infile=0", "--performance-schema=0", "--skip-log-bin"], env=base)
        web = None
        try:
            for _ in range(120):
                if db.poll() is not None:
                    raise RuntimeError("Preview database stopped")
                try:
                    pymysql.connect(host="127.0.0.1", user="preview", password=db_password,
                                    database="shc_preview", connect_timeout=2).close()
                    break
                except pymysql.MySQLError:
                    time.sleep(.5)
            else:
                raise RuntimeError("Preview database timeout")
            sql.unlink()
            subprocess.run([sys.executable, "backend/services/site_scope.py", "--provision"],
                           cwd=app, env=env, check=True, timeout=60)
            bootstrap = dict(env, BOOTSTRAP_ADMIN_EMAIL="owner@example.test", BOOTSTRAP_ADMIN_PASSWORD=password)
            subprocess.run([sys.executable, "-c", "from services.db_service import db_service; "
                            "assert db_service.probe_database() and db_service.get_user_by_email('owner@example.test')"],
                           cwd=app / "backend", env=bootstrap, check=True, timeout=60)
            web = subprocess.Popen([sys.executable, "-m", "gunicorn", "--bind", f"0.0.0.0:{port}",
                                    "--threads", "4", "--workers", "1", "--timeout", "120",
                                    "backend.render_preview:application()"], cwd=app, env=env)
            while web.poll() is None and db.poll() is None:
                time.sleep(1)
            raise SystemExit("Preview service stopped")
        finally:
            stop(web)
            stop(db)


if __name__ == "__main__":
    def shutdown(*_):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, shutdown)
    run()
