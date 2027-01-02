"""Production container launcher. Read service secrets before importing application modules."""
import os
import hashlib
import hmac
from pathlib import Path
import sys
from urllib.parse import urlsplit

from services.deployment import check_deployment
from services.site_scope import Site

REQUIRED = ("MYSQL_PASSWORD", "MFA_ENCRYPTION_KEY", "KMS_MASTER_KEK", "REDIS_URL", "GANACHE_URL")
COMMANDS = {
    "serve": ["-m", "gunicorn", "--workers", "1", "--threads", "8", "--timeout", "120",
              "--graceful-timeout", "30", "--bind", "0.0.0.0:5000", "--error-logfile", "-",
              "backend.wsgi:application"],
    "verify": ["backend/services/site_scope.py"],
    "provision": ["backend/services/site_scope.py", "--provision"],
    "admin": ["backend/manage_site.py", "--add-admin"],
    "pharmacist": ["backend/manage_site.py", "--add-staff", "pharmacist"],
    "lab_tech": ["backend/manage_site.py", "--add-staff", "lab_tech"],
    "bootstrap": [],
}


def read_secret(directory, name):
    path = directory / name.lower()
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 8192:
        raise ValueError("Invalid secret file")
    value = path.read_text(encoding="utf-8").removesuffix("\n")
    if not value or value.strip() != value or any(ord(c) < 32 for c in value):
        raise ValueError("Invalid secret contents")
    return value


def prepare(env, directory, action):
    if action not in COMMANDS:
        raise ValueError("Unknown production action")
    keys = REQUIRED + (("BOOTSTRAP_ADMIN_EMAIL", "BOOTSTRAP_ADMIN_PASSWORD") if action == "bootstrap" else ())
    if any(env.get(k) for k in (*REQUIRED, "MYSQL_ROOT_PASSWORD", "BOOTSTRAP_ADMIN_EMAIL",
                                 "BOOTSTRAP_ADMIN_PASSWORD")):
        raise ValueError("Conflicting inline secret")
    candidate = dict(env)
    candidate.update({key: read_secret(directory, key) for key in keys})
    if check_deployment(candidate) != "production" or not Site.from_env(candidate).hospital:
        raise ValueError("A production hospital binding is required")
    if (candidate.get("REQUIRE_REDIS") != "1" or candidate.get("REQUIRE_CLAMAV") != "1"
            or candidate.get("MYSQL_USER", "").lower() in ("", "root")
            or not candidate.get("MYSQL_HOST") or not candidate.get("MYSQL_DATABASE")
            or candidate.get("DISABLE_OUTBOX_WORKER", "0") != "0"):
        raise ValueError("Missing required service configuration")
    passwords = [candidate[k] for k in REQUIRED[:3]]
    if len(set(passwords)) != len(passwords) or min(map(len, passwords)) < 32:
        raise ValueError("Use independent secrets")
    cache, rpc = (urlsplit(candidate[k]) for k in ("REDIS_URL", "GANACHE_URL"))
    if (cache.scheme != "rediss" or not cache.hostname or not cache.password or cache.query
            or cache.fragment or cache.port == 0 or rpc.scheme != "https" or not rpc.hostname
            or rpc.username is not None or rpc.fragment or rpc.port == 0):
        raise ValueError("Invalid service endpoint")
    return candidate


def check_manifest(path, expected):
    if (path.is_symlink() or not path.is_file() or len(expected) != 64 or
            not hmac.compare_digest(hashlib.sha256(path.read_bytes()).hexdigest(), expected)):
        raise ValueError("Unexpected registry manifest")


def main():
    action = sys.argv[1] if len(sys.argv) == 2 else "invalid"
    env = prepare(os.environ, Path("/run/secrets"), action)
    check_manifest(Path("blockchain/build/deployed_contract.json"), env["SHC_MANIFEST_SHA256"])
    if action == "bootstrap":
        os.environ.update(env)
        from services.auth_security import validate_password_strength
        email = env["BOOTSTRAP_ADMIN_EMAIL"]
        if "@" not in email or not validate_password_strength(env["BOOTSTRAP_ADMIN_PASSWORD"], email=email)[0]:
            raise ValueError()
        with Site.from_env(os.environ).runtime_lock():
            from services.db_service import db_service
            if not db_service.probe_database():
                raise RuntimeError()
            user = db_service.get_user_by_email(email)
            if not user or user["role"] != "admin":
                raise RuntimeError()
        return
    os.execve(sys.executable, [sys.executable, *COMMANDS[action]], env)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("Production launch stopped. Verify the action, site binding and mounted secrets.") from None
