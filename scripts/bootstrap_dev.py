"""Non-destructive setup for a private, loopback-only development environment."""
import argparse
import base64
from contextlib import closing
from importlib import metadata
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
BUILD = ROOT / "blockchain/build"
CERTS = ROOT / "fl_core/certs"
LOCAL = {"localhost", "127.0.0.1", "::1"}
MODES = ("SHC_ENV", "SECUREHEALTH_ENV", "APP_ENV", "FLASK_ENV")
DISABLED = ("ENABLE_DEMO_SEED", "ALLOW_DEV_CMO_AUTOSIGN", "ALLOW_DEV_MNEMONIC",
            "SECUREHEALTH_ENABLE_TAMPER_DEMO", "ALLOW_LEGACY_CONTRACT_PATHS")
SECRETS = ("KMS_MASTER_KEK", "MFA_ENCRYPTION_KEY", "BACKUP_ENCRYPTION_KEY")


def private_write(path, data):
    # Exclusive creation also rejects dangling links and concurrent setup races.
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)


def configuration(write):
    from dotenv import dotenv_values

    def read(path):
        # Never expand expressions or include malformed dotenv lines in output.
        values = dotenv_values(path, interpolate=False, encoding="utf-8-sig")
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            match = re.match(r"^\s*(?:export\s+)?(\w+)\s*=(.*)$", line)
            if match and match[1] in MODES:
                mode = match[2].split("#")[0].strip().strip("'\"").lower()
                if mode not in {"dev", "development", "local"}:
                    raise ValueError
        return {k: v or "" for k, v in values.items()}

    files = [p for p in (BACKEND / ".env", ROOT / ".env") if p.exists()]
    sources = [read(p) for p in files]
    for source in [os.environ, *sources, read(ROOT / ".env.example")]:
        if any(source.get(k, "development").strip().lower() not in
               {"dev", "development", "local"} for k in MODES):
            raise ValueError
        if any(source.get(k, "0").lower() not in {"0", "false", "off", "no", ""} for k in DISABLED):
            raise ValueError
    if not files and write:
        if (BACKEND / "data/keystore").exists() and any((BACKEND / "data/keystore").iterdir()):
            raise ValueError  # Restore the original KEK before using an existing store.
        template = (ROOT / ".env.example").read_text(encoding="utf8")
        settings = {"SHC_ENV": "development", "SECUREHEALTH_ENV": "development",
                    "DISABLE_DEMO_SEED": "1", **dict.fromkeys(DISABLED, "0")}
        settings.update({k: base64.b64encode(secrets.token_bytes(32)).decode() for k in SECRETS})
        lines = [line for line in template.splitlines() if line.partition("=")[0].strip() not in settings]
        lines.extend(f"{k}={v}" for k, v in settings.items())
        private_write(ROOT / ".env", ("\n".join(lines) + "\n").encode())
        sources = [read(ROOT / ".env")]
        print("[OK] Created private development .env from .env.example")
    elif files:
        print("[OK] Existing environment file preserved (backend/.env takes precedence)")
    return {**(sources[0] if sources else read(ROOT / ".env.example")), **os.environ}, bool(sources)


def mysql(env, write):
    import pymysql
    host = env.get("MYSQL_HOST", "127.0.0.1")
    name = env.get("MYSQL_DATABASE", "securehealth_db")
    if host not in LOCAL or not re.fullmatch(r"[A-Za-z0-9_]{1,64}", name):
        raise ValueError
    # Never execute a script wholesale or interpolate an unchecked identifier.
    sql = (BACKEND / "schema.sql").read_text(encoding="utf8")
    tables = {}
    for statement in re.sub(r"--[^\n]*", "", sql).split(";"):
        statement = statement.strip()
        if not statement or re.match(r"^(CREATE DATABASE IF NOT EXISTS |USE )securehealth_db\b", statement):
            continue
        match = re.fullmatch(r"CREATE TABLE IF NOT EXISTS (\w+)\s*\(.*\)\s*ENGINE=InnoDB DEFAULT CHARSET=utf8mb4", statement, re.S)
        if not match:
            raise ValueError
        tables[match[1]] = statement
    if not tables:
        raise ValueError
    if name.lower() in {"mysql", "information_schema", "performance_schema", "sys"}:
        raise ValueError
    with pymysql.connect(host=host, port=int(env.get("MYSQL_PORT", 3306)),
                         user=env.get("MYSQL_USER", "root"), password=env.get("MYSQL_PASSWORD", ""),
                         connect_timeout=3, read_timeout=8, autocommit=True) as db, db.cursor() as cur:
        cur.execute("SELECT VERSION()")
        version = re.match(r"[\d.]+", cur.fetchone()[0])[0]
        print(f"[OK] MySQL protocol connected ({version})")
        cur.execute("SELECT TABLE_NAME FROM information_schema.tables WHERE TABLE_SCHEMA=%s", (name,))
        missing = tables.keys() - {row[0] for row in cur.fetchall()}
        if missing and not write:
            print(f"[TODO] Would initialize {len(missing)} missing tables from backend/schema.sql")
            return False
        if missing:
            cur.execute(f"CREATE DATABASE IF NOT EXISTS `{name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
            db.select_db(name)
            for table, statement in tables.items():
                if table in missing:
                    cur.execute(statement)
        else:
            db.select_db(name)
        cur.execute("SELECT COUNT(*) FROM users WHERE role='admin'")
        if not cur.fetchone()[0]:
            print("[NEXT] Provision a first admin privately on the empty development database (see README)")
        print(f"[OK] {len(tables)} schema tables present, {len(missing)} created")
        return True


def registry(env, skip):
    def interface(abi):
        return {f["name"]: (f["inputs"], f["outputs"], f["stateMutability"])
                for f in abi if f["type"] == "function"}

    manifest = json.loads((BUILD / "deployed_contract.json").read_text())
    canonical = interface(json.loads((BUILD / "SecureHealthRegistry.abi").read_text()))
    address = manifest["contractAddress"]
    if (len(canonical) != 27 or interface(manifest["abi"]) != canonical
            or not re.fullmatch(r"0x[0-9a-fA-F]{40}", address) or not int(address, 16)
            or not re.fullmatch(r"0x[0-9a-fA-F]{40}", manifest["deployer"])):
        raise ValueError
    print("[OK] Registry manifest matches the canonical 27-function ABI")
    if skip:
        print("[SKIP] Ganache RPC")
        return False
    import requests
    from web3 import Web3
    url = env.get("GANACHE_URL", "http://127.0.0.1:7545")
    parsed = urlsplit(url)
    if parsed.hostname not in LOCAL or parsed.scheme != "http" or parsed.username or parsed.password:
        raise ValueError
    with requests.Session() as session:
        session.trust_env = False
        w = Web3(Web3.HTTPProvider(url, session=session, request_kwargs={"timeout": 4, "allow_redirects": False}))
        address = Web3.to_checksum_address(address)
        if "ganache" not in w.client_version.lower():
            raise ValueError
        if w.eth.chain_id != int(manifest["chainId"]) or not w.eth.get_code(address):
            raise ValueError
        contract = w.eth.contract(address=address, abi=manifest["abi"])
        if contract.functions.owner().call().lower() != manifest["deployer"].lower():
            raise ValueError
        count = contract.functions.getRegisteredHospitalsCount().call()
        contract.functions.getRollbackEventsCount().call()
        print(f"[OK] Chain {w.eth.chain_id}, registry code and read calls verified, {count} hospitals")
        return True


def workspace(tmp):
    """Isolate constructors that initialize SQLite stores at import time."""
    for folder in ("backend/services", "backend/scripts", "fl_core"):
        (tmp / folder).mkdir(parents=True, exist_ok=True)
        for p in (ROOT / folder).glob("*.py"):
            shutil.copyfile(p, tmp / folder / p.name)
    (tmp / "fl_core/certs").mkdir(mode=0o700)


def credentials(tmp, write):
    from common import ensure_ckks_contexts, ensure_fl_tls_certs, HOSPITAL_TO_UCI_COHORT

    target = tmp / "fl_core/certs"
    tls = ["ca.crt", "ca.key", "server.crt", "server.key"]
    groups = [tls, ["ckks_public.ctx", "ckks_secret.ctx"]]
    for hid in HOSPITAL_TO_UCI_COHORT:
        groups.append([f"client-{hid}.crt", f"client-{hid}.key"])
    if CERTS.is_symlink() or any(p.is_symlink() for p in CERTS.glob("*")):
        raise ValueError
    # The underlying generators replace both halves if one is absent.
    missing = []
    for group in groups:
        present = [n for n in group if (CERTS / n).is_file() and (CERTS / n).stat().st_size]
        if len(present) != len(group):
            if any((CERTS / n).exists() for n in group):
                raise ValueError
            missing.append(group)
    if tls in missing and any(CERTS.glob("client-*")):
        raise ValueError
    if missing and not write:
        print(f"[TODO] Would create {len(missing)} missing TLS/CKKS file sets")
        return False
    if missing:
        from services.identity_registry import _issue_hospital_client_cert
        CERTS.mkdir(mode=0o700, exist_ok=True)
        if tls not in missing:
            for name in tls:
                private_write(target / name, (CERTS / name).read_bytes())
        for group in missing:
            if group == tls:
                ensure_fl_tls_certs(str(target))
            elif group[0].endswith(".ctx"):
                ensure_ckks_contexts(str(target))
            else:
                _issue_hospital_client_cert(group[0][7:-4], str(target))
        for group in missing:
            for name in group:
                private_write(CERTS / name, (target / name).read_bytes())
    print(f"[OK] Local CA/server, {len(groups)-2} dev hospital TLS pairs and CKKS files present, {len(missing)} sets created")
    return True


def audit(tmp, env):
    # The CLIs normally open writable stores even in verify mode. Supply a registry
    # snapshot, public identities and filenames only. Never copy clinical databases.
    data = tmp / "backend/data"
    data.mkdir(exist_ok=True)
    src = BACKEND / "data/identity_registry.db"
    if src.exists():
        with closing(sqlite3.connect(src.as_uri()+"?mode=ro", uri=True)) as old, \
                closing(sqlite3.connect(data / src.name)) as new:
            old.backup(new)
    certs = tmp / "fl_core/certs"
    for cert in CERTS.glob("client-*.crt"):
        shutil.copyfile(cert, certs / cert.name)
    keys = CERTS / "hospital_eth_keys.json"
    if keys.exists():
        raw = json.loads(keys.read_text())
        public = {group: {hid: {"address": row.get("address")} for hid, row in raw.get(group, {}).items()}
                  for group in ("nodes", "cmos")}
        (certs / keys.name).write_text(json.dumps(public))
    dest = tmp / "blockchain/build"
    dest.mkdir(parents=True)
    for name in ("deployed_contract.json", "SecureHealthRegistry.abi"):
        shutil.copyfile(BUILD / name, dest / name)
    child = {**env, "SHC_IDENTITY_AUDIT": "1", "PYTHONUTF8": "1", "BOOTSTRAP_ADMIN_EMAIL": "",
             "BOOTSTRAP_ADMIN_PASSWORD": "", "ENABLE_DEMO_SEED": "0", "DISABLE_DEMO_SEED": "1"}
    def run(*args):
        proc = subprocess.run([sys.executable, "-B", *args], cwd=tmp, env=child, timeout=90,
                              capture_output=True, check=True, encoding="utf8")
        lines = proc.stdout.splitlines()
        start = next(i for i, line in enumerate(lines) if line == "{")
        return json.loads("\n".join(lines[start:]))

    plan = run("backend/scripts/bootstrap_existing_hospitals.py", "--dry-run",
               "--hospitals-dir", str(BACKEND / "data/hospitals"))
    blocked = len(plan["blocked_mismatch"])
    print(f"[OK] Hospital dry-run, {len(plan['would_create'])} proposed, {blocked} blocked, no identities changed")
    report = run("backend/services/identity_reconciliation.py", "verify")
    count = len(report["audit"]["hospitals"])
    if not report["clean"] or blocked or plan["would_create"] or not report["audit"]["ganache_connected"]:
        print("[TODO] Review hospital reconciliation findings before onboarding")
        return False
    if not count:
        print("[NEXT] Identity verify found zero hospitals. Onboard verified institutions before FL.")
    else:
        print(f"[OK] Identity verify found no reported mismatches for {count} hospitals")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--dry-run", action="store_true", help="Preview setup without writing project files")
    modes.add_argument("--check-only", action="store_true", help="Check only, exit 1 for unmet prerequisites")
    parser.add_argument("--skip-mysql", action="store_true")
    parser.add_argument("--skip-ganache", action="store_true")
    args = parser.parse_args()
    write = not (args.check_only or args.dry_run)
    print("SecureHealth local development | " + ("preview" if args.dry_run else "check" if args.check_only else "setup"))
    if sys.version_info < (3, 11):
        print("[STOP] Install Python 3.11 or newer")
        return 2
    print("[OK] Python " + sys.version.split()[0])
    try:
        env, exists = configuration(write)
    except ImportError:
        print("[STOP] Install backend/requirements.txt first (python-dotenv required)")
        return 2
    except Exception:
        print("[STOP] Check development-only settings, disabled demo flags and original .env for existing keystores.")
        return 2
    ready = exists
    if not exists:
        print("[TODO] Would create .env with independent secrets and demo features disabled")
    elif (any(len(env.get(k, "")) < 32 for k in SECRETS) or len({env.get(k) for k in SECRETS}) != 3
          or not any(env.get(k) for k in MODES[:2])):
        print("[TODO] Check development mode and distinct KMS, MFA and backup secrets. Existing settings preserved.")
        ready = False
    missing = []
    for line in (BACKEND / "requirements.txt").read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        name, version = line.strip().split("==")
        try:
            if metadata.version(name) == version:
                continue
        except metadata.PackageNotFoundError:
            pass
        missing.append(name)
    if missing:
        print("[TODO] Install pinned packages from backend/requirements.txt: " + ", ".join(missing))
        ready = False
    else:
        print("[OK] Pinned Python packages")
    for name in ("node", "ganache"):
        if name == "ganache" and args.skip_ganache:
            continue
        if not shutil.which(name):
            print(f"[TODO] Install {name} and add it to PATH")
            ready = False
        else:
            print(f"[OK] {name} on PATH")

    db = chain = False
    if args.skip_mysql:
        print("[SKIP] MySQL")
    else:
        try:
            db = mysql(env, write)
        except Exception:
            print("[TODO] Check local MySQL, credentials, schema and database grants")
        ready &= db
    try:
        chain = registry(env, args.skip_ganache)
        ready &= chain or args.skip_ganache
    except Exception:
        print("[TODO] Check ABI, start loopback Ganache and deploy the 27-function registry on the intended chain")
        ready = False
    if not missing:
        with tempfile.TemporaryDirectory(prefix="shc-dev-") as directory:
            tmp = Path(directory)
            workspace(tmp)
            sys.path[:0] = [str(tmp / "backend"), str(tmp / "fl_core")]
            try:
                ready &= credentials(tmp, write)
            except Exception:
                print("[TODO] Check TLS and CKKS files. Restore incomplete sets from backup. No replacements allowed.")
                ready = False
            if db and chain and not args.dry_run:
                try:
                    ready &= audit(tmp, env)
                except Exception:
                    print("[TODO] Identity inspection failed. Check registry snapshot and CLI dependencies.")
                    ready = False
            else:
                print("[SKIP] Hospital dry-run and identity verify require both services and check/setup mode")
    print("[OK] Requested development checks complete" if ready else "[NEXT] Resolve the checklist and run --check-only")
    return 0 if ready or (args.dry_run and not missing) else 1


if __name__ == "__main__":
    logging.disable(logging.CRITICAL)
    sys.dont_write_bytecode = True
    if os.name == "posix":
        os.umask(0o077)
    raise SystemExit(main())
