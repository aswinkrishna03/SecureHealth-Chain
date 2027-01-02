"""Offline, authenticated site snapshots. Restore only into an empty, quarantined target."""
import argparse
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import sqlite3
import tempfile
import zipfile

from Crypto.Cipher import AES
import pymysql

from services.clinical_journal import verify_events
from services.crypto_service import calculate_ehr_hash
from services.site_scope import DATA, SCHEMA, Site

ROOT = DATA.parents[1]
MAGIC = b"SHCSITE2"
CHUNK = 1024 * 1024
TABLES = ("hospitals", "users", "site_doctors", "site_invitations", "ehr_records",
          "edge_model_updates", "fl_rounds", "audit_logs")
EPHEMERAL = {"user_sessions", "password_reset_tokens", "mfa_challenges"}
SAFE_DIRS = ("backend/data", "backend/static/qrcodes", "fl_core/models", "fl_core/pending_artifacts")
ARTIFACTS = ("blockchain/build/deployed_contract.json", "fl_core/global_disease_model.json",
             "fl_core/diabetes_disease_model.json")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def credentials():
    keys = [os.getenv(name, "").strip() for name in
            ("BACKUP_ENCRYPTION_KEY", "KMS_MASTER_KEK", "MFA_ENCRYPTION_KEY")]
    require(len(set(keys)) == 3 and all(len(k) >= 32 for k in keys), "Missing or reused keys.")
    return hashlib.sha256(b"shc-site-v2\0" + keys[0].encode()).digest()


def connect(database):
    require(os.environ["MYSQL_USER"].lower() != "root" and os.environ["MYSQL_PASSWORD"], "Dedicated user required.")
    return pymysql.connect(host=os.environ["MYSQL_HOST"], port=int(os.getenv("MYSQL_PORT", "3306")),
                           user=os.environ["MYSQL_USER"], password=os.environ["MYSQL_PASSWORD"],
                           database=database, charset="utf8mb4", connect_timeout=5, autocommit=False)


def sql_export(site, root):
    folder = root / "accounts"
    folder.mkdir()
    counts = {}
    with closing(connect(os.environ["MYSQL_DATABASE"])) as db, db.cursor() as cur:
        site.check_mysql(db)
        db.rollback()
        cur.execute("SET SESSION time_zone='+00:00'")
        cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        cur.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY")
        cur.execute("SHOW TABLES")
        require({r[0] for r in cur.fetchall()} == set(TABLES) | EPHEMERAL | {"shc_site_binding"},
                "Unrecognized schema. Reconcile before backup.")
        for table in TABLES:
            with db.cursor(pymysql.cursors.SSCursor) as reader, (folder / (table + ".jsonl")).open("x", encoding="utf8") as out:
                reader.execute("SELECT * FROM " + table)
                columns = [col[0] for col in reader.description]
                print(json.dumps(columns), file=out)
                count = 0
                for row in reader:
                    item = dict(zip(columns, row))
                    if table in ("users", "hospitals"):
                        site.require(item["hospital_id"])
                    if table == "users":
                        item["mfa_recovery_hashes"] = None
                    if table == "site_invitations":
                        item["token_digest"] = None
                    print(json.dumps(list(item.values()), default=str, allow_nan=False), file=out)
                    count += 1
                counts[table] = count
        db.rollback()
    return counts


def file_digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def snapshot_file(source, dest):
    dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if source.suffix == ".db":
        with closing(sqlite3.connect(source.resolve().as_uri()+"?mode=ro", uri=True)) as src, \
                closing(sqlite3.connect(dest)) as dst:
            src.backup(dst)
            dst.execute("PRAGMA journal_mode=DELETE")
    else:
        shutil.copyfile(source, dest)


def stage(site, root):
    data = root / "backend/data"
    with site.runtime_lock(exclusive=True):
        counts = sql_export(site, root)
        for directory in SAFE_DIRS:
            folder = ROOT / directory
            require(not folder.is_symlink(), "Unexpected volume link.")
            for source in folder.rglob("*"):
                require(not source.is_symlink(), "Unexpected link.")
                if source.is_dir() or source.name.endswith(("-wal", "-shm", "-journal")) or source.name == ".runtime-lock":
                    continue
                require(source.is_file() and source.suffix.lower() not in {".pem", ".key", ".pfx"}
                        and source.name not in (".env", ".dev_master_kek", "hospital_eth_keys.json"),
                        "Private key or unexpected file inside snapshot volume.")
                snapshot_file(source, root / source.relative_to(ROOT))
        for name in ARTIFACTS:
            path = ROOT / name
            if path.is_file():
                require(not path.is_symlink(), "Unexpected artifact link.")
                snapshot_file(path, root / name)
    site.preflight(data)
    files = {p.relative_to(root).as_posix(): file_digest(p) for p in root.rglob("*") if p.is_file()}
    meta = {"site": site.hospital, "store": site.store, "database": os.environ["MYSQL_DATABASE"],
            "created": datetime.now(timezone.utc).isoformat(), "files": files, "counts": counts,
            "mfa_check": hmac.digest(os.environ["MFA_ENCRYPTION_KEY"].encode(), site.store.encode(), "sha256").hex()}
    (root / "manifest.json").write_text(json.dumps(meta, sort_keys=True), encoding="utf8")


def validate(site, root):
    from services.key_manager import HospitalKeyManager
    data = root / "backend/data"
    meta = json.loads((root / "manifest.json").read_text(encoding="utf8"))
    require((meta["site"], meta["store"]) == (site.hospital, site.store), "Site mismatch.")
    require(hmac.compare_digest(meta["mfa_check"], hmac.digest(os.environ["MFA_ENCRYPTION_KEY"].encode(),
                                                              site.store.encode(), "sha256").hex()), "MFA key mismatch.")
    actual = {p.relative_to(root).as_posix(): file_digest(p) for p in root.rglob("*")
              if p.is_file() and p != root / "manifest.json"}
    require(actual == meta["files"], "Manifest mismatch.")
    site.preflight(data)
    for path in data.rglob("*.db"):
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "SQLite integrity check failed.")
            require(not db.execute("PRAGMA foreign_key_check").fetchone(), "Broken foreign keys.")
    hid = site.hospital
    km = HospitalKeyManager(keystore_dir=str(data / "keystore"))
    km.get_active_dek(hid)
    for key in km.list_key_metadata(hid):
        km.get_dek_by_id(hid, key["key_id"])
    with closing(site.open_sqlite(site.files(data)[0][0], "clinical")) as db:
        db.row_factory = sqlite3.Row
        require(verify_events(db), "Clinical audit chain failed.")
        count = 0
        for row in db.execute("SELECT * FROM ehr_records"):
            site.require(row["hospital_id"])
            versions = db.execute("SELECT * FROM ehr_versions WHERE record_uuid=? ORDER BY version",
                                  (row["record_uuid"],)).fetchall()
            require(len(versions) == row["version"] and versions[-1]["record_hash"] == row["record_hash"],
                    "Incomplete version history.")
            for i, version in enumerate(versions, 1):
                require(i == version["version"], "Missing clinical version.")
            for v in [*versions, row]:
                diagnosis = km.decrypt_field(hid, v["diagnosis"], "diagnosis")
                metrics = json.loads(km.decrypt_field(hid, v["clinical_metrics_json"], "clinical_metrics"))
                require(calculate_ehr_hash(row["patient_id"], row["hospital_name"], diagnosis, metrics)
                        == v["record_hash"], "Clinical content mismatch.")
            count += 1
        require(not db.execute("""SELECT 1 FROM clinical_writes w LEFT JOIN ehr_versions v
                                  ON w.record_uuid=v.record_uuid AND w.version=v.version
                                  WHERE w.operation<>'report' AND (v.id IS NULL OR w.record_hash<>v.record_hash OR w.hospital_id<>?
                                  OR (w.state='confirmed' AND (w.tx IS NULL OR w.tx IS NOT v.blockchain_tx_hash)))""",
                               (hid,)).fetchone(), "Journal mismatch.")
        require(not db.execute("""SELECT 1 FROM clinical_writes w LEFT JOIN patient_reports r
                                  ON w.record_uuid=r.report_uuid WHERE w.operation='report' AND w.state<>'deleted'
                                  AND (r.report_uuid IS NULL OR r.file_hash<>w.record_hash OR w.hospital_id<>?
                                  OR (w.state='confirmed' AND (w.tx IS NULL OR w.tx IS NOT r.blockchain_tx_hash)))""",
                               (hid,)).fetchone(), "Report journal mismatch.")
        reports = 0
        for row in db.execute("SELECT * FROM patient_reports"):
            site.require(row["hospital_id"])
            name = row["stored_filename"]
            require(name == Path(name).name, "Invalid report path.")
            content = (data / "hospitals" / (hid + "_uploads") / name).read_bytes()
            clear = km.decrypt_envelope(hid, content, aad=("report:" + row["report_uuid"]).encode())
            require("0x"+hashlib.sha256(clear).hexdigest() == row["file_hash"], "Report validation failed.")
            reports += 1
    print(f"Validated {count} clinical records and {reports} encrypted reports.")
    return meta


def encrypt(root, archive, key):
    archive.parent.mkdir(parents=True, exist_ok=True)
    require(not archive.exists(), "Archive destination exists.")
    with tempfile.TemporaryFile(dir=root.parent) as staged:
        with zipfile.ZipFile(staged, "w", compression=zipfile.ZIP_STORED) as z:
            for p in root.rglob("*"):
                if p.is_file():
                    z.write(p, p.relative_to(root).as_posix())
        staged.seek(0)
        nonce = secrets.token_bytes(12)
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        cipher.update(MAGIC)
        with tempfile.NamedTemporaryFile(dir=archive.parent, delete=False) as out:
            tmp = Path(out.name)
            try:
                out.write(MAGIC + nonce)
                while block := staged.read(CHUNK):
                    out.write(cipher.encrypt(block))
                out.write(cipher.digest())
                out.flush()
                os.fsync(out.fileno())
                out.close()
                os.link(tmp, archive)  # atomic publication, no overwrite
            finally:
                out.close()
                tmp.unlink(missing_ok=True)


def decrypt(archive, root, key):
    with archive.open("rb") as source, tempfile.TemporaryFile(dir=root.parent) as staged:
        require(source.read(len(MAGIC)) == MAGIC, "Incorrect archive type.")
        cipher = AES.new(key, AES.MODE_GCM, nonce=source.read(12))
        cipher.update(MAGIC)
        remaining = os.fstat(source.fileno()).st_size - source.tell() - 16
        require(remaining > 0, "Incomplete archive.")
        while remaining:
            block = source.read(min(CHUNK, remaining))
            require(block, "Truncated archive.")
            staged.write(cipher.decrypt(block))
            remaining -= len(block)
        cipher.verify(source.read(16))
        staged.seek(0)
        with zipfile.ZipFile(staged) as z:
            for item in z.infolist():
                name = PurePosixPath(item.filename)
                require(not name.is_absolute() and ".." not in name.parts and ":" not in item.filename
                        and "\\" not in item.filename and item.compress_type == zipfile.ZIP_STORED,
                        "Unexpected archive entry.")
                dst = root.joinpath(*name.parts)
                require(dst.resolve().is_relative_to(root.resolve()), "Invalid archive entry.")
                dst.parent.mkdir(parents=True, exist_ok=True)
                with z.open(item) as src, dst.open("xb") as out:
                    shutil.copyfileobj(src, out, CHUNK)


def restore(site, root, meta, destination, database):
    require(destination and database and re.fullmatch(r"[a-zA-Z0-9_]{1,64}", database), "Specify an empty recovery schema.")
    require(database.casefold() != meta["database"].casefold() and not destination.exists(), "Use fresh targets.")
    with closing(connect(database)) as db, db.cursor() as cur:
        cur.execute("SHOW TABLES")
        require(not cur.fetchall(), "Recovery schema must be empty.")
        destination.mkdir(mode=0o700, parents=True, exist_ok=False)
        target = destination / "backend/data"
        target.mkdir(parents=True)
        (target / ".restore-pending").write_text("Review identities, revocations, consent and ledger before activation.\n")
        cur.execute(SCHEMA + " ENGINE=InnoDB")
        cur.execute("INSERT INTO shc_site_binding VALUES(1,%s,%s,'accounts')", (site.hospital, site.store))
        db.commit()
    # Recreate schema from the current application. Never execute SQL from an archive.
    os.environ.update(MYSQL_DATABASE=database, BOOTSTRAP_ADMIN_EMAIL="", BOOTSTRAP_ADMIN_PASSWORD="",
                      ENABLE_DEMO_SEED="0", DISABLE_DEMO_SEED="1")
    from services.db_service import db_service
    require(db_service.database == database and db_service.is_connected, "Recovery schema unavailable.")
    with closing(connect(database)) as db, db.cursor() as cur:
        site.check_mysql(db)
        db.rollback()
        cur.execute("SET SESSION time_zone='+00:00'")
        cur.execute("START TRANSACTION")
        for table in TABLES:
            cur.execute("SHOW COLUMNS FROM " + table)
            names = [col[0] for col in cur.fetchall()]
            with (root / "accounts" / (table + ".jsonl")).open(encoding="utf8") as rows:
                header = json.loads(next(rows))
                require(set(header) == set(names) and len(header) == len(names), "Incompatible database schema.")
                fields = ",".join(chr(96) + name + chr(96) for name in header)
                sql = f"INSERT INTO {table} ({fields}) VALUES (" + ",".join(["%s"] * len(header)) + ")"
                count = 0
                for line in rows:
                    cur.execute(sql, tuple(json.loads(line)))
                    count += 1
                require(count == meta["counts"][table], "Unexpected table count.")
        for name in (*SAFE_DIRS, *ARTIFACTS):
            src, dst = root / name, destination / name
            if src.is_dir():
                shutil.copytree(src, dst, dirs_exist_ok=True)
            elif src.is_file():
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
        for name, checksum in meta["files"].items():
            if not name.startswith("accounts/"):
                require(file_digest(destination / name) == checksum, "Restored component mismatch.")
        cur.execute("UPDATE shc_site_binding SET component='recovery_hold' WHERE id=1")
        db.commit()
    print("Restored to quarantine. Access remains blocked pending independent review.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["backup", "verify", "restore"])
    parser.add_argument("archive", type=Path)
    parser.add_argument("--into", type=Path)
    parser.add_argument("--schema")
    args = parser.parse_args()
    key = credentials()
    site = Site.from_env(os.environ)
    require(site.hospital, "Only bound sites support complete backups.")
    with tempfile.TemporaryDirectory(prefix="shc-recovery-") as tmp:
        root = Path(tmp) / "image"
        root.mkdir(mode=0o700)
        if args.action == "backup":
            require(not args.archive.resolve().is_relative_to(DATA.resolve()), "Use a separate backup location.")
            stage(site, root)
            validate(site, root)
            encrypt(root, args.archive, key)
            print("Encrypted snapshot complete.")
        else:
            decrypt(args.archive, root, key)
            meta = validate(site, root)
            if args.action == "restore":
                restore(site, root, meta, args.into, args.schema)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # Never print raw SQL exceptions, key material or clinical values to the terminal.
        import traceback
        frame = traceback.extract_tb(exc.__traceback__)[-1]
        raise SystemExit(f"Recovery stopped ({type(exc).__name__}, {Path(frame.filename).name} line {frame.lineno}). "
                         "Keep any partial staging targets isolated.") from None
