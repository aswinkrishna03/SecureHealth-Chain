"""
SecureHealth Chain - Encrypted Multi-Service Disaster-Recovery Restore Drill

Takes a NON-DESTRUCTIVE online snapshot of every local SQLite store (hospital
DBs, identity_registry.db, model_lifecycle.db, fl_jobs.db), optional global
model artifact, and optional read-only MySQL schema/count probe; packs them
into an AES-256-GCM encrypted archive with a SHA-256 manifest; restores into an
isolated temporary directory; runs `PRAGMA integrity_check;` and row-count
parity checks on every restored DB; and reports measured recovery time (RTO).

Does NOT modify any live database, key, or file!
"""

import argparse
import base64
import hashlib
import io
import json
import os
import secrets
import shutil
import sqlite3
import tarfile
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Dict, List, Optional

from Crypto.Cipher import AES

ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = ROOT / "backend" / "data"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sqlite_row_counts(db_path: Path) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        integrity = conn.execute("PRAGMA integrity_check;").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError(f"SQLite integrity check failed for {db_path.name}: {integrity}")
        tables = [
            r[0]
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;"
            ).fetchall()
        ]
        for t in tables:
            counts[t] = int(conn.execute(f'SELECT COUNT(*) FROM "{t}";').fetchone()[0])
    return counts


def _encrypt_blob(plaintext: bytes, key_bytes: bytes) -> bytes:
    nonce = secrets.token_bytes(12)
    cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return b"SHDR1" + nonce + tag + ct


def _decrypt_blob(blob: bytes, key_bytes: bytes) -> bytes:
    if not blob.startswith(b"SHDR1") or len(blob) < 33:
        raise ValueError("Invalid DR archive magic/header.")
    nonce, tag, ct = blob[5:17], blob[17:33], blob[33:]
    cipher = AES.new(key_bytes, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)


def _derive_drill_key(env_key: Optional[str]) -> tuple:
    raw = (env_key if env_key is not None else os.getenv("BACKUP_ENCRYPTION_KEY", "")).strip()
    if len(raw) >= 32:
        return hashlib.sha256(raw.encode("utf-8")).digest(), "BACKUP_ENCRYPTION_KEY"
    return secrets.token_bytes(32), "ephemeral-drill-key"


def _optional_mysql_dump(dest_file: Path) -> dict:
    """Runs read-only `mysqldump` when requested; passes password via MYSQL_PWD (never CLI args)."""
    dump_bin = shutil.which("mysqldump")
    if not dump_bin and os.name == "nt":
        for candidate in (
            r"C:\xampp\mysql\bin\mysqldump.exe",
            r"C:\Program Files\MySQL\MySQL Server 8.4\bin\mysqldump.exe",
            r"C:\Program Files\MySQL\MySQL Server 8.0\bin\mysqldump.exe",
        ):
            if os.path.isfile(candidate):
                dump_bin = candidate
                break
    if not dump_bin:
        return {"included": False, "reason": "mysqldump not found on PATH or standard install dirs"}
    host = os.getenv("MYSQL_HOST", "127.0.0.1")
    port = os.getenv("MYSQL_PORT", "3306")
    user = os.getenv("MYSQL_USER", "root")
    db_name = os.getenv("MYSQL_DATABASE", "securehealth_db")
    password = os.getenv("MYSQL_PASSWORD", "")
    env = dict(os.environ)
    if password:
        env["MYSQL_PWD"] = password
    import subprocess
    proc = subprocess.run(
        [
            dump_bin, f"--host={host}", f"--port={port}", f"--user={user}",
            "--single-transaction", "--skip-lock-tables", "--no-tablespaces", db_name,
        ],
        env=env,
        capture_output=True,
        timeout=60,
    )
    if proc.returncode != 0:
        err = (proc.stderr or b"").decode("utf-8", errors="ignore").strip()[:200]
        return {"included": False, "reason": f"mysqldump failed: {err or proc.returncode}"}
    dest_file.parent.mkdir(parents=True, exist_ok=True)
    dest_file.write_bytes(proc.stdout)
    return {"included": True, "database": db_name, "bytes": len(proc.stdout)}


def run_dr_drill(data_dir: Path = DATA_DIR, global_model_path: Optional[Path] = None, keep_archive: Optional[Path] = None, include_mysql: bool = False) -> dict:
    t0 = time.perf_counter()
    key_bytes, key_source = _derive_drill_key(None)

    sqlite_files: List[Path] = []
    if data_dir.is_dir():
        sqlite_files = sorted(p for p in data_dir.rglob("*.db") if p.is_file())
    model_path = global_model_path or (ROOT / "fl_core" / "global_disease_model.json")

    with tempfile.TemporaryDirectory(prefix="shc-dr-") as tmp:
        tmp_path = Path(tmp)
        stage_dir = tmp_path / "stage"
        restore_dir = tmp_path / "restore"
        stage_dir.mkdir()
        restore_dir.mkdir()

        manifest: Dict[str, dict] = {}
        source_counts: Dict[str, Dict[str, int]] = {}

        # 1. Online consistent SQLite backups
        for db in sqlite_files:
            rel = db.relative_to(data_dir).as_posix()
            dest = stage_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)) as src, \
                    closing(sqlite3.connect(dest)) as dst:
                src.backup(dst)
            source_counts[rel] = _sqlite_row_counts(dest)
            raw = dest.read_bytes()
            manifest[rel] = {"sha256": _sha256_bytes(raw), "bytes": len(raw), "kind": "sqlite"}

        # 2. Global model artifact (if present)
        if model_path and model_path.is_file():
            raw = model_path.read_bytes()
            rel = "models/" + model_path.name
            dest = stage_dir / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
            manifest[rel] = {"sha256": _sha256_bytes(raw), "bytes": len(raw), "kind": "model"}

        # 2b. Optional MySQL logical dump (read-only consistent snapshot)
        mysql_status = {"included": False, "reason": "not requested (--include-mysql omitted)"}
        if include_mysql:
            dump_rel = "mysql/dump.sql"
            mysql_status = _optional_mysql_dump(stage_dir / dump_rel)
            if mysql_status.get("included"):
                raw = (stage_dir / dump_rel).read_bytes()
                manifest[dump_rel] = {"sha256": _sha256_bytes(raw), "bytes": len(raw), "kind": "mysql_dump"}

        manifest_bytes = json.dumps(manifest, sort_keys=True, indent=2).encode("utf-8")
        (stage_dir / "manifest.json").write_bytes(manifest_bytes)

        # 3. Tar + AES-256-GCM encrypt
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
            tf.add(stage_dir, arcname=".")
        enc_blob = _encrypt_blob(tar_buf.getvalue(), key_bytes)
        if keep_archive:
            keep_archive.parent.mkdir(parents=True, exist_ok=True)
            keep_archive.write_bytes(enc_blob)
        backup_done = time.perf_counter()

        # 4. Decrypt + Restore into isolated temp dir
        dec_tar = _decrypt_blob(enc_blob, key_bytes)
        with tarfile.open(fileobj=io.BytesIO(dec_tar), mode="r:gz") as tf:
            for member in tf.getmembers():
                member_path = (restore_dir / member.name).resolve()
                if not str(member_path).startswith(str(restore_dir.resolve())):
                    raise RuntimeError(f"Unsafe tar member blocked: {member.name}")
            tf.extractall(restore_dir)

        restored_manifest = json.loads((restore_dir / "manifest.json").read_text(encoding="utf-8"))
        mismatches = []
        verified_dbs = 0
        total_rows_verified = 0
        for rel, meta in restored_manifest.items():
            rf = restore_dir / rel
            if not rf.is_file():
                mismatches.append(f"Missing restored file: {rel}")
                continue
            digest = _sha256_bytes(rf.read_bytes())
            if digest != meta["sha256"]:
                mismatches.append(f"SHA-256 mismatch: {rel}")
                continue
            if meta["kind"] == "sqlite":
                rc = _sqlite_row_counts(rf)
                if rc != source_counts.get(rel):
                    mismatches.append(f"Row-count mismatch: {rel}")
                    continue
                verified_dbs += 1
                total_rows_verified += sum(rc.values())

        restore_done = time.perf_counter()
        return {
            "success": len(mismatches) == 0,
            "key_source": key_source,
            "encrypted_archive_bytes": len(enc_blob),
            "files_archived": len(restored_manifest),
            "sqlite_dbs_verified": verified_dbs,
            "total_rows_verified": total_rows_verified,
            "backup_ms": round((backup_done - t0) * 1000.0, 2),
            "restore_and_verify_rto_ms": round((restore_done - backup_done) * 1000.0, 2),
            "mysql_dump": mysql_status,
            "mismatches": mismatches,
            "note": "MySQL logical dump and off-site KMS key custody must also be exercised in cloud staging.",
        }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    parser.add_argument("--keep-archive", type=Path, default=None)
    parser.add_argument("--include-mysql", action="store_true", help="Include read-only mysqldump if available on PATH.")
    args = parser.parse_args()
    report = run_dr_drill(data_dir=args.data_dir, keep_archive=args.keep_archive, include_mysql=args.include_mysql)
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["success"] else 1)


if __name__ == "__main__":
    main()
