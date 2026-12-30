"""
SecureHealth Chain - Non-Destructive SQLCipher Migration Utility
Safely migrates a hospital SQLite database into a SQLCipher-encrypted database.

SAFETY GUARANTEES:
- NEVER deletes or overwrites the original database automatically.
- Defaults to `--dry-run`. Requires explicit `--approve-migration` flag to write.
- Creates a verified AES-256-GCM `.shbak` backup BEFORE migrating.
- Verifies exact table row-count parity and PRAGMA integrity_check on the encrypted output.
- Requires `sqlcipher3-binary` (recommended inside Linux Docker hospital containers).

Usage:
    python backend/scripts/migrate_hospital_db_sqlcipher.py --hospital-id HOSP-METRO-01 --dry-run
    python backend/scripts/migrate_hospital_db_sqlcipher.py --hospital-id HOSP-METRO-01 --approve-migration
"""

import argparse
import os
import sqlite3
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "backend"))

from services.backup_service import create_encrypted_backup
from services.key_manager import hospital_key_manager


def table_counts(conn):
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';").fetchall()]
    return {t: conn.execute(f'SELECT COUNT(*) FROM "{t}";').fetchone()[0] for t in sorted(tables)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--hospital-id", required=True)
    parser.add_argument("--db-path", default="")
    parser.add_argument("--out-path", default="")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--approve-migration", action="store_true")
    args = parser.parse_args()

    src_path = args.db_path or os.path.join(ROOT, "backend", "data", "hospitals", f"{args.hospital_id}.db")
    dst_path = args.out_path or os.path.join(ROOT, "backend", "data", "hospitals", f"{args.hospital_id}.sqlcipher.db")
    if not os.path.isfile(src_path):
        print(f"[ERROR] Source DB not found: {src_path}", file=sys.stderr)
        sys.exit(1)

    src_conn = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True)
    counts = table_counts(src_conn)
    src_conn.close()
    print(f"[*] Source DB: {src_path} | Tables: {counts}")

    if args.dry_run or not args.approve_migration:
        print("[DRY-RUN] No files written. Re-run with --approve-migration (and BACKUP_ENCRYPTION_KEY set) to execute.")
        return

    try:
        from sqlcipher3 import dbapi2 as sqlcipher
    except ImportError:
        print("[BLOCKER] sqlcipher3 is not installed in this Python environment. Install `sqlcipher3-binary` (Linux/Docker recommended).", file=sys.stderr)
        sys.exit(2)

    bak_path = os.path.join(ROOT, "backend", "data", "backups", f"{args.hospital_id}_pre_sqlcipher.shbak")
    bak_info = create_encrypted_backup(src_path, bak_path)
    print(f"[OK] Pre-migration encrypted backup created: {bak_info['backup_file']} ({bak_info['encrypted_bytes']}B)")

    key_id, dek = hospital_key_manager.get_active_dek(args.hospital_id)
    key_hex = dek.hex()
    print(f"[*] Encrypting into {dst_path} using hospital DEK {key_id}...")

    if os.path.exists(dst_path):
        print(f"[ERROR] Target {dst_path} already exists; refusing to overwrite.", file=sys.stderr)
        sys.exit(3)

    src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True)
    dst = sqlcipher.connect(dst_path)
    try:
        dst.execute(f"PRAGMA key = \"x'{key_hex}'\";")
        dst.execute("PRAGMA cipher_page_size = 4096;")
        for line in src.iterdump():
            if line not in ("BEGIN TRANSACTION;", "COMMIT;"):
                dst.execute(line)
        dst.commit()
        ic = dst.execute("PRAGMA integrity_check;").fetchone()[0]
        dst_counts = table_counts(dst)
    finally:
        dst.close()
        src.close()

    if ic != "ok" or dst_counts != counts:
        print(f"[ERROR] Verification failed (integrity={ic}, counts={dst_counts} != {counts})", file=sys.stderr)
        sys.exit(4)

    print(f"[SUCCESS] Verified SQLCipher DB created at {dst_path} (integrity=ok, exact row-count parity).")
    print("[ROLLBACK] Original plaintext DB was NOT deleted. Verify application behavior before replacing.")


if __name__ == "__main__":
    main()
