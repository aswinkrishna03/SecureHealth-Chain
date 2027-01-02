"""
SecureHealth Chain - AES-256-GCM Encrypted Hospital Database Backup & Restore
Creates tamper-evident encrypted backups (.shbak) using SQLite's online backup API
(safe during active WAL writes) and authenticated AES-256-GCM encryption.

Key source:
  - Pass explicit `key_secret` argument, OR set `BACKUP_ENCRYPTION_KEY` in environment.
  - Never falls back to a hardcoded production secret.
"""

import hashlib
import os
import secrets
import sqlite3
import tempfile
from pathlib import Path
from typing import Dict, Optional

from Crypto.Cipher import AES

BACKUP_MAGIC = b"SHBAK1"  # 6-byte magic + 12-byte nonce + 16-byte GCM tag + ciphertext


def _derive_key(key_secret: Optional[str] = None) -> bytes:
    raw = (key_secret if key_secret is not None else os.environ.get("BACKUP_ENCRYPTION_KEY", "")).strip()
    if len(raw) < 16:
        raise ValueError("BACKUP_ENCRYPTION_KEY must be set and at least 16 characters long.")
    return hashlib.sha256(f"sh-backup-v1:{raw}".encode("utf-8")).digest()


def create_encrypted_backup(sqlite_db_path: str, output_path: str, key_secret: Optional[str] = None) -> Dict[str, object]:
    if not os.path.isfile(sqlite_db_path):
        raise FileNotFoundError(f"Database file not found: {sqlite_db_path}")
    key = _derive_key(key_secret)

    # Consistent online snapshot via SQLite backup API (WAL-safe)
    fd, tmp_snap = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    try:
        src = sqlite3.connect(Path(sqlite_db_path).resolve().as_uri() + "?mode=ro", uri=True)
        dst = sqlite3.connect(tmp_snap)
        try:
            src.backup(dst)
        finally:
            dst.close()
            src.close()
        with open(tmp_snap, "rb") as f:
            plaintext = f.read()
    finally:
        if os.path.exists(tmp_snap):
            os.unlink(tmp_snap)

    nonce = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    blob = BACKUP_MAGIC + nonce + tag + ciphertext

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    with open(output_path, "wb") as f:
        f.write(blob)

    return {
        "backup_file": output_path,
        "plaintext_bytes": len(plaintext),
        "encrypted_bytes": len(blob),
        "backup_sha256": "0x" + hashlib.sha256(blob).hexdigest(),
        "cipher": "AES-256-GCM",
    }


def restore_encrypted_backup(backup_path: str, restore_db_path: str, key_secret: Optional[str] = None) -> Dict[str, object]:
    if not os.path.isfile(backup_path):
        raise FileNotFoundError(f"Backup file not found: {backup_path}")
    key = _derive_key(key_secret)
    with open(backup_path, "rb") as f:
        blob = f.read()
    if len(blob) < len(BACKUP_MAGIC) + 28 or not blob.startswith(BACKUP_MAGIC):
        raise ValueError("Invalid or corrupt backup file format.")

    offset = len(BACKUP_MAGIC)
    nonce = blob[offset:offset + 12]
    tag = blob[offset + 12:offset + 28]
    ciphertext = blob[offset + 28:]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt_and_verify(ciphertext, tag)  # Raises ValueError on wrong key or tamper

    if not plaintext.startswith(b"SQLite format 3\x00"):
        raise ValueError("Decrypted payload is not a valid SQLite database.")

    os.makedirs(os.path.dirname(os.path.abspath(restore_db_path)), exist_ok=True)
    with open(restore_db_path, "wb") as f:
        f.write(plaintext)

    return {
        "restored_file": restore_db_path,
        "restored_bytes": len(plaintext),
        "verified_integrity": True,
    }
