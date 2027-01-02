"""
SecureHealth Chain - Controlled KEK Re-Wrapping Rotation Tool

Safely migrates all wrapped hospital DEKs in `backend/data/keystore/*.json`
from an old `KMS_MASTER_KEK` to a new `KMS_MASTER_KEK` WITHOUT ever losing
access to historical EHR records or encrypted reports:

- Defaults to `--dry-run` (read-only verification of every wrapped DEK).
- In `--apply` mode, unwraps every DEK with the old KEK, re-wraps with the new
  KEK, verifies every re-wrapped DEK round-trips identically, writes a
  timestamped backup copy first, and atomically replaces each keystore file.
- Never prints plaintext DEKs or KEKs.

Usage:
    OLD_KMS_MASTER_KEK=... NEW_KMS_MASTER_KEK=... python scripts/rotate_kek.py --dry-run
    OLD_KMS_MASTER_KEK=... NEW_KMS_MASTER_KEK=... python scripts/rotate_kek.py --apply
"""

import argparse
import datetime
import json
import os
import shutil
import sys
from typing import Dict, List

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if os.path.join(ROOT, "backend") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "backend"))

from services.key_manager import EnvKEKProvider, KEYSTORE_DIR


def rotate_keystore_kek(
    keystore_dir: str,
    old_kek_secret: str,
    new_kek_secret: str,
    apply: bool = False,
) -> Dict[str, object]:
    if not old_kek_secret or not new_kek_secret:
        raise ValueError("Both OLD_KMS_MASTER_KEK and NEW_KMS_MASTER_KEK are required.")
    if len(new_kek_secret.strip()) < 32:
        raise ValueError("NEW_KMS_MASTER_KEK must be at least 32 characters.")
    if old_kek_secret.strip() == new_kek_secret.strip():
        raise ValueError("OLD and NEW KEK must differ.")

    old_provider = EnvKEKProvider(master_kek_secret=old_kek_secret, keystore_dir=keystore_dir)
    new_provider = EnvKEKProvider(master_kek_secret=new_kek_secret, keystore_dir=keystore_dir)

    files = sorted(
        f for f in os.listdir(keystore_dir)
        if f.endswith(".json") and not f.startswith(".")
    )
    verified_hospitals: List[str] = []
    rewrapped_count = 0
    prepared: Dict[str, Dict[str, object]] = {}

    for fname in files:
        fpath = os.path.join(keystore_dir, fname)
        with open(fpath, "r", encoding="utf-8") as f:
            raw_doc = json.load(f)
        is_list_format = isinstance(raw_doc, list)
        if is_list_format:
            hid = fname[:-10] if fname.endswith("_keys.json") else fname[:-5]
            keys = raw_doc
        else:
            hid = str(raw_doc.get("hospital_id") or fname[:-5])
            keys = raw_doc.get("keys") or []
        new_keys = []
        for entry in keys:
            dek = old_provider.unwrap_dek(hid, entry["wrapped_dek"])
            re_wrapped = new_provider.wrap_dek(hid, dek)
            check = new_provider.unwrap_dek(hid, re_wrapped)
            if check != dek:
                raise RuntimeError(f"Round-trip verification failed for {hid}/{entry.get('key_id')}.")
            new_entry = dict(entry)
            new_entry["wrapped_dek"] = re_wrapped
            new_keys.append(new_entry)
            rewrapped_count += 1
        if is_list_format:
            updated_doc = new_keys
        else:
            updated_doc = dict(raw_doc)
            updated_doc["keys"] = new_keys
            updated_doc["kek_rotated_at"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        prepared[fpath] = updated_doc
        verified_hospitals.append(hid)

    backup_dir = None
    if apply and prepared:
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_dir = os.path.join(keystore_dir, f".backup_kek_{ts}")
        os.makedirs(backup_dir, exist_ok=True)
        for fpath, updated_doc in prepared.items():
            shutil.copy2(fpath, os.path.join(backup_dir, os.path.basename(fpath)))
            tmp_path = fpath + ".rot.tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(updated_doc, f, indent=2)
            os.replace(tmp_path, fpath)

    return {
        "mode": "apply" if apply else "dry-run",
        "hospitals_verified": verified_hospitals,
        "keys_processed": rewrapped_count,
        "backup_dir": backup_dir,
        "note": "Update KMS_MASTER_KEK in your secret manager/env AFTER apply completes." if apply else "No files modified.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Safely re-wrap hospital DEKs under a new KEK.")
    parser.add_argument("--keystore-dir", default=KEYSTORE_DIR)
    parser.add_argument("--apply", action="store_true", help="Write re-wrapped files after backing up originals.")
    args = parser.parse_args()
    old_k = os.getenv("OLD_KMS_MASTER_KEK", "")
    new_k = os.getenv("NEW_KMS_MASTER_KEK", "")
    res = rotate_keystore_kek(args.keystore_dir, old_k, new_k, apply=args.apply)
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
