"""
SecureHealth Chain - External Append-Only Audit Checkpoint CLI

Exports or verifies `clinical_events` hash-chain checkpoints outside SQLite so
operators can detect audit truncation, rollback, or rewritten history even if a
hospital database file is replaced or edited offline.

Usage:
    python scripts/checkpoint_audit.py export HOSP-METRO-01 --out checkpoint.json
    python scripts/checkpoint_audit.py verify HOSP-METRO-01 --file checkpoint.json

Optional signing key env var: `SHC_AUDIT_CHECKPOINT_KEY` (never printed or logged).
"""

import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from services import clinical_journal
from services.hospital_db_manager import hospital_db_manager


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_exp = sub.add_parser("export", help="Export latest audit checkpoint JSON")
    p_exp.add_argument("hospital_id")
    p_exp.add_argument("--out", type=Path, required=True)

    p_ver = sub.add_parser("verify", help="Verify hospital audit chain against a saved checkpoint")
    p_ver.add_argument("hospital_id")
    p_ver.add_argument("--file", type=Path, required=True)

    args = parser.parse_args()
    hmac_key = os.getenv("SHC_AUDIT_CHECKPOINT_KEY", "").strip()

    if args.cmd == "export":
        cp = clinical_journal.export_checkpoint(hospital_db_manager, args.hospital_id, hmac_key=hmac_key)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(cp, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"exported": True, "file": str(args.out), "seq": cp["seq"], "signed": bool(hmac_key)}, indent=2))
        return 0

    cp = json.loads(args.file.read_text(encoding="utf-8"))
    res = clinical_journal.verify_checkpoint(hospital_db_manager, args.hospital_id, cp, hmac_key=hmac_key)
    print(json.dumps(res, indent=2))
    return 0 if res.get("valid") else 1


if __name__ == "__main__":
    raise SystemExit(main())
