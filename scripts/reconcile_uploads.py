"""
SecureHealth Chain - Read-Only Encrypted Upload Directory Reconciliation CLI

Detects inconsistencies between `<hospital_id>_uploads/*.enc` on disk and
`patient_reports` / `legal_holds` metadata inside `<hospital_id>.db`:
- `orphan_files`: encrypted files on disk with no matching `patient_reports` row
- `missing_files`: `patient_reports` rows whose encrypted file is missing on disk
- `legal_held_reports`: active legal-hold targets (always protected from cleanup)

Strictly READ-ONLY — never deletes or modifies any report or database row.
"""

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from typing import Dict, List

DEFAULT_HOSPITALS_DIR = Path(__file__).resolve().parents[1] / "backend" / "data" / "hospitals"


def reconcile_hospital_uploads(hospitals_dir: Path, hospital_id: str) -> Dict[str, object]:
    db_path = hospitals_dir / f"{hospital_id}.db"
    uploads_dir = hospitals_dir / f"{hospital_id}_uploads"
    if not db_path.is_file():
        return {"hospital_id": hospital_id, "clean": False, "error": f"Database not found: {db_path}"}

    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as conn:
        conn.row_factory = sqlite3.Row
        reports = conn.execute(
            "SELECT report_uuid, stored_filename, size_bytes FROM patient_reports;"
        ).fetchall()
        has_holds = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='legal_holds';"
        ).fetchone()
        held_ids = (
            {
                str(r["target_uuid"])
                for r in conn.execute("SELECT target_uuid FROM legal_holds WHERE active = 1;").fetchall()
            }
            if has_holds
            else set()
        )

    referenced: Dict[str, str] = {str(r["stored_filename"]): str(r["report_uuid"]) for r in reports}
    disk_files = sorted(
        p.name for p in uploads_dir.iterdir() if p.is_file()
    ) if uploads_dir.is_dir() else []
    disk_set = set(disk_files)

    orphan_files: List[str] = sorted(disk_set - set(referenced.keys()))
    missing_files: List[Dict[str, object]] = sorted(
        [
            {
                "report_uuid": uuid,
                "stored_filename": fname,
                "legal_hold": uuid in held_ids,
            }
            for fname, uuid in referenced.items()
            if fname not in disk_set
        ],
        key=lambda x: str(x["report_uuid"]),
    )

    clean = not orphan_files and not missing_files
    return {
        "hospital_id": hospital_id,
        "clean": clean,
        "reports_in_db": len(reports),
        "files_on_disk": len(disk_files),
        "legal_held_count": len(held_ids),
        "orphan_files": orphan_files,
        "missing_files": missing_files,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hospitals-dir", type=Path, default=DEFAULT_HOSPITALS_DIR)
    parser.add_argument("--hospital-id", action="append", help="Check specific hospital ID(s); default checks all.")
    args = parser.parse_args()

    ids = args.hospital_id or sorted(p.stem for p in args.hospitals_dir.glob("*.db") if p.is_file())
    reports = [reconcile_hospital_uploads(args.hospitals_dir, hid) for hid in ids]
    all_clean = all(r.get("clean") for r in reports)
    print(json.dumps({"clean": all_clean, "hospitals": reports}, indent=2))
    return 0 if all_clean else 1


if __name__ == "__main__":
    raise SystemExit(main())
