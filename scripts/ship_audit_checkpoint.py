"""
SecureHealth Chain - Off-Site WORM Audit Checkpoint Shipper

Exports signed `clinical_events` hash-chain checkpoints for every hospital SQLite
database and ships them either to:
1. An authenticated external append-only collector (`AUDIT_WORM_WEBHOOK_URL` +
   optional `AUDIT_WORM_TOKEN` Bearer token), AND/OR
2. An external hash-chained NDJSON sink (`--out-file`) where every entry links
   to the previous entry's SHA-256 digest (detecting local history truncation
   or tampering).

Usage:
    python scripts/ship_audit_checkpoint.py --out-file /secure/worm/checkpoints.ndjson
    AUDIT_WORM_WEBHOOK_URL=https://worm.example.org/ingest AUDIT_WORM_TOKEN=... \
      python scripts/ship_audit_checkpoint.py
"""

import argparse
import datetime
import hashlib
import json
import os
import sys
import urllib.request
from contextlib import closing
from typing import Any, Dict, List, Optional

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BACKEND = os.path.join(ROOT, "backend")
if BACKEND not in sys.path:
    sys.path.insert(0, BACKEND)

from services import clinical_journal
from services.hospital_db_manager import HospitalDatabaseManager


def _chain_digest(entry_without_digest: Dict[str, Any]) -> str:
    encoded = json.dumps(entry_without_digest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def append_worm_ndjson(out_file: str, checkpoint: Dict[str, Any]) -> Dict[str, Any]:
    os.makedirs(os.path.dirname(os.path.abspath(out_file)), exist_ok=True)
    prev_digest = "0" * 64
    if os.path.isfile(out_file):
        with open(out_file, "r", encoding="utf-8") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
        if lines:
            prev_digest = str(json.loads(lines[-1]).get("worm_digest") or prev_digest)
    entry: Dict[str, Any] = {
        "shipped_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "prev_worm_digest": prev_digest,
        "checkpoint": checkpoint,
    }
    entry["worm_digest"] = _chain_digest(entry)
    with open(out_file, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
    return entry


def verify_worm_ndjson(out_file: str) -> Dict[str, Any]:
    if not os.path.isfile(out_file):
        return {"valid": False, "entries": 0, "reason": "file_missing"}
    prev = "0" * 64
    count = 0
    with open(out_file, "r", encoding="utf-8") as f:
        for idx, line in enumerate(f, 1):
            s = line.strip()
            if not s:
                continue
            row = json.loads(s)
            recorded = row.pop("worm_digest", "")
            if row.get("prev_worm_digest") != prev:
                return {"valid": False, "entries": count, "reason": f"broken_link_at_line_{idx}"}
            expected = _chain_digest(row)
            if recorded != expected:
                return {"valid": False, "entries": count, "reason": f"digest_mismatch_at_line_{idx}"}
            prev = recorded
            count += 1
    return {"valid": True, "entries": count, "head_digest": prev}


def ship_checkpoint_webhook(webhook_url: str, checkpoint: Dict[str, Any], token: str = "", timeout: float = 10.0) -> int:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(checkpoint, sort_keys=True).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return int(resp.status)


def collect_checkpoints(hospitals_dir: str, hmac_key: Optional[str] = None) -> List[Dict[str, Any]]:
    mgr = HospitalDatabaseManager(root_dir=hospitals_dir)
    out: List[Dict[str, Any]] = []
    if not os.path.isdir(hospitals_dir):
        return out
    for fn in sorted(os.listdir(hospitals_dir)):
        if not fn.endswith(".db"):
            continue
        hid = fn[:-3]
        with closing(mgr._connect(hid)) as conn:
            # Ensure clinical_events table exists before exporting
            tbl = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='clinical_events';").fetchone()
            if not tbl:
                continue
            cp = clinical_journal.export_checkpoint(conn, hid, hmac_key=hmac_key)
            out.append(cp)
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description="Ship signed clinical audit checkpoints to WORM sink/webhook.")
    parser.add_argument("--hospitals-dir", default=os.path.join(ROOT, "backend", "data", "hospitals"))
    parser.add_argument("--out-file", default="")
    parser.add_argument("--verify-file", default="")
    args = parser.parse_args()

    if args.verify_file:
        res = verify_worm_ndjson(args.verify_file)
        print(json.dumps(res, indent=2))
        sys.exit(0 if res["valid"] else 1)

    hmac_key = os.getenv("SHC_AUDIT_CHECKPOINT_KEY") or None
    webhook = os.getenv("AUDIT_WORM_WEBHOOK_URL", "").strip()
    token = os.getenv("AUDIT_WORM_TOKEN", "").strip()
    cps = collect_checkpoints(args.hospitals_dir, hmac_key=hmac_key)
    results = []
    for cp in cps:
        item: Dict[str, Any] = {"hospital_id": cp.get("hospital_id"), "seq": cp.get("seq"), "valid": cp.get("audit_valid")}
        if args.out_file:
            e = append_worm_ndjson(args.out_file, cp)
            item["worm_digest"] = e["worm_digest"]
        if webhook:
            item["webhook_status"] = ship_checkpoint_webhook(webhook, cp, token=token)
        results.append(item)
    print(json.dumps({"shipped": len(results), "results": results}, indent=2))


if __name__ == "__main__":
    main()
