"""
SecureHealth Chain - Safe, Idempotent Existing Hospital Bootstrap Onboarding Script

Discovers existing hospitals from:
1. Isolated SQLite hospital databases (`backend/data/hospitals/*.db`)
2. MySQL `hospitals` table (when reachable — strictly read-only)
3. Public Ethereum node addresses in `fl_core/certs/hospital_eth_keys.json` (read-only; NEVER logs private keys!)

Safety guarantees:
- Creates `PENDING_VERIFICATION` identities ONLY (never auto-marks VERIFIED or ACTIVE!)
- Never fabricates real legal registration or medical licence numbers (uses explicit `PENDING-REG-*` / `PENDING-LIC-*` placeholders blocked by `verify_hospital_identity` until real documents are supplied)
- Never overwrites existing credentials, keys, records, or databases
- Supports `--dry-run` and is safely idempotent across repeated executions
"""

import argparse
import hashlib
import json
import os
import re
import sys
from typing import Dict, List, Optional

_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
_backend = os.path.join(_root, "backend")
_fl = os.path.join(_root, "fl_core")
for p in (_backend, _fl):
    if p not in sys.path:
        sys.path.insert(0, p)

from services.identity_registry import IdentityTrustRegistry, REGISTRY_DB_PATH

DEFAULT_HOSPITALS_DIR = os.path.join(_backend, "data", "hospitals")
DEFAULT_KEYS_FILE = os.path.join(_fl, "certs", "hospital_eth_keys.json")
SAFE_HID_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{2,60}$")


def _load_public_node_addresses(keys_file: str) -> Dict[str, str]:
    """Reads ONLY public Ethereum addresses from hospital_eth_keys.json (never exposes private keys)."""
    if not keys_file or not os.path.isfile(keys_file) or os.path.getsize(keys_file) == 0:
        return {}
    try:
        with open(keys_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        nodes = data.get("nodes") or {}
        return {str(k).strip().upper(): str(v.get("address", "")).strip() for k, v in nodes.items() if isinstance(v, dict) and v.get("address")}
    except Exception:
        return {}


def discover_existing_hospitals(
    hospitals_dir: str = DEFAULT_HOSPITALS_DIR,
    keys_file: str = DEFAULT_KEYS_FILE,
    db_service=None,
) -> List[Dict[str, str]]:
    """Discovers existing hospital records without modifying any database or key file."""
    found: Dict[str, Dict[str, str]] = {}
    pub_nodes = _load_public_node_addresses(keys_file)

    # 1. Discover isolated SQLite DB files
    if hospitals_dir and os.path.isdir(hospitals_dir):
        for fn in sorted(os.listdir(hospitals_dir)):
            if not fn.endswith(".db"):
                continue
            hid = fn[:-3].strip().upper()
            if not SAFE_HID_RE.match(hid):
                continue
            found[hid] = {
                "hospital_id": hid,
                "hospital_name": f"{hid} (Legacy DB — Legal Name Pending Review)",
                "source": f"sqlite:{fn}",
                "db_file": os.path.join(hospitals_dir, fn),
                "node_address": pub_nodes.get(hid, ""),
            }

    # 2. Enrich / discover from MySQL hospitals table (read-only)
    if db_service is not None and getattr(db_service, "is_connected", False):
        try:
            for row in db_service.get_all_hospitals():
                hid = str(row.get("hospital_id") or "").strip().upper()
                if not SAFE_HID_RE.match(hid):
                    continue
                existing = found.get(hid, {"hospital_id": hid, "source": "mysql", "db_file": ""})
                existing["hospital_name"] = str(row.get("hospital_name") or existing.get("hospital_name") or hid).strip()
                existing["source"] = (existing["source"] + "+mysql") if existing.get("source") and "mysql" not in existing["source"] else existing.get("source", "mysql")
                existing["node_address"] = str(row.get("eth_address") or existing.get("node_address") or pub_nodes.get(hid, "")).strip()
                found[hid] = existing
        except Exception as exc:
            print(f"[Bootstrap] Warning: MySQL discovery skipped (read-only error): {exc}", file=sys.stderr)

    return [found[k] for k in sorted(found)]


def _placeholder_evidence_hash(rec: Dict[str, str], evidence_dir: Optional[str] = None) -> tuple[str, str]:
    """
    Uses a real institutional evidence file SHA-256 if supplied in evidence_dir/<hospital_id>.*,
    otherwise hashes a non-sensitive metadata descriptor clearly tagged as awaiting evidence.
    """
    if evidence_dir and os.path.isdir(evidence_dir):
        for fn in sorted(os.listdir(evidence_dir)):
            if fn.upper().startswith(rec["hospital_id"] + "."):
                full = os.path.join(evidence_dir, fn)
                if os.path.isfile(full):
                    h = hashlib.sha256()
                    with open(full, "rb") as f:
                        for chunk in iter(lambda: f.read(65536), b""):
                            h.update(chunk)
                    return "0x" + h.hexdigest(), f"file:{fn}"
    descriptor = f"BOOTSTRAP_PENDING_EVIDENCE|{rec['hospital_id']}|{rec['source']}|{rec.get('node_address', '')}"
    return "0x" + hashlib.sha256(descriptor.encode("utf-8")).hexdigest(), "bootstrap_placeholder:awaiting_legal_evidence"


def bootstrap_hospitals(
    registry: IdentityTrustRegistry,
    hospitals_dir: str = DEFAULT_HOSPITALS_DIR,
    keys_file: str = DEFAULT_KEYS_FILE,
    evidence_dir: Optional[str] = None,
    db_service=None,
    actor_id: str = "bootstrap-operator",
    dry_run: bool = False,
) -> Dict[str, List[Dict[str, str]]]:
    discovered = discover_existing_hospitals(hospitals_dir=hospitals_dir, keys_file=keys_file, db_service=db_service)
    summary: Dict[str, List[Dict[str, str]]] = {"created": [], "skipped_existing": [], "would_create": [], "skipped_no_node": []}

    for rec in discovered:
        hid = rec["hospital_id"]
        if registry.get_hospital(hid) is not None:
            summary["skipped_existing"].append({"hospital_id": hid, "reason": "Already present in identity registry (preserved untouched)."})
            continue

        ev_hash, ev_ref = _placeholder_evidence_hash(rec, evidence_dir=evidence_dir)
        reg_placeholder = f"PENDING-REG-{hid}"[:31]
        lic_placeholder = f"PENDING-LIC-{hid}"[:31]
        node_addr = rec.get("node_address") or None

        if dry_run:
            summary["would_create"].append({
                "hospital_id": hid,
                "hospital_name": rec["hospital_name"],
                "status": "PENDING_VERIFICATION",
                "source": rec["source"],
                "node_address": node_addr or "(would-generate-new)",
                "evidence_doc_ref": ev_ref,
            })
            continue

        registry.submit_hospital_onboarding(
            hospital_id=hid,
            hospital_name=rec["hospital_name"],
            legal_registration_no=reg_placeholder,
            institutional_licence_no=lic_placeholder,
            evidence_doc_sha256=ev_hash,
            evidence_doc_ref=ev_ref,
            submitted_by=actor_id,
            node_address=node_addr,
            issue_cert=False,
            verification_source="BOOTSTRAP_AWAITING_EVIDENCE",
        )
        summary["created"].append({
            "hospital_id": hid,
            "status": "PENDING_VERIFICATION",
            "source": rec["source"],
            "evidence_doc_ref": ev_ref,
        })

    return summary


def main():
    parser = argparse.ArgumentParser(description="Safely onboard existing hospital DBs as PENDING_VERIFICATION identities.")
    parser.add_argument("--hospitals-dir", default=DEFAULT_HOSPITALS_DIR)
    parser.add_argument("--keys-file", default=DEFAULT_KEYS_FILE)
    parser.add_argument("--registry-db", default=REGISTRY_DB_PATH)
    parser.add_argument("--evidence-dir", default="")
    parser.add_argument("--actor", default="bootstrap-operator")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--skip-mysql", action="store_true")
    args = parser.parse_args()

    db_svc = None
    if not args.skip_mysql:
        try:
            from services.db_service import db_service
            db_svc = db_service
        except Exception:
            db_svc = None

    reg = IdentityTrustRegistry(db_path=args.registry_db)
    res = bootstrap_hospitals(
        registry=reg,
        hospitals_dir=args.hospitals_dir,
        keys_file=args.keys_file,
        evidence_dir=args.evidence_dir or None,
        db_service=db_svc,
        actor_id=args.actor,
        dry_run=args.dry_run,
    )
    print(json.dumps({"dry_run": args.dry_run, **res}, indent=2))


if __name__ == "__main__":
    main()
