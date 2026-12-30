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
    """Reads ONLY derived/public Ethereum addresses from hospital_eth_keys.json (never exposes private keys)."""
    if not keys_file or not os.path.isfile(keys_file) or os.path.getsize(keys_file) == 0:
        return {}
    try:
        from eth_account import Account
        with open(keys_file, "r", encoding="utf-8") as f:
            data = json.load(f)
        nodes = data.get("nodes") or {}
        out: Dict[str, str] = {}
        for k, v in nodes.items():
            if not isinstance(v, dict):
                continue
            hid = str(k).strip().upper()
            stored = str(v.get("address", "")).strip()
            pk = v.get("private_key")
            if pk:
                try:
                    derived = Account.from_key(pk).address
                    if stored and stored.lower() != derived.lower():
                        out[hid] = f"KEY_MISMATCH:{stored}!={derived}"
                    else:
                        out[hid] = derived
                except Exception:
                    out[hid] = f"KEY_MISMATCH:INVALID_PRIVATE_KEY:{stored}"
            elif stored:
                out[hid] = stored
        return out
    except Exception:
        return {}


def reconcile_hospital_identity_sources(
    hospital_id: str,
    mysql_address: Optional[str],
    key_address: Optional[str],
    contract_address: Optional[str],
) -> Dict[str, object]:
    """
    Strict 3-way Ethereum address reconciliation (NO silent precedence!).
    Requires all three authoritative sources to be present and identical.
    Never prints private keys, mnemonics, or secrets.
    """
    sources = {
        "mysql": (str(mysql_address).strip() if mysql_address else None),
        "key_file": (str(key_address).strip() if key_address else None),
        "contract": (str(contract_address).strip() if contract_address else None),
    }
    missing = [name for name, val in sources.items() if not val]
    key_corrupt = bool(sources["key_file"] and str(sources["key_file"]).startswith("KEY_MISMATCH:"))
    normalized = {name: val.lower() for name, val in sources.items() if val and not val.startswith("KEY_MISMATCH:")}
    distinct = sorted(set(normalized.values()))

    reasons: List[str] = []
    if missing:
        reasons.append(f"Missing authoritative source(s): {missing}")
    if key_corrupt:
        reasons.append("Stored key-file address disagrees with derived private key address")
    if len(distinct) > 1:
        reasons.append(f"Conflicting node addresses across sources: { {k: v for k, v in sources.items()} }")

    consistent = len(reasons) == 0 and len(distinct) == 1
    return {
        "hospital_id": str(hospital_id).strip().upper(),
        "consistent": consistent,
        "resolved_address": sources["mysql"] if consistent else None,
        "sources": sources,
        "missing_sources": missing,
        "reasons": reasons,
    }


def discover_existing_hospitals(
    hospitals_dir: str = DEFAULT_HOSPITALS_DIR,
    keys_file: str = DEFAULT_KEYS_FILE,
    db_service=None,
    blockchain_ledger=None,
    require_three_way_match: bool = True,
) -> List[Dict[str, object]]:
    """
    Discovers existing hospital records across SQLite, MySQL, key file (public addresses only),
    and on-chain contract without silent address precedence or modifying any database/key file.
    """
    found: Dict[str, Dict[str, object]] = {}
    pub_nodes = _load_public_node_addresses(keys_file)
    seen_mysql_ids: List[str] = []
    duplicate_ids: set = set()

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
                "mysql_eth_address": None,
                "key_eth_address": pub_nodes.get(hid),
                "contract_eth_address": None,
            }

    # 2. Enrich / discover from MySQL hospitals table (read-only; NO silent precedence!)
    if db_service is not None and getattr(db_service, "is_connected", False):
        try:
            for row in db_service.get_all_hospitals():
                hid = str(row.get("hospital_id") or "").strip().upper()
                if not SAFE_HID_RE.match(hid):
                    continue
                if hid in seen_mysql_ids:
                    duplicate_ids.add(hid)
                seen_mysql_ids.append(hid)
                existing = found.get(hid, {
                    "hospital_id": hid, "source": "mysql", "db_file": "",
                    "key_eth_address": pub_nodes.get(hid), "contract_eth_address": None,
                })
                existing["hospital_name"] = str(row.get("hospital_name") or existing.get("hospital_name") or hid).strip()
                existing["source"] = (str(existing["source"]) + "+mysql") if existing.get("source") and "mysql" not in str(existing["source"]) else str(existing.get("source", "mysql"))
                existing["mysql_eth_address"] = str(row.get("eth_address") or "").strip() or None
                found[hid] = existing
        except Exception as exc:
            print(f"[Bootstrap] Warning: MySQL discovery skipped (read-only error): {exc}", file=sys.stderr)

    # 3. Read on-chain nodeAddress if ledger is available & compatible (read-only)
    if blockchain_ledger is not None and getattr(blockchain_ledger, "contract", None):
        for hid, rec in found.items():
            try:
                ver = blockchain_ledger.verify_hospital_on_chain(hid)
                if ver.get("on_chain") and ver.get("is_registered"):
                    rec["contract_eth_address"] = ver.get("node_address") or None
            except Exception:
                pass

    # 4. Evaluate strict 3-way consistency + detect duplicate node addresses across hospitals
    addr_owners: Dict[str, List[str]] = {}
    out: List[Dict[str, object]] = []
    for hid in sorted(found):
        rec = found[hid]
        recon = reconcile_hospital_identity_sources(
            hid,
            rec.get("mysql_eth_address"),
            rec.get("key_eth_address"),
            rec.get("contract_eth_address"),
        )
        if hid in duplicate_ids:
            recon["consistent"] = False
            recon["reasons"].append(f"Duplicate hospital_id '{hid}' found in MySQL")
        if recon["consistent"] and recon["resolved_address"]:
            addr_owners.setdefault(str(recon["resolved_address"]).lower(), []).append(hid)
        rec["reconciliation"] = recon
        rec["node_address"] = recon["resolved_address"] if require_three_way_match else (rec.get("key_eth_address") or rec.get("mysql_eth_address"))
        out.append(rec)

    for addr_l, owners in addr_owners.items():
        if len(owners) > 1:
            for rec in out:
                if rec["hospital_id"] in owners:
                    rec["reconciliation"]["consistent"] = False
                    rec["reconciliation"]["resolved_address"] = None
                    rec["reconciliation"]["reasons"].append(f"Duplicate node address shared across hospitals: {owners}")
                    rec["node_address"] = None
    return out


def _placeholder_evidence_hash(rec: Dict[str, object], evidence_dir: Optional[str] = None) -> tuple[str, str]:
    """
    Uses a real institutional evidence file SHA-256 if supplied in evidence_dir/<hospital_id>.*,
    otherwise hashes a non-sensitive metadata descriptor clearly tagged as awaiting evidence.
    """
    if evidence_dir and os.path.isdir(evidence_dir):
        for fn in sorted(os.listdir(evidence_dir)):
            if fn.upper().startswith(str(rec["hospital_id"]) + "."):
                full = os.path.join(evidence_dir, fn)
                if os.path.isfile(full):
                    h = hashlib.sha256()
                    with open(full, "rb") as f:
                        for chunk in iter(lambda: f.read(65536), b""):
                            h.update(chunk)
                    return "0x" + h.hexdigest(), f"file:{fn}"
    descriptor = f"BOOTSTRAP_PENDING_EVIDENCE|{rec['hospital_id']}|{rec['source']}"
    return "0x" + hashlib.sha256(descriptor.encode("utf-8")).hexdigest(), "bootstrap_placeholder:awaiting_legal_evidence"


def bootstrap_hospitals(
    registry: IdentityTrustRegistry,
    hospitals_dir: str = DEFAULT_HOSPITALS_DIR,
    keys_file: str = DEFAULT_KEYS_FILE,
    evidence_dir: Optional[str] = None,
    db_service=None,
    blockchain_ledger=None,
    actor_id: str = "bootstrap-operator",
    dry_run: bool = False,
    require_three_way_match: bool = True,
) -> Dict[str, List[Dict[str, object]]]:
    discovered = discover_existing_hospitals(
        hospitals_dir=hospitals_dir,
        keys_file=keys_file,
        db_service=db_service,
        blockchain_ledger=blockchain_ledger,
        require_three_way_match=require_three_way_match,
    )
    summary: Dict[str, List[Dict[str, object]]] = {
        "created": [], "skipped_existing": [], "would_create": [], "blocked_mismatch": [],
    }

    for rec in discovered:
        hid = str(rec["hospital_id"])
        recon = rec["reconciliation"]
        if registry.get_hospital(hid) is not None:
            summary["skipped_existing"].append({"hospital_id": hid, "reason": "Already present in identity registry (preserved untouched)."})
            continue

        if require_three_way_match and not recon["consistent"]:
            summary["blocked_mismatch"].append({
                "hospital_id": hid,
                "status": "BLOCKED_IDENTITY_MISMATCH",
                "sources": recon["sources"],
                "reasons": recon["reasons"],
            })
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
                "node_address": node_addr,
                "evidence_doc_ref": ev_ref,
            })
            continue

        registry.submit_hospital_onboarding(
            hospital_id=hid,
            hospital_name=str(rec["hospital_name"]),
            legal_registration_no=reg_placeholder,
            institutional_licence_no=lic_placeholder,
            evidence_doc_sha256=ev_hash,
            evidence_doc_ref=ev_ref,
            submitted_by=actor_id,
            node_address=str(node_addr) if node_addr else None,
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

    bc_ledger = None
    try:
        from services.blockchain_ledger import blockchain_ledger
        bc_ledger = blockchain_ledger
    except Exception:
        bc_ledger = None

    reg = IdentityTrustRegistry(db_path=args.registry_db)
    res = bootstrap_hospitals(
        registry=reg,
        hospitals_dir=args.hospitals_dir,
        keys_file=args.keys_file,
        evidence_dir=args.evidence_dir or None,
        db_service=db_svc,
        blockchain_ledger=bc_ledger,
        actor_id=args.actor,
        dry_run=args.dry_run,
    )
    print(json.dumps({"dry_run": args.dry_run, **res}, indent=2))


if __name__ == "__main__":
    main()
