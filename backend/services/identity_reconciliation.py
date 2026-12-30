"""
SecureHealth Chain - Phase 17D Reusable Identity Reconciliation Service & CLI

Compares every hospital & doctor across:
- MySQL (hospitals, users)
- IdentityTrustRegistry (SQLite)
- Hospital-local SQLite databases
- Ethereum keyfile (addresses ONLY — private keys are NEVER printed or returned!)
- Deployed smart contract on-chain state (when RPC is reachable)
- Client X.509 certificates (fl_core/certs/client-<HID>.crt)
- Model lifecycle records

Modes: audit | dry_run | apply | verify | rollback
Safety guarantees:
- NEVER deletes duplicate doctor accounts automatically
- NEVER silently overwrites Ethereum addresses
- NEVER marks real institutions VERIFIED without supporting evidence
"""

import argparse
import datetime
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

_BACKEND = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_ROOT = os.path.abspath(os.path.join(_BACKEND, ".."))
_FL = os.path.join(_ROOT, "fl_core")
for p in (_BACKEND, _FL):
    if p not in sys.path:
        sys.path.insert(0, p)

from services.db_service import db_service
from services.identity_registry import IdentityTrustRegistry, identity_registry as default_registry
from services.hospital_db_manager import hospital_db_manager
from services.blockchain_ledger import blockchain_ledger
from services.model_lifecycle import model_lifecycle


class IdentityReconciliationService:
    def __init__(
        self,
        registry: Optional[IdentityTrustRegistry] = None,
        certs_dir: str = os.path.join(_FL, "certs"),
    ):
        self.registry = registry or default_registry
        self.certs_dir = certs_dir

    def _load_keyfile_addresses(self) -> Dict[str, Dict[str, str]]:
        p = os.path.join(self.certs_dir, "hospital_eth_keys.json")
        if not os.path.isfile(p):
            return {"nodes": {}, "cmos": {}}
        data = json.loads(Path(p).read_text(encoding="utf-8"))
        return {
            "nodes": {k.upper(): v.get("address", "") for k, v in (data.get("nodes") or {}).items()},
            "cmos": {k.upper(): v.get("address", "") for k, v in (data.get("cmos") or {}).items()},
        }

    def _inspect_client_cert(self, hospital_id: str) -> Dict[str, Any]:
        crt_p = os.path.join(self.certs_dir, f"client-{hospital_id.upper()}.crt")
        if not os.path.isfile(crt_p):
            return {"present": False, "serial": None, "expires_at": None, "expired": True}
        try:
            from cryptography import x509
            cert = x509.load_pem_x509_certificate(Path(crt_p).read_bytes())
            now = datetime.datetime.now(datetime.timezone.utc)
            return {
                "present": True,
                "serial": hex(cert.serial_number),
                "expires_at": cert.not_valid_after_utc.isoformat(),
                "expired": cert.not_valid_after_utc <= now,
            }
        except Exception as exc:
            return {"present": True, "error": str(exc), "expired": True}

    def audit(self) -> Dict[str, Any]:
        key_addrs = self._load_keyfile_addresses()
        mysql_hospitals = db_service.get_all_hospitals() if db_service.get_status().get("connected") else []
        reg_hospitals = {h["hospital_id"].upper(): h for h in self.registry.list_hospitals()}
        live_chain = bool(blockchain_ledger.check_live_ganache())

        # Detect duplicate doctor chain IDs in MySQL (read-only flagging!)
        duplicate_doctors: List[Dict[str, Any]] = []
        if db_service.get_status().get("connected"):
            from services.db_service import get_doctor_chain_id
            conn = db_service._get_raw_connection()
            try:
                cur = conn.cursor()
                cur.execute("SELECT * FROM users WHERE role = 'doctor';")
                cols = [d[0] for d in cur.description] if cur.description else []
                by_cid: Dict[str, List[Dict[str, Any]]] = {}
                for row in cur.fetchall():
                    d = row if isinstance(row, dict) else dict(zip(cols, row))
                    cid = str(get_doctor_chain_id(d) or "")
                    if cid:
                        by_cid.setdefault(cid, []).append({"id": d.get("id"), "email": d.get("email"), "hospital_id": d.get("hospital_id")})
                for cid, entries in by_cid.items():
                    if len(entries) > 1:
                        duplicate_doctors.append({"doctor_chain_id": cid, "count": len(entries), "accounts": entries})
            finally:
                conn.close()

        rows: List[Dict[str, Any]] = []
        seen_ids = set()
        for mh in mysql_hospitals:
            hid = str(mh.get("hospital_id") or "").upper()
            seen_ids.add(hid)
            rh = reg_hospitals.get(hid)
            kf_node = key_addrs["nodes"].get(hid)
            kf_cmo = key_addrs["cmos"].get(hid)
            mysql_addr = mh.get("eth_address")
            cert = self._inspect_client_cert(hid)
            db_stats = hospital_db_manager.get_dataset_eligibility_stats(hid)
            pending_lc = len(model_lifecycle.list_pending_approvals(hospital_id=hid))

            mismatches: List[str] = []
            if kf_node and mysql_addr and kf_node.lower() != str(mysql_addr).lower():
                mismatches.append("MYSQL_ETH_ADDR_DIFFERS_FROM_KEYFILE")
            if not rh:
                mismatches.append("MISSING_IN_IDENTITY_REGISTRY")
            elif kf_node and str(rh.get("node_address") or "").lower() != kf_node.lower():
                mismatches.append("REGISTRY_NODE_ADDR_DIFFERS_FROM_KEYFILE")
            if not cert["present"]:
                mismatches.append("MISSING_CLIENT_CERT")
            elif cert.get("expired"):
                mismatches.append("CLIENT_CERT_EXPIRED")

            on_chain_addr = None
            on_chain_registered = False
            if live_chain and blockchain_ledger.contract:
                try:
                    is_reg, _, _, n_addr = blockchain_ledger.contract.functions.isHospitalRegistered(hid).call()
                    on_chain_registered = bool(is_reg)
                    on_chain_addr = n_addr if is_reg else None
                    if not is_reg:
                        mismatches.append("MISSING_ON_CHAIN")
                    elif kf_node and str(n_addr).lower() != kf_node.lower():
                        mismatches.append("ON_CHAIN_ADDR_DIFFERS_FROM_KEYFILE")
                except Exception:
                    mismatches.append("ON_CHAIN_QUERY_FAILED")
            else:
                mismatches.append("GANACHE_OFFLINE")

            rows.append({
                "hospital_id": hid,
                "hospital_name": mh.get("hospital_name"),
                "mysql_eth_address": mysql_addr,
                "keyfile_node_address": kf_node,
                "keyfile_cmo_address": kf_cmo,
                "registry_status": rh.get("status") if rh else None,
                "registry_node_address": rh.get("node_address") if rh else None,
                "on_chain_registered": on_chain_registered,
                "on_chain_node_address": on_chain_addr,
                "cert_status": "VALID" if (cert["present"] and not cert.get("expired")) else ("EXPIRED" if cert["present"] else "MISSING"),
                "training_eligible_total": db_stats.get("total_training_eligible", 0),
                "pending_lifecycle_approvals": pending_lc,
                "mismatches": mismatches,
            })

        return {
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "ganache_connected": live_chain,
            "contract_history": blockchain_ledger.get_contract_history(),
            "hospitals": rows,
            "duplicate_doctors": duplicate_doctors,
            "total_mismatches": sum(len(r["mismatches"]) for r in rows),
        }

    def dry_run(self) -> Dict[str, Any]:
        report = self.audit()
        actions: List[Dict[str, Any]] = []
        for h in report["hospitals"]:
            hid = h["hospital_id"]
            if "MISSING_IN_IDENTITY_REGISTRY" in h["mismatches"]:
                actions.append({
                    "hospital_id": hid,
                    "action": "ONBOARD_PENDING_ONLY",
                    "detail": "Insert into IdentityTrustRegistry as PENDING_VERIFICATION (never auto-VERIFIED).",
                })
            if "MYSQL_ETH_ADDR_DIFFERS_FROM_KEYFILE" in h["mismatches"]:
                actions.append({
                    "hospital_id": hid,
                    "action": "MANUAL_ETH_OWNERSHIP_REVIEW",
                    "detail": f"MySQL={h['mysql_eth_address']} vs keyfile={h['keyfile_node_address']}. Requires explicit operator confirmation before updating.",
                })
            if "MISSING_CLIENT_CERT" in h["mismatches"]:
                actions.append({
                    "hospital_id": hid,
                    "action": "ISSUE_CLIENT_CERT",
                    "detail": f"Generate client-{hid}.crt signed by ca.crt (not performed automatically in dry_run).",
                })
        for dup in report["duplicate_doctors"]:
            actions.append({
                "hospital_id": "*",
                "action": "MANUAL_DUPLICATE_DOCTOR_REVIEW",
                "detail": f"doctor_chain_id={dup['doctor_chain_id']} appears {dup['count']}x in MySQL users (never auto-deleted).",
            })
        return {"mode": "dry_run", "audit": report, "planned_actions": actions}

    def apply(self, bootstrap_pending_only: bool = True, rollback_file: Optional[str] = None) -> Dict[str, Any]:
        """Safe apply mode: ONLY inserts missing hospitals as PENDING_VERIFICATION; never auto-verifies or deletes."""
        before = self.audit()
        if rollback_file:
            Path(rollback_file).parent.mkdir(parents=True, exist_ok=True)
            Path(rollback_file).write_text(json.dumps(before, indent=2), encoding="utf-8")
        applied: List[str] = []
        if bootstrap_pending_only:
            import hashlib
            for h in before["hospitals"]:
                hid = h["hospital_id"]
                if "MISSING_IN_IDENTITY_REGISTRY" in h["mismatches"]:
                    ev_hash = hashlib.sha256(f"bootstrap-evidence-required:{hid}".encode()).hexdigest()
                    self.registry.submit_hospital_onboarding(
                        hospital_id=hid,
                        hospital_name=str(h["hospital_name"] or hid),
                        legal_registration_no=f"PENDING-{hid}",
                        institutional_licence_no=f"PENDING-{hid}",
                        evidence_doc_sha256=ev_hash,
                        submitted_by="reconciliation-cli",
                        node_address=h["keyfile_node_address"] or None,
                        issue_cert=False,
                        verification_source="ONBOARDING_AWAITING_REVIEW",
                    )
                    applied.append(f"ONBOARDED_PENDING:{hid}")
        return {"mode": "apply", "applied": applied, "post_audit": self.audit()}

    def verify(self) -> Dict[str, Any]:
        rep = self.audit()
        blocking = [h["hospital_id"] for h in rep["hospitals"] if h["mismatches"]]
        return {"mode": "verify", "clean": len(blocking) == 0 and not rep["duplicate_doctors"], "hospitals_with_issues": blocking, "audit": rep}


identity_reconciliation = IdentityReconciliationService()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SecureHealth Chain Identity Reconciliation CLI")
    parser.add_argument("mode", choices=["audit", "dry_run", "apply", "verify"], default="audit", nargs="?")
    parser.add_argument("--rollback-snapshot", default=None)
    args = parser.parse_args()
    svc = IdentityReconciliationService()
    if args.mode == "audit":
        print(json.dumps(svc.audit(), indent=2))
    elif args.mode == "dry_run":
        print(json.dumps(svc.dry_run(), indent=2))
    elif args.mode == "apply":
        print(json.dumps(svc.apply(rollback_file=args.rollback_snapshot), indent=2))
    elif args.mode == "verify":
        print(json.dumps(svc.verify(), indent=2))
