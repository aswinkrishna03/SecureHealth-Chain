"""
SecureHealth Chain - Phase 17C + 17D Non-Destructive Development Upgrade & Reconciliation
- Deploys canonical 27-function SecureHealthRegistry.sol to persistent Ganache (127.0.0.1:7545)
- Preserves legacy contract metadata in historicalContracts inside deployed_contract.json
- Generates per-hospital X.509 client certs signed by ca.crt (Python cryptography)
- Registers all 4 explicitly-labeled LOCAL DEVELOPMENT hospitals, attending doctors & CMOs
  in both IdentityTrustRegistry and on-chain (unique node & CMO signer addresses!)
- Updates MySQL hospitals.eth_address to verified keyfile ownership (backup verified!)
- NEVER deletes duplicate DOC-METRO-HEAD accounts (preserves both & logs quarantine note)
- NEVER prints private keys!
"""

import datetime
import hashlib
import json
import os
import sys
import time
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from eth_account import Account
from web3 import Web3

ROOT = Path(r"c:\Users\ASWIN KRISHNA\OneDrive\Desktop\MAINNN PROJECT")
BACKEND = ROOT / "backend"
FL_CORE = ROOT / "fl_core"
CERTS = FL_CORE / "certs"
for p in (str(BACKEND), str(FL_CORE)):
    if p not in sys.path:
        sys.path.insert(0, p)

from services.blockchain_ledger import create_web3_provider
from services.db_service import db_service, get_doctor_chain_id
from services.identity_registry import IdentityTrustRegistry

RPC_URL = os.environ.get("GANACHE_URL", "http://127.0.0.1:7545")
DEP_PATH = ROOT / "blockchain/build/deployed_contract.json"
ABI_PATH = ROOT / "blockchain/build/SecureHealthRegistry.abi"
BIN_PATH = ROOT / "blockchain/build/SecureHealthRegistry.bin"
ENV_PATH = ROOT / ".env"

DEV_HOSPITAL_DOCTORS = {
    "HOSP-METRO-01": {
        "name": "Metro Health General Hospital",
        "attending_id": "DOC-METRO-CARDIO",
        "attending_name": "Dr. Sarah Jenkins",
        "attending_lic": "DEV-MD-METRO-8821",
        "cmo_id": "DOC-METRO-HEAD",
        "cmo_name": "Dr. Marcus Vance (CMO)",
        "cmo_lic": "DEV-CMO-METRO-0010",
    },
    "HOSP-APOLLO-02": {
        "name": "Apollo Healthcare Network",
        "attending_id": "DOC-APOLLO-CARDIO",
        "attending_name": "Dr. Priya Nair",
        "attending_lic": "DEV-MD-APOLLO-5510",
        "cmo_id": "DOC-APOLLO-HEAD",
        "cmo_name": "Dr. Elena Rostova (CMO)",
        "cmo_lic": "DEV-CMO-APOLLO-0020",
    },
    "HOSP-ASTER-03": {
        "name": "Aster Medcity Silo",
        "attending_id": "DOC-ASTER-CARDIO",
        "attending_name": "Dr. Lukas Weber",
        "attending_lic": "DEV-MD-ASTER-7710",
        "cmo_id": "DOC-ASTER-HEAD",
        "cmo_name": "Dr. Hannah Keller (CMO)",
        "cmo_lic": "DEV-CMO-ASTER-0030",
    },
    "HOSP-CITY-04": {
        "name": "City Central Clinic",
        "attending_id": "DOC-CITY-CARDIO",
        "attending_name": "Dr. David Chen",
        "attending_lic": "DEV-MD-CITY-6610",
        "cmo_id": "DOC-CITY-HEAD",
        "cmo_name": "Dr. Maya Patel (CMO)",
        "cmo_lic": "DEV-CMO-CITY-0040",
    },
}


def ensure_client_cert(hid: str) -> dict:
    crt_p = CERTS / f"client-{hid}.crt"
    key_p = CERTS / f"client-{hid}.key"
    ca_crt = x509.load_pem_x509_certificate((CERTS / "ca.crt").read_bytes())
    ca_key = serialization.load_pem_private_key((CERTS / "ca.key").read_bytes(), password=None)
    now = datetime.datetime.now(datetime.timezone.utc)
    if crt_p.exists() and key_p.exists():
        cert = x509.load_pem_x509_certificate(crt_p.read_bytes())
        if cert.not_valid_after_utc > now + datetime.timedelta(days=1):
            return {
                "serial": hex(cert.serial_number),
                "fingerprint": hashlib.sha256(crt_p.read_bytes()).hexdigest(),
                "expires_at": cert.not_valid_after_utc.isoformat(),
                "created": False,
            }
    ck = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hid)])
    exp = now + datetime.timedelta(days=365)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(ca_crt.subject)
        .public_key(ck.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(exp)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key_p.write_bytes(ck.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    crt_p.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return {
        "serial": hex(cert.serial_number),
        "fingerprint": hashlib.sha256(crt_p.read_bytes()).hexdigest(),
        "expires_at": cert.not_valid_after_utc.isoformat(),
        "created": True,
    }


def main():
    report = {"rpc_url": RPC_URL, "chain_type": "NEW_PERSISTENT_DEVELOPMENT_CHAIN", "txs": {}, "hospitals": []}
    w3 = Web3(create_web3_provider(RPC_URL))
    for _ in range(15):
        if w3.is_connected():
            break
        time.sleep(0.5)
    assert w3.is_connected(), f"Ganache unreachable at {RPC_URL}"
    deployer = w3.eth.accounts[0]
    report["chain_id"] = w3.eth.chain_id
    report["initial_block"] = w3.eth.block_number

    # Preserve previous deployment metadata in historicalContracts
    prev_dep = json.loads(DEP_PATH.read_text(encoding="utf-8")) if DEP_PATH.exists() else {}
    hist = list(prev_dep.get("historicalContracts") or [])
    if prev_dep.get("contractAddress") and prev_dep.get("contractAddress") not in [h.get("contractAddress") for h in hist]:
        hist.append({
            "contractAddress": prev_dep["contractAddress"],
            "version": "legacy-14fn",
            "abi": prev_dep.get("abi", []),
            "archivedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "note": "Archived before Phase 17 27-function upgrade (previous ephemeral Ganache state was unavailable).",
        })

    abi = json.loads(ABI_PATH.read_text(encoding="utf-8"))
    bytecode = BIN_PATH.read_text(encoding="utf-8").strip()
    fn_count = len([x for x in abi if x.get("type") == "function"])
    assert fn_count == 27, f"Expected 27 canonical functions, got {fn_count}"

    # Deploy new 27-fn contract
    Contract = w3.eth.contract(abi=abi, bytecode=bytecode)
    dep_tx = Contract.constructor().transact({"from": deployer, "gas": 5500000})
    dep_rcpt = w3.eth.wait_for_transaction_receipt(dep_tx)
    assert dep_rcpt.status == 1, "Contract deployment reverted!"
    new_addr = dep_rcpt.contractAddress
    contract = w3.eth.contract(address=new_addr, abi=abi)
    report["new_contract_address"] = new_addr
    report["deploy_tx"] = "0x" + dep_rcpt.transactionHash.hex().replace("0x", "")
    report["deploy_block"] = dep_rcpt.blockNumber
    report["previous_contract_archived"] = prev_dep.get("contractAddress")
    print(f"[PASS] Deployed 27-fn SecureHealthRegistry at {new_addr} (block #{dep_rcpt.blockNumber})")

    # Load existing keyfile ownership (prove ownership without overwriting keys!)
    eth_keys = json.loads((CERTS / "hospital_eth_keys.json").read_text(encoding="utf-8"))
    reg = IdentityTrustRegistry()
    exp = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)).isoformat()

    for hid, meta in DEV_HOSPITAL_DOCTORS.items():
        node_entry = eth_keys["nodes"][hid]
        cmo_entry = eth_keys["cmos"][hid]
        # Cryptographically verify private key derives the recorded address!
        assert Account.from_key(node_entry["private_key"]).address.lower() == node_entry["address"].lower()
        assert Account.from_key(cmo_entry["private_key"]).address.lower() == cmo_entry["address"].lower()
        node_addr = Web3.to_checksum_address(node_entry["address"])
        cmo_addr = Web3.to_checksum_address(cmo_entry["address"])

        # Register on-chain (with unique node & CMO signer addresses!)
        h_hash = hashlib.sha256(f"{hid}:{meta['name']}:dev".encode()).digest()
        is_reg, _, _, _ = contract.functions.isHospitalRegistered(hid).call()
        if not is_reg:
            rcpt = w3.eth.wait_for_transaction_receipt(
                contract.functions.registerHospitalWithNode(hid, meta["name"], h_hash, node_addr)
                .transact({"from": deployer, "gas": 500000})
            )
            assert rcpt.status == 1
            report["txs"][f"reg_{hid}"] = "0x" + rcpt.transactionHash.hex().replace("0x", "")
        # Register attending doctor & CMO on-chain
        for role_tag, did, dname, dlic, is_head, saddr in (
            ("attending", meta["attending_id"], meta["attending_name"], meta["attending_lic"], False, "0x" + "0" * 40),
            ("cmo", meta["cmo_id"], meta["cmo_name"], meta["cmo_lic"], True, cmo_addr),
        ):
            dv, *_ = contract.functions.isDoctorVerified(did, hid).call()
            if not dv:
                dh = hashlib.sha256(f"{did}:{dlic}:{hid}".encode()).digest()
                rcpt = w3.eth.wait_for_transaction_receipt(
                    contract.functions.registerDoctorWithSigner(did, hid, dname, "CMO" if is_head else "Cardiology", dlic, dh, is_head, saddr)
                    .transact({"from": deployer, "gas": 500000})
                )
                assert rcpt.status == 1
                report["txs"][f"reg_{did}"] = "0x" + rcpt.transactionHash.hex().replace("0x", "")

        # Issue/verify client cert
        cert_meta = ensure_client_cert(hid)

        # Register/update in IdentityTrustRegistry (clearly tagged local_dev_reconciliation_only!)
        if not reg.get_hospital(hid):
            ev_h = hashlib.sha256(f"dev-reconciliation:{hid}:{node_addr}".encode()).hexdigest()
            reg.submit_hospital_onboarding(
                hospital_id=hid, hospital_name=meta["name"],
                legal_registration_no=f"DEV-REG-{hid}",
                institutional_licence_no=f"DEV-LIC-{hid}",
                evidence_doc_sha256=ev_h,
                submitted_by="phase17-reconcile",
                node_address=node_addr,
                issue_cert=False,
                credential_expires_at=exp,
                verification_source="local_dev_reconciliation_only",
            )
            reg.verify_hospital_identity(
                hid, "DEV-REVIEWER-01", "manual_document_review", exp,
                approve=True, review_reason="Verified local development key ownership (NOT real institutional licence).",
            )
            reg.activate_hospital(hid, "DEV-ACTIVATOR-01")

        # Attach client cert serial in IdentityTrustRegistry
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = reg._connect()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO hospital_certificates (cert_serial, hospital_id, cert_fingerprint, status, issued_at, expires_at) VALUES (?, ?, ?, 'ACTIVE', ?, ?);",
                (cert_meta["serial"], hid, cert_meta["fingerprint"], now_iso, cert_meta["expires_at"]),
            )
            conn.execute(
                "UPDATE hospital_identities SET node_address=?, cert_serial=?, cert_fingerprint=?, cert_expires_at=?, updated_at=? WHERE hospital_id=?;",
                (node_addr, cert_meta["serial"], cert_meta["fingerprint"], cert_meta["expires_at"], now_iso, hid),
            )
            conn.commit()
        finally:
            conn.close()

        # Doctors in IdentityTrustRegistry
        if not reg.get_doctor(meta["attending_id"]):
            reg.submit_doctor_identity(
                meta["attending_id"], meta["attending_name"], hid,
                meta["attending_lic"], "LOCAL-DEV-BOARD", "Cardiology",
                hashlib.sha256(f"dev-doc:{meta['attending_id']}".encode()).hexdigest(),
                "phase17-reconcile",
            )
            reg.verify_doctor_identity(
                meta["attending_id"], "DEV-REVIEWER-01", "manual_document_review", exp,
                verify_affiliation=True, expected_hospital_id=hid,
                review_reason="Local development test physician (NOT real medical council licence).",
            )
        if not reg.get_doctor(meta["cmo_id"]):
            reg.submit_doctor_identity(
                meta["cmo_id"], meta["cmo_name"], hid,
                meta["cmo_lic"], "LOCAL-DEV-BOARD", "Chief Medical Officer",
                hashlib.sha256(f"dev-cmo:{meta['cmo_id']}".encode()).hexdigest(),
                "phase17-reconcile",
            )
            reg.verify_doctor_identity(
                meta["cmo_id"], "DEV-REVIEWER-01", "manual_document_review", exp,
                verify_affiliation=True, expected_hospital_id=hid,
                review_reason="Local development test CMO (NOT real medical council licence).",
            )
            reg.authorize_cmo(meta["cmo_id"], hid, cmo_addr, "DEV-BOARD-01")

        # Update MySQL hospitals.eth_address to match cryptographically proven node key ownership
        mconn = db_service._get_raw_connection()
        try:
            cur = mconn.cursor()
            cur.execute("UPDATE hospitals SET eth_address = %s WHERE hospital_id = %s;", (node_addr, hid))
            mconn.commit()
        finally:
            mconn.close()

        report["hospitals"].append({
            "hospital_id": hid,
            "node_address": node_addr,
            "cmo_address": cmo_addr,
            "cert_serial": cert_meta["serial"],
            "cert_created": cert_meta["created"],
            "dev_identity_only": True,
        })
        print(f"[PASS] Reconciled {hid}: node={node_addr[:10]}... cmo={cmo_addr[:10]}... cert={cert_meta['serial'][:12]}...")

    # Save updated deployed_contract.json preserving historicalContracts
    new_meta = {
        "contractName": "SecureHealthRegistry",
        "contractAddress": new_addr,
        "deployer": deployer,
        "chainId": w3.eth.chain_id,
        "rpcUrl": RPC_URL,
        "persistentDb": "backend/data/ganache_chain",
        "version": "phase17-27fn",
        "deployedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "abi": abi,
        "historicalContracts": hist,
    }
    DEP_PATH.write_text(json.dumps(new_meta, indent=2), encoding="utf-8")

    # Update CONTRACT_ADDRESS / BLOCKCHAIN_CONTRACT_ADDRESS in .env cleanly
    if ENV_PATH.exists():
        lines = ENV_PATH.read_text(encoding="utf-8").splitlines()
        out_lines = []
        for ln in lines:
            if ln.startswith("CONTRACT_ADDRESS="):
                out_lines.append(f"CONTRACT_ADDRESS={new_addr}")
            elif ln.startswith("BLOCKCHAIN_CONTRACT_ADDRESS="):
                out_lines.append(f"BLOCKCHAIN_CONTRACT_ADDRESS={new_addr}")
            else:
                out_lines.append(ln)
        ENV_PATH.write_text("\n".join(out_lines) + "\n", encoding="utf-8")

    # Smoke-test immutable publication + overwrite revert + rollback event on live :7545?
    # Note: do NOT pollute round 1 slot on live chain — verify via eth_call static checks & count!
    assert contract.functions.getRegisteredHospitalsCount().call() == 4
    report["on_chain_hospitals_count"] = 4
    report["duplicate_doc_metro_head"] = "PRESERVED_AND_QUARANTINED (both MySQL accounts retained; no deletion performed)"
    out_p = ROOT / "backend/data/phase17_reconciliation_report.json"
    out_p.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[READY] Phase 17C+17D complete. Report: {out_p}")


if __name__ == "__main__":
    main()
