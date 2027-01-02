"""Deploy the registry to a disposable loopback Ganache and interrupt real writes."""
import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
from contextlib import closing

from web3 import Web3
import test_clinical_journal as fixtures


def run(root, url):
    repo = Path(__file__).resolve().parents[1]
    os.environ.update(SHC_ENV="test", SECUREHEALTH_ENV="test", SHC_SITE_ID="", SHC_SITE_STORE_ID="",
                      KMS_MASTER_KEK=secrets.token_hex(32), ENABLE_DEMO_SEED="0", DISABLE_DEMO_SEED="1",
                      MYSQL_PORT="1", GANACHE_URL=url, NO_PROXY="127.0.0.1,localhost")
    for name in ("backend/services", "fl_core"):
        (root / name).mkdir(parents=True)
        for file in (repo / name).glob("*.py"):
            shutil.copyfile(file, root / name / file.name)
    w = Web3(Web3.HTTPProvider(url))
    owner, node, signer = w.eth.accounts[:3]
    build = repo / "blockchain/build"
    abi = json.loads((build / "SecureHealthRegistry.abi").read_text())
    bytecode = (build / "SecureHealthRegistry.bin").read_text().strip()

    def send(fn):
        tx = fn.transact({"from": owner, "gas": 7500000})
        receipt = w.eth.wait_for_transaction_receipt(tx)
        assert receipt.status == 1
        return receipt

    address = send(w.eth.contract(abi=abi, bytecode=bytecode).constructor()).contractAddress
    contract = w.eth.contract(address=address, abi=abi)
    test_hash = Web3.keccak(text="test fixture")
    send(contract.functions.registerHospitalWithNode("TEST-H", "Test", test_hash, node))
    send(contract.functions.registerDoctorWithSigner("TEST-D", "TEST-H", "Test", "Test",
                                                       "TEST-ONLY", test_hash, False, signer))
    manifest = root / "blockchain/build/deployed_contract.json"
    manifest.parent.mkdir(parents=True)
    manifest.write_text(json.dumps(dict(contractAddress=address, abi=abi, deployer=owner, chainId=w.eth.chain_id)))
    sys.path.insert(0, str(root / "backend"))
    from services import clinical_journal as journal, anchor_worker as worker
    from services.blockchain_ledger import blockchain_ledger as ledger
    from services.crypto_service import calculate_ehr_hash
    from services.hospital_db_manager import hospital_db_manager as manager
    fixtures.journal, fixtures.calculate_ehr_hash = journal, calculate_ehr_hash
    hid, target = fixtures.HID, ledger.ehr_target()
    fixtures.create(manager, target=target)
    job = worker.claim(manager, hid, lambda: 10)
    initial = w.eth.block_number

    def interrupt(tx):
        assert w.eth.get_transaction_receipt(tx).status == 1
        raise InterruptedError("Power loss before recording transaction hash")

    try:
        worker.submit_or_find(ledger, job, interrupt)
    except InterruptedError:
        pass
    else:
        raise AssertionError("Crash injection did not run")
    fixtures.correct(manager, target=target)
    # Confirm the second version while the first version still has an outstanding lease.
    assert worker.run_one(manager, hid, ledger, clock=lambda: 20)
    v2 = manager.list_ehrs(hid)[0]
    assert v2["version"] == 2 and ledger.confirm_ehr_anchor(v2)
    assert worker.run_one(manager, hid, ledger, clock=lambda: 300)
    assert w.eth.block_number == initial + 2
    assert not worker.run_one(manager, hid, ledger)
    assert worker.queue_info(manager, hid)["counts"] == {"confirmed": 2}
    versions = manager.get_ehr_versions(hid, v2["record_uuid"])
    assert versions[0]["blockchain_tx_hash"] != versions[1]["blockchain_tx_hash"]
    assert v2["blockchain_tx_hash"] == manager.list_ehrs(hid)[0]["blockchain_tx_hash"]
    print("PASS recovered an existing mined event after a crash with no duplicate transaction")
    print("PASS out-of-order receipts kept both versions and the newest QR transaction distinct")
    assert not ledger.confirm_ehr_anchor(dict(v2, doctor_ref="OTHER"))
    assert not ledger.confirm_ehr_anchor(dict(v2, hospital_id="OTHER"))
    assert not ledger.confirm_ehr_anchor(dict(v2, version=1))
    fixtures.create(manager, rid="WRONG-NET", key="request-2", target=(target[0]+1, address))
    worker.run_one(manager, hid, ledger)
    assert worker.queue_info(manager, hid)["jobs"][0]["reason"] == "deployment_mismatch"
    assert w.eth.block_number == initial + 2
    print("PASS mismatched hospital, doctor, version and chain rejected")
    row = dict(fixtures.fixture(), record_uuid="REVERTED")
    journal.store(manager, hid, fixtures.ACTOR, "UNKNOWN", row, "create", (None, "test"), target, "initial")
    worker.run_one(manager, hid, ledger)
    with closing(manager._connect(hid)) as db:
        failed = db.execute("SELECT * FROM clinical_writes WHERE record_uuid='REVERTED'").fetchone()
        assert failed["reason"] == "reverted" and w.eth.get_transaction_receipt(failed["tx"]).status == 0
    assert manager.get_ehr(hid, "REVERTED")["blockchain_tx_hash"] is None
    print("PASS status 0 remains unanchored and flagged for review")
    manager.save_report(hid, "RPT-TEST", 4, "test.txt", b"Unidentified fixture", "text/plain",
                        "Other", "", 4, delivery=((None, "fixture"), "", target))
    assert not worker.run_one(manager, hid, ledger)
    manager.review_patient_report(hid, "RPT-TEST", "TEST-D", "Test", reviewer_user_id=17)
    assert worker.run_one(manager, hid, ledger)
    report = manager.get_report_file(hid, "RPT-TEST")[0]
    assert ledger.confirm_ehr_anchor(dict(report, record_hash=report["file_hash"],
                                         record_uuid="RPT-TEST", doctor_ref="TEST-D")) is True
    print("PASS encrypted patient upload stayed local until clinician review, then matched the receipt")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run tests without optimization.")
    parser = argparse.ArgumentParser()
    parser.add_argument("--ganache-module", default="ganache")
    args = parser.parse_args()
    node = """const srv=require(process.argv[1]).server({logging:{quiet:true}});
srv.listen(0,'127.0.0.1').then(()=>console.log(srv.address().port));"""
    with tempfile.TemporaryDirectory() as tmp:
        proc = subprocess.Popen(["node", "-e", node, args.ganache_module], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL)
        try:
            port = int(proc.stdout.readline())
            run(Path(tmp), f"http://127.0.0.1:{port}")
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(10)
