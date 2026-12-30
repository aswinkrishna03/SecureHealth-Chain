"""
SecureHealth Chain - Deploy Smart Contract to Ganache Testnet
Deploys SecureHealthRegistry.sol to http://127.0.0.1:7545
Registers all participating Hospital Nodes and certified Doctor identities on-chain.
"""
import os
import json
import sys
import hashlib

def compute_hospital_hash(hospital_id: str, hospital_name: str, node_id: str) -> str:
    return "0x" + hashlib.sha256(f"HOSPITAL:{hospital_id}:{hospital_name}:{node_id}".encode("utf-8")).hexdigest()


def compute_doctor_hash(doctor_id: str, hospital_id: str, license_number: str, specialty: str) -> str:
    return "0x" + hashlib.sha256(f"DOCTOR:{doctor_id}:{hospital_id}:{license_number}:{specialty}".encode("utf-8")).hexdigest()


def to_b32(val: str) -> bytes:
    clean = val.replace("0x", "").strip()
    if len(clean) == 64:
        try:
            return bytes.fromhex(clean)
        except ValueError:
            pass
    return hashlib.sha256(val.encode("utf-8")).digest()

def deploy():
    print("=" * 70)
    print(" [*] SECUREHEALTH CHAIN: SMART CONTRACT DEPLOYMENT")
    print("=" * 70)

    try:
        from web3 import Web3
    except ImportError:
        print("[!] web3.py is not installed yet. Run: pip install web3")
        return None

    rpc_url = os.environ.get("GANACHE_URL", "http://127.0.0.1:7545")
    w3 = Web3(Web3.HTTPProvider(rpc_url))

    if not w3.is_connected():
        print(f"[!] Cannot connect to Ganache RPC at {rpc_url}")
        print("    Please start Ganache first: run 'blockchain\\start_ganache.bat'")
        return None

    print(f" [PASS] Connected to Ethereum Ganache at {rpc_url}")
    print(f" [*] Current Block Number: {w3.eth.block_number}")
    print(f" [*] Available Accounts:   {len(w3.eth.accounts)}")

    deployer = w3.eth.accounts[0]
    balance = w3.eth.get_balance(deployer)
    print(f" [*] Deployer Account:     {deployer} (Balance: {w3.from_wei(balance, 'ether')} ETH)")

    # Load ABI & Bytecode
    build_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "build"))
    abi_files = [f for f in os.listdir(build_dir) if f.endswith(".abi")]
    bin_files = [f for f in os.listdir(build_dir) if f.endswith(".bin")]

    if not abi_files or not bin_files:
        print("[!] Compiled ABI or BIN not found in build directory.")
        return None

    with open(os.path.join(build_dir, abi_files[0]), "r", encoding="utf-8") as f:
        abi = json.load(f)

    with open(os.path.join(build_dir, bin_files[0]), "r", encoding="utf-8") as f:
        bytecode = f.read().strip()
        if not bytecode.startswith("0x"):
            bytecode = "0x" + bytecode

    print(" [*] Deploying SecureHealthRegistry.sol to Ethereum EVM...")
    ContractFactory = w3.eth.contract(abi=abi, bytecode=bytecode)

    tx_hash = ContractFactory.constructor().transact({"from": deployer, "gas": 5000000})
    print(f" [*] Deployment Tx Hash:   {tx_hash.hex()}")

    tx_receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    contract_address = tx_receipt.contractAddress
    print(f" [SUCCESS] Contract Deployed At Address: {contract_address}")
    print(f" [*] Mined in Block:       #{tx_receipt.blockNumber}")
    print(f" [*] Gas Used:             {tx_receipt.gasUsed}")

    # Initialize Contract Instance
    contract = w3.eth.contract(address=contract_address, abi=abi)

    # 1. Register Multi-Hospital Nodes with UNIQUE Ethereum node addresses (never reusing deployer!)
    _fl_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "fl_core"))
    if _fl_dir not in sys.path:
        sys.path.insert(0, _fl_dir)
    from common import get_public_hospital_identities
    pub_ids = get_public_hospital_identities()
    node_addrs = pub_ids["nodes"]
    cmo_addrs = pub_ids["cmos"]

    print(" [*] Minting Multi-Hospital Registrations on Ethereum (unique nodeAddress per hospital)...")
    hospitals = [
        ("HOSP-METRO-01", "Metro Health General Hospital", compute_hospital_hash("HOSP-METRO-01", "Metro Health General Hospital", "Hospital-Edge-metro-health")),
        ("HOSP-APOLLO-02", "Apollo Healthcare Network", compute_hospital_hash("HOSP-APOLLO-02", "Apollo Healthcare Network", "Hospital-Edge-apollo-health")),
        ("HOSP-ASTER-03", "Aster Medcity Silo", compute_hospital_hash("HOSP-ASTER-03", "Aster Medcity Silo", "Hospital-Edge-aster-medcity")),
        ("HOSP-CITY-04", "City Central Clinic", compute_hospital_hash("HOSP-CITY-04", "City Central Clinic", "Hospital-Edge-city-central")),
    ]
    for hid, hname, hhash in hospitals:
        n_addr = Web3.to_checksum_address(node_addrs[hid])
        tx = contract.functions.registerHospitalWithNode(hid, hname, to_b32(hhash), n_addr).transact({"from": deployer, "gas": 500000})
        w3.eth.wait_for_transaction_receipt(tx)
        print(f"     -> Registered Hospital: {hname} ({hid}) Node: {n_addr} Hash: {hhash[:16]}...")

    # 2. Register Certified Doctors & Head Doctors (unique ECDSA signerAddress per CMO!)
    print(" [*] Minting Doctor Cryptographic Credentials on Ethereum (unique CMO signerAddress)...")
    h_sarah = compute_doctor_hash("DOC-METRO-01", "HOSP-METRO-01", "MD-CARDIO-8821", "Cardiologist")
    h_alex = compute_doctor_hash("DOC-METRO-02", "HOSP-METRO-01", "MD-INT-4412", "General Physician")
    h_marcus = compute_doctor_hash("DOC-METRO-HEAD", "HOSP-METRO-01", "MD-CHIEF-0010", "Chief Medical Officer")
    h_priya = compute_doctor_hash("DOC-APOLLO-01", "HOSP-APOLLO-02", "MD-CARDIO-5510", "Cardiologist")
    h_elena = compute_doctor_hash("DOC-APOLLO-HEAD", "HOSP-APOLLO-02", "MD-CHIEF-0020", "Chief Medical Officer")
    h_lukas = compute_doctor_hash("DOC-ASTER-01", "HOSP-ASTER-03", "MD-CARDIO-7710", "Cardiologist")
    h_hannah = compute_doctor_hash("DOC-ASTER-HEAD", "HOSP-ASTER-03", "MD-CHIEF-0030", "Chief Medical Officer")
    h_david = compute_doctor_hash("DOC-CITY-01", "HOSP-CITY-04", "MD-CARDIO-6610", "Cardiologist")
    h_maya = compute_doctor_hash("DOC-CITY-HEAD", "HOSP-CITY-04", "MD-CHIEF-0040", "Chief Medical Officer")
    ZERO_ADDR = "0x0000000000000000000000000000000000000000"
    doctors = [
        ("DOC-METRO-01", "HOSP-METRO-01", "Dr. Sarah Jenkins", "Cardiologist", "MD-CARDIO-8821", h_sarah, False, ZERO_ADDR),
        ("DOC-2", "HOSP-METRO-01", "Dr. Sarah Jenkins", "Cardiologist", "MD-CARDIO-8821", h_sarah, False, ZERO_ADDR),
        ("DOC-METRO-02", "HOSP-METRO-01", "Dr. Alex Morgan", "General Physician", "MD-INT-4412", h_alex, False, ZERO_ADDR),
        ("DOC-3", "HOSP-METRO-01", "Dr. Alex Morgan", "General Physician", "MD-INT-4412", h_alex, False, ZERO_ADDR),
        ("DOC-METRO-HEAD", "HOSP-METRO-01", "Dr. Marcus Vance (CMO)", "Chief Medical Officer", "MD-CHIEF-0010", h_marcus, True, cmo_addrs["HOSP-METRO-01"]),
        ("DOC-APOLLO-01", "HOSP-APOLLO-02", "Dr. Priya Nair", "Cardiologist", "MD-CARDIO-5510", h_priya, False, ZERO_ADDR),
        ("DOC-5", "HOSP-APOLLO-02", "Dr. Priya Nair", "Cardiologist", "MD-CARDIO-5510", h_priya, False, ZERO_ADDR),
        ("DOC-APOLLO-HEAD", "HOSP-APOLLO-02", "Dr. Elena Rostova (CMO)", "Chief Medical Officer", "MD-CHIEF-0020", h_elena, True, cmo_addrs["HOSP-APOLLO-02"]),
        ("DOC-ASTER-01", "HOSP-ASTER-03", "Dr. Lukas Weber", "Cardiologist", "MD-CARDIO-7710", h_lukas, False, ZERO_ADDR),
        ("DOC-ASTER-HEAD", "HOSP-ASTER-03", "Dr. Hannah Keller (CMO)", "Chief Medical Officer", "MD-CHIEF-0030", h_hannah, True, cmo_addrs["HOSP-ASTER-03"]),
        ("DOC-CITY-01", "HOSP-CITY-04", "Dr. David Chen", "Cardiologist", "MD-CARDIO-6610", h_david, False, ZERO_ADDR),
        ("DOC-CITY-HEAD", "HOSP-CITY-04", "Dr. Maya Patel (CMO)", "Chief Medical Officer", "MD-CHIEF-0040", h_maya, True, cmo_addrs["HOSP-CITY-04"]),
    ]
    for doc in doctors:
        s_addr = Web3.to_checksum_address(doc[7])
        tx = contract.functions.registerDoctorWithSigner(
            doc[0], doc[1], doc[2], doc[3], doc[4], to_b32(doc[5]), doc[6], s_addr
        ).transact({"from": deployer, "gas": 500000})
        w3.eth.wait_for_transaction_receipt(tx)
        role_label = f"Head Doctor (CMO, signer={s_addr[:10]}...)" if doc[6] else f"Doctor ({doc[3]})"
        print(f"     -> Registered {role_label}: {doc[2]} (License: {doc[4]}) on chain")

    # Save to deployed_contract.json (public addresses ONLY — never private keys!)
    output_path = os.path.join(build_dir, "deployed_contract.json")
    deployment_info = {
        "contractName": "SecureHealthRegistry",
        "contractAddress": contract_address,
        "chainId": int(w3.eth.chain_id),
        "transactionHash": tx_hash.hex(),
        "blockNumber": tx_receipt.blockNumber,
        "deployer": deployer,
        "hospitalNodes": node_addrs,
        "cmoSigners": cmo_addrs,
        "rpcUrl": rpc_url,
        "abi": abi
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(deployment_info, f, indent=2)
    print(f" [*] Deployment metadata saved: {output_path}")

    # Update .env
    env_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".env"))
    if os.path.exists(env_path):
        lines = []
        with open(env_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        
        has_contract = False
        has_rpc = False
        new_lines = []
        for line in lines:
            if line.startswith("BLOCKCHAIN_CONTRACT_ADDRESS="):
                new_lines.append(f"BLOCKCHAIN_CONTRACT_ADDRESS={contract_address}\n")
                has_contract = True
            elif line.startswith("GANACHE_URL="):
                new_lines.append(f"GANACHE_URL={rpc_url}\n")
                has_rpc = True
            else:
                new_lines.append(line)
        if not has_contract:
            new_lines.append(f"BLOCKCHAIN_CONTRACT_ADDRESS={contract_address}\n")
        if not has_rpc:
            new_lines.append(f"GANACHE_URL={rpc_url}\n")
        with open(env_path, "w", encoding="utf-8") as f:
            f.writelines(new_lines)
        print(" [*] Updated .env file with active contract address.")

    print("=" * 70)
    print(" [READY] Fully functional multi-hospital smart contract is live on Ethereum blockchain!")
    print("=" * 70)
    return contract_address

if __name__ == "__main__":
    deploy()
