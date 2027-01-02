# SecureHealth Chain
**A Lightweight Blockchain-Based Federated Learning Platform for Secure Health Records (EPP-BCFL)**

> **Authors**: Aswin Krishna N S, Aquil V K, Arjun M U, John Antony  
> **Domain**: Privacy-Preserving Health Informatics, Distributed Federated Learning & Live Blockchain Ledgers

---

## Production infrastructure

See the [hospital deployment runbook](docs/PRODUCTION_DEPLOYMENT.md) for the isolated Linux stack, secret files, release checks, monitoring and rollback. Live use requires external services, site approval and an independently verified recovery plan.

## Single-hospital staging

Review the [integration and rollout notes](docs/INTEGRATION_FIXES.md) for staff access, session expiry, clinical scheduling and WSGI deployment.

See [Phase 1 hospital isolation and enrollment](docs/SITE_DEPLOYMENT.md) for the opt-in, new-volume workflow, test commands and release limits. Existing installations stay in their current mode. Do not point site provisioning at an existing hospital or a shared schema.

See [Phase 2 clinical writes and recovery](docs/PHASE2_RECOVERY.md) for retry-safe submissions, the administrator queue and encrypted backup drills. Restored sites remain quarantined pending independent review.

## 1. Grounding in Recent Research (The EPP-BCFL Paper)

This project is directly designed and implemented around the breakthrough research publication:
> **"Blockchain-enabled federated learning with edge analytics for secure and efficient electronic health records management"**  
> *Munusamy S. & Jothi K. R.*  
> **Scientific Reports (Nature Portfolio)**, 2025 (15:27524). [DOI: 10.1038/s41598-025-12225-x]

### Translation of Research into SecureHealth Chain

| EPP-BCFL Research Concept | Research Paper Specification | SecureHealth Chain Implementation |
| :--- | :--- | :--- |
| **Edge Nodes Layer** | Local model training on private node datasets without sharing raw patient records. | Doctors train on-device neural models on local hospital EHR vitals. Raw clinical data never leaves the hospital edge silo. |
| **Differential Privacy (DP-SGD)** | Per-example gradient clipping ($C=1.0$), calibrated Gaussian noise ($\xi \sim \mathcal{N}(0, \sigma^2)$), and Rényi DP accounting. | Local training clips gradients and injects Gaussian noise based on privacy budget $\epsilon \in [0.2, 3.0]$ and $\delta = 10^{-5}$, mathematically preventing membership inference and reconstruction attacks. |
| **Blockchain Smart Contract Ledger** | Tamper-proof auditing and decentralized update verification. | Fully connected live Ethereum blockchain (Ganache RPC: `http://127.0.0.1:7545`) executing `SecureHealthRegistry.sol` via `web3.py`. Records real mined blocks and transactions for EHR integrity and model updates. |
| **Central Verification Gate** | Cryptographic verification of edge updates prior to aggregation. | Central Server checks the hospital's digital identity and verifies the incoming model update hash against on-chain smart contract commitments before admitting it into the global pool. |
| **Federated Averaging (FedAvg)** | Sample-count weighted parameter aggregation across verified nodes. | Aggregates verified model updates from multiple hospital nodes (e.g. Apollo, Aster, City General, Metro Health), publishes the Global Model on-chain, and broadcasts updated weights to all edge nodes. |
| **Clinical Integrity & Verification** | Tamper-evident verification of medical records without exposing patient data. | Canonical SHA-256 fingerprints sealed on-chain. Dynamic QR verification allows doctors and patients to instantly detect any unauthorized tampering. |

---

## 2. End-to-End System Architecture

```
                    +------------------------------------+
                    |     RESPONSIVE HEALTHCARE PORTAL   |
                    | [Admin]     [Doctor]     [Patient] |
                    +-----------------+------------------+
                                      | HTTP REST (JSON-RPC)
                    +-----------------v------------------+
                    |    Python Backend Application API  |
                    | (Port 5000: Auth, EHR, FL Engine)  |
                    +--------+------------------+--------+
                             |                  |
            +-----------------v----+      +------v-------------------+
            |  MySQL / MariaDB     |      | Live Ethereum Blockchain |
            |  Persistent Storage  |      | Ganache Testnet (RPC:7545|
            |  Users, EHR, Audits  |      | SecureHealthRegistry.sol |
            +----------------------+      +--------------------------+
                                                     ^
                                                     | Model Update Hashes
            +-----------------------------------------+--------------+
            |      MULTI-HOSPITAL FEDERATED LEARNING SUBSYSTEM       |
            |                                                        |
            | [Hospital Node 1]   [Hospital Node 2]   [Doctor Silo]  |
            |  PyTorch/SKL + DP    PyTorch/SKL + DP    DP-SGD Edge   |
            |         \                  |                 /         |
            |          +-----------------+----------------+          |
            |                            |                           |
            |       [Central Server FL Coordinator & Gate]           |
            |      (On-Chain Hash Verification + FedAvg Broadcast)   |
            +--------------------------------------------------------+
```

### The 4 Core Modules:

1. **Module 1: Role-Based Authentication & Persistent EHR Records**:
   - Distinct portals for **Admin**, **Doctor**, and **Patient**.
   - Backed by persistent **MySQL / MariaDB** with transparent in-memory fallback.
   - Doctor records patient vitals: resting blood pressure, cholesterol, max heart rate, blood glucose, oxygen saturation.

2. **Module 2: Doctor Edge Node & Privacy-Preserving DP-SGD Training**:
   - The doctor trains a neural disease prediction model directly inside the hospital edge silo.
   - **Zero-knowledge clinical privacy**: Raw patient data never leaves the hospital node.
   - Enforces Differential Privacy via gradient clipping ($C=1.0$) and calibrated Gaussian noise perturbation ($\epsilon=1.0, \sigma=0.2422$).
   - Generates a cryptographic SHA-256 model update fingerprint.

3. **Module 3: Ethereum Smart Contract & Central Verification Gate**:
   - Doctor pushes the model update hash to the Ethereum smart contract (`submitModelUpdate`).
   - The Central Server receives incoming updates from multiple hospitals (Apollo, Aster Medcity, City Central, Metro Health).
   - **Verification Gate**: Central Server cryptographically verifies each hospital's update hash against on-chain smart contract state before accepting it.
   - **Central Aggregation (FedAvg)**: Merges verified hospital weights into a new Global Disease Risk Prediction Model.
   - Publishes the Global Model hash on-chain (`publishGlobalModel`) and broadcasts updated weights to all edge nodes.

4. **Module 4: AI Risk Inference & Tamper-Evident QR Verification**:
   - Doctor and patient portals use the synchronized Global Model for heart disease and diabetes risk scoring.
   - Dynamic QR codes encode record UUID and cryptographic hash reference.
   - Instant tamper detection flags any altered records against on-chain smart contract records.

---

## 3. Technology Stack

- **Frontend**: Responsive Single-Page Application (HTML5, TailwindCSS, Heroicons, QR reader, Charting).
- **Backend**: Python 3.11, HTTP Server, Web3.py, Scikit-learn, NumPy, PyCryptodome, QRCode.
- **Relational Database**: MySQL 8.0 / MariaDB 10.4+ (Default database: `securehealth_db`, port 3306).
- **Blockchain Testnet**: Ganache CLI / GUI (RPC: `http://127.0.0.1:7545`, Network ID: `5777`, Chain ID: `1337`).
- **Smart Contract**: Solidity 0.8.20 compiled to Shanghai EVM (`SecureHealthRegistry.sol` deployed at `0x5f18C8CF1b857ec272B4357C0736b60E61324cd1`).

---

## 4. Fresh Device Quickstart

Read the [production readiness review](docs/PRODUCTION_READINESS.md) for deployment prerequisites, tested device sizes and open release criteria.

Use a clean clone and a private **development** database. Keep patient data out of this setup. Python serves the portal from `backend/static`.

1. Install Python 3.11+ with pip, Node.js and npm, Ganache (`npm install -g ganache`), and a local MySQL server. Python 3.11 is the tested version. Check TenSEAL wheel availability for your OS and CPU.
2. In a virtual environment at the repository root, run `python -m pip install -r backend/requirements.txt`. Preview setup and create your local configuration using one of these wrappers.

**Windows PowerShell**
```powershell
.\scripts\setup.ps1 --dry-run
.\scripts\setup.ps1 --skip-mysql --skip-ganache
```

**macOS and Linux**

```sh
sh scripts/setup.sh --dry-run
sh scripts/setup.sh --skip-mysql --skip-ganache
```

The wrappers call `scripts/bootstrap_dev.py`. The `--dry-run` option previews changes. The `--check-only` option exits 1 for incomplete checks. Both modes avoid project and database writes. Local connections are checked unless skipped. Unsafe settings stop setup with exit 2. Never use this tool for staging or production.

3. Review the generated `.env` privately. Keep both modes set to `development` and leave demo seeding, mnemonic and CMO autosigning disabled. Set `MYSQL_HOST` to loopback and configure `MYSQL_PORT`, `MYSQL_DATABASE`, `MYSQL_USER` and `MYSQL_PASSWORD` for a dedicated schema account. Grant schema-scoped privileges including CREATE and ALTER for service initialization. Existing files are preserved. `backend/.env` takes precedence over the root file and shell variables override file values. Restore the original keys and configuration for existing installations.
4. Start loopback Ganache with private development accounts and persistent storage. Set `GANACHE_URL` (default `http://127.0.0.1:7545`). On a **new** chain, deploy the Solidity registry from `blockchain/contracts/SecureHealthRegistry.sol` using the matching `blockchain/build/SecureHealthRegistry.abi` and `.bin` artifacts. Verify deployment receipt status 1 and contract code. Configure `blockchain/build/deployed_contract.json` locally with the resulting `contractAddress`, `deployer`, `chainId` and `abi`. Preserve existing deployment history and keep machine-specific changes out of commits. The legacy `deploy_to_ganache.py` registers example institutions, so avoid it on an unseeded network.
5. Run `python scripts/bootstrap_dev.py` and then `python scripts/bootstrap_dev.py --check-only`. Setup creates missing tables from `backend/schema.sql`, CA/server credentials, four development hospital client pairs and separated CKKS contexts. Restore incomplete sets from backup. The hospital dry-run and identity checks use a temporary registry snapshot with public address metadata and read-only MySQL queries. Setup never registers hospitals, sends transactions or creates accounts.
6. Only on a **new empty database**, privately set `BOOTSTRAP_ADMIN_EMAIL` and a strong unique `BOOTSTRAP_ADMIN_PASSWORD` in the server process environment. Start `python backend/server.py`. After the account is persisted, remove both variables and restart. Never point these settings at an existing account. Open http://127.0.0.1:5000. The `/api/health` endpoint checks liveness. The `/api/readiness` endpoint can return 503 until the database, registry, Flower TLS files and a hash-checked global research model are available.
7. `SERVER_HOST` defaults to `127.0.0.1`. Central containers bind to `0.0.0.0` inside Docker so Nginx can reach `central:5000`. Keep laptop runs on loopback. See `python scripts/local_https_proxy.py --help` for local TLS options.

Git ignores `.env`, `.env.local`, `backend/data/` (databases, reports, backups and keystores), `backend/static/qrcodes/`, `fl_core/certs/`, local model archives, `deploy/tls/` and `mission-window/`. Ignore rules do not untrack existing files. See [known limitations](docs/KNOWN_LIMITATIONS.md) before deployment.

### Optional isolated demo

Use an isolated local checkout and disposable database. The commands below are for Windows Command Prompt. The test credentials are enabled only by explicit development settings. See [portal setup](docs/PORTAL.md) for the staging and production requirements.

```cmd
set SHC_ENV=development
set SECUREHEALTH_ENV=development
set DISABLE_DEMO_SEED=0
set ENABLE_DEMO_SEED=1
set ALLOW_DEV_MNEMONIC=1
python backend/server.py
```

Open http://127.0.0.1:5000 in a browser. Demo accounts follow.

- **Doctor Portal**: `doctor@securehealth.org` / `doctor`
- **Patient Portal**: `patient@securehealth.org` / `patient`
- **Admin Portal**: `admin@securehealth.org` / `admin`

---

### Integration tests
To verify live on-chain transactions, smart contract execution, DP-SGD edge training, and FedAvg aggregation:
```cmd
python backend/test_blockchain_fl_e2e.py
```

---

## 5. Live Demonstration Workflow

1. **Doctor Collects Patient Vitals Privately**:
   - Sign in as **Doctor** (`doctor@securehealth.org` / `doctor`).
   - Navigate to **"Clinical Records & Sealing"** to register patient diagnosis and vitals.
   - The EHR SHA-256 fingerprint is immediately mined on the Ethereum blockchain (`registerEHR`).
2. **Doctor Trains Model on Private Edge Node**:
   - Navigate to **"Private Edge FL Training"** (`tab-doctor-edge-fl`).
   - Click **"⚡ Train Local Model & Apply Differential Privacy"**.
   - Notice the DP-SGD noise injected ($\epsilon=1.0, \sigma=0.2422$) and the generated SHA-256 model update hash.
   - Raw patient data remains strictly inside the hospital node.
3. **Doctor Pushes Update to Blockchain & Central Server**:
   - Click **"🚀 Push Model Update to Central Server & Blockchain"**.
   - The model update hash is anchored on Ethereum Ganache (`submitModelUpdate`) with a real transaction hash and block number.
4. **Central Server Verifies Hospital Hashes & Runs FedAvg**:
   - Sign in as **Admin** (`admin@securehealth.org` / `admin`).
   - Open **"Federated Learning Coordinator"** (`tab-fl`).
   - View the **"Incoming Hospital Model Updates & Central Verification Gate"**:
     - See updates from Apollo, Aster, City Central, and Metro Health.
     - Each update displays: `🟢 VERIFIED AUTHENTIC & ACCEPTED`.
   - Click **"🚀 Run FedAvg & Broadcast Global Model"**.
   - FedAvg aggregates the verified hospital updates into a new Global Model.
   - The Global Model is published on Ethereum (`publishGlobalModel`) and broadcast back to all hospitals.
5. **On-Chain Block Explorer**:
   - Open **"Blockchain Explorer"** (`tab-blockchain`).
   - Inspect the real mined Ethereum blocks, transaction hashes, gas consumption, and smart contract executions.
