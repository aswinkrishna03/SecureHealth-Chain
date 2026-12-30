# Testing and Validation

## Automated Test Suites
1. **`python backend\test_remediation_suite.py`** (7 security & FL negative suites):
   - Unique 9 Ethereum identities (deployer + 4 nodes + 4 CMO signers).
   - Forged / cross-hospital / wrong-round / wrong-doctor / wrong-hash / tampered CMO ECDSA rejection.
   - Hospital identity spoofing & replayed challenge-nonce rejection.
   - Plaintext updates, tampered CKKS ciphertexts, duplicate hospitals, incomplete quorum (`< 4`) rejection.
   - Offline Ganache signed-submission refusal.
   - True cumulative RDP privacy accounting (`r1+r2 RDP < naive sum`).
   - Honest `risk_model.py` (`simulation_only` flagged `NOT Federated`; no fake CV metrics).
2. **`python backend\test_product_platform.py`** (platform governance & backup suites):
   - Patient consent persistence + consent-gated local training inclusion.
   - Break-glass emergency access justification validation + append-only log + isolation.
   - AES-256-GCM encrypted backup & restore round-trip + wrong-key + tamper rejection.
   - Sensitivity, specificity, Brier calibration, confusion matrix, and subgroup fairness math.
   - Global model archive, SHA-256 verified rollback, and corrupted-snapshot refusal.
3. **`python backend\test_multihospital_flow.py`** (live server + MySQL + Ganache API suite).
4. **Syntax & CI (`.github/workflows/ci.yml`):** `py_compile`, `node --check` on inline JS, Solidity compile (`compile_contract.py`).

## Test Boundary Note
Local suites run without real patient data. Multi-host WAN failover, load testing, penetration testing, and clinical validation remain pending before production use.
