# Federated Learning Protocol

## Canonical Model & Preprocessing (`fl_core/common.py`)
- **Model:** 13-feature logistic regression (14 float64 parameters: 13 coefficients + intercept).
- **Features:** `age_z, sex, cp_typical, cp_atypical, cp_nonanginal, cp_asymptomatic, trestbps_z, chol_z, fbs, restecg, thalach_z, exang, oldpeak_z`.
- **Normalization:** Fixed public clinical medians/scales (prevents cross-hospital leakage).

## Round Lifecycle
1. Server generates fresh CSPRNG `challenge_nonce` (`configure_fit`).
2. Each hospital loads strictly its own SQLite DB (`local_training_samples` + consented labeled `ehr_records`).
3. Client runs DP-SGD (`clip_norm=1.0`, full-batch replacement sensitivity `2C/N`, CSPRNG Gaussian noise calibrated via RDP) and persists its full `rdp_vector` in `privacy_budget_log`.
4. Client encrypts the 14-param vector with **`ckks_public.ctx` only** (`poly_modulus_degree=8192`, `coeff_mod_bit_sizes=[60,40,40,60]`, `scale=2^40`).
5. Client computes `ciphertext_hash = SHA-256(ct_bytes)` and signs:
   - CMO EIP-191 ECDSA approval over `(chainId, contract, round, hospitalId, doctorId, headDoctorId, ciphertextHash)`.
   - Client ECDSA challenge signature over `(nonce, round, hospitalId, doctorId, ciphertextHash)`.
6. Client submits `submitVerifiedModelUpdateSigned(...)` to Ganache **from its own unique `nodeAddress`**.
7. Server verifies non-duplicate hospital, CKKS format, ciphertext SHA-256, ECDSA client auth vs on-chain `nodeAddress`, ECDSA CMO sig vs on-chain `signerAddress`, 4-point live EVM gate, and **strict quorum (`>= 4` distinct hospitals)**.
8. Server performs homomorphic weighted sum on ciphertexts (`ckks_homomorphic_fedavg`), decrypts only the aggregate vector, publishes hash on Ganache, archives `fl_core/models/global_round_<N>.json`, writes `fl_core/last_flower_run.json`, and distributes weights back to clients to verify & persist locally.
