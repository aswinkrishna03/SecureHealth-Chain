# Federated Learning Protocol

## Canonical Model & Preprocessing (`fl_core/common.py`)
- **Model:** 13-feature logistic regression (14 float64 parameters: 13 coefficients + intercept).
- **Features:** `age_z, sex, cp_typical, cp_atypical, cp_nonanginal, cp_asymptomatic, trestbps_z, chol_z, fbs, restecg, thalach_z, exang, oldpeak_z`.
- **Normalization:** Fixed public clinical medians/scales (prevents cross-hospital leakage).

## Round Lifecycle (Phase 14 — Genuine mTLS + Strict CMO + Dynamic Identity)
1. **Dynamic discovery:** `fl_core/run_flower_network.py` queries `IdentityTrustRegistry.discover_active_verified_hospitals()` and `GovernanceService.get_quorum_policy()` (no hardcoded 4-hospital cap).
2. **Dynamic identity resolution:** Each `HospitalFlowerClient` resolves `(node_address, cert_serial, doctor_id, head_doctor_id, cmo_signer_address)` directly from `IdentityTrustRegistry.resolve_hospital_fl_identities()` (no `HOSPITAL_IDENTITIES` map).
3. **Genuine gRPC mutual TLS:** `fl_core/mtls_transport.py` enforces `grpc.ssl_server_credentials(..., require_client_auth=True)` and `grpc.ssl_channel_credentials(root_certificates, private_key, certificate_chain)`. `MutualTLSAuthInterceptor` verifies the OpenSSL-authenticated X.509 peer cert against `IdentityTrustRegistry.is_certificate_authorized()` on every RPC and binds `peer -> (hospital_id, cert_serial)`.
4. **Fresh challenge & TTL:** Server generates CSPRNG `challenge_nonce` + `update_expires_at` (`300s` TTL) in `configure_fit`.
5. **Local DP-SGD & CKKS encryption:** Hospital loads strictly its own SQLite DB, trains DP-SGD, persists its `rdp_vector` in `privacy_budget_log`, and encrypts the 14-param vector with **`ckks_public.ctx` only**.
6. **Signatures:** Client produces:
   - Standard Solidity-compatible CMO EIP-191 ECDSA approval (`chainId, contract, round, hospitalId, doctorId, headDoctorId, ciphertextHash`).
   - Extended CMO approval binding (`node_address, challenge_nonce, update_expires_at`).
   - Client ECDSA challenge signature over `(nonce, round, hospitalId, doctorId, ciphertextHash)`.
7. **Strict fail-closed server validation:** `StrictVerifiedCKKSFedAvg.validate_and_filter_updates()` verifies no leaked private keys, mTLS peer cert matches claimed `hospital_id`, fresh nonce + `update_id`, CKKS format & SHA-256, live `IdentityTrustRegistry` hospital/node/cert authorization, ECDSA client auth, **mandatory** `verify_cmo_authorization_detailed()` (missing/unverified/expired/revoked/cross-hospital CMOs always rejected), standard + extended CMO ECDSA signatures, live 4-point on-chain gate, and **only then** atomically binds the update via `BEGIN IMMEDIATE` `bind_and_check_update_replay()` so failed checks never poison the replay DB.
8. **Homomorphic FedAvg & distribution:** Server aggregates ciphertexts (`ckks_homomorphic_fedavg`), decrypts only the aggregate, anchors the hash on Ganache, archives `fl_core/models/global_round_<N>.json`, writes `fl_core/last_flower_run.json`, and distributes weights back to clients to verify & persist locally.

## Readiness Tiers
- **Implemented in source code:** Genuine gRPC mTLS, strict CMO auth, cert rotation/revocation/overlap, dynamic identity resolution, atomic replay guard, bootstrap onboarding script.
- **Tested using mocks:** Offline `_StubLedger` EVM checks inside `test_phase11_governance.py`, `test_phase12_identity_registry.py`, `test_phase13_runtime_enforcement.py`, and `test_phase14_identity_security.py`.
- **Tested using local infrastructure:** Real OpenSSL/gRPC mTLS handshakes in `test_phase14_identity_security.py`; live MySQL/Ganache probes reported separately.
- **Tested across independent hospital machines:** Not yet performed.
- **Production readiness:** Not production-ready (requires HSM/KMS, external CA/PKI, live NMC/ABDM APIs, ClamAV, SQLCipher, multi-host deployment, and regulatory/clinical validation).
