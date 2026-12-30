# Data Flow — SecureHealth Chain

```text
Patient Browser ──HTTPS/HTTP──> Central Server (server.py)
                                    │
         ┌──────────────────────────┼──────────────────────────┐
         ▼                          ▼                          ▼
  MySQL (Auth/Audit)      Hospital SQLite DBs        Ganache EVM (Hashes)
  - users, sessions       - HOSP-METRO-01.db         - unique nodeAddress
  - mfa_challenges        - HOSP-APOLLO-02.db        - unique CMO signer
  - audit_logs            - HOSP-ASTER-03.db         - EHR SHA-256 hashes
  - fl_rounds             - HOSP-CITY-04.db          - ciphertext SHA-256
                          - *_uploads/               - global model hashes
                          - consents, break-glass
                          - RDP privacy budget log

4 Independent Hospital Flower Clients (TLS gRPC + ECDSA Challenge Auth)
  [Local UCI/consented EHR] -> [DP-SGD + RDP] -> [CKKS Encrypt (public ctx)]
  -> [CMO ECDSA Sign] -> [Submit to Ganache from hospital nodeAddress]
  -> [Send ONLY CKKS ciphertext + metadata to Flower Server]
                                    │
                                    ▼
Flower Central Server:
  1. Reject duplicates & plaintext updates
  2. Recompute ciphertext SHA-256
  3. Verify hospital ECDSA challenge signature vs on-chain nodeAddress
  4. Verify CMO ECDSA approval signature vs on-chain signerAddress
  5. Enforce 4-point live EVM check + strict quorum (>= 4 distinct hospitals)
  6. Homomorphic weighted FedAvg over ciphertexts -> aggregate-only decrypt
  7. Publish global model hash on Ganache + archive version + save manifest
  8. Redistribute global parameters -> each hospital verifies hash & persists locally
```

**Data boundary:** Raw EHRs, names, addresses, reports, and individual vitals never leave the originating hospital DB during FL training.
