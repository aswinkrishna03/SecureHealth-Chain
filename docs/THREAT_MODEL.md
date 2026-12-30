# Threat Model — SecureHealth Chain

| Threat Vector | Current Mitigation | Residual Risk / Gap |
|---|---|---|
| Malicious hospital client | ECDSA challenge-response vs on-chain `nodeAddress`; CKKS required; replay protection; strict quorum | No Byzantine-robust aggregation (e.g., Krum/trimmed mean) yet |
| Compromised doctor account | PBKDF2-SHA256, lockout, TOTP 2FA, hospital-scoped ABAC, cannot self-approve updates | Admin-level doctor suspension API still pending UI |
| Compromised CMO key | Unique per-CMO Ethereum signer (`ecrecover`), EIP-2 low-`s`, bound to round/doc/hosp/hash | Dev CMO keys coexist in `fl_core/certs/`; production requires HSM/hardware token |
| Malicious central administrator | Central FL server receives only DP-noised CKKS ciphertexts; cannot read raw SQLite EHRs in multi-host mode | Single-host dev setup co-locates SQLite DBs & CKKS secret key |
| Model poisoning | Quorum + CMO ECDSA + live EVM gate + archive/rollback | No automated gradient-norm/poisoning anomaly detector |
| Gradient / update leakage | Per-example L2 clipping, Gaussian noise, persisted RDP accounting | Exact sample counts & held-out metrics are not DP-protected |
| Replay attacks | `committedModelHashes` on-chain + per-round CSPRNG `challenge_nonce` + `run_id` manifest | Cross-session nonce store only in-memory inside active Flower server |
| Blockchain manipulation | `onlyOwner` registration, unique node/CMO addresses, `msg.sender` checks | Local Ganache is single-node dev chain; needs PoA/consortium chain in prod |
| Database compromise | PBKDF2 passwords, SHA-256 session tokens, AES-256-GCM MFA secrets & `.shbak` backups | SQLite DB files themselves are not yet encrypted at rest (e.g., SQLCipher) |
| Network interception | TLS gRPC on Flower; Nginx HTTPS template for web | Native gRPC client-cert mTLS not enforced by deprecated `start_server` |
| Insider access | RBAC/ABAC, break-glass justification + append-only log, audit trail | Needs external immutable SIEM log shipping |
| Regulatory risk (India DPDP/ABDM) | Consent table gates labeled EHR training; audit trail; data minimization | **Requires formal legal, DPO, and clinical governance review** |
