# System Architecture (Actual Implemented State)

## Components
- **Web UI (`backend/static/index.html`):** Single-page clinical interface served directly by `backend/server.py`, includes `html5-qrcode@2.3.8` webcam scanner. *(Note: `frontend/` React Vite app exists separately and is NOT yet consolidated as the primary served UI.)*
- **Central API Server (`backend/server.py`):** Python stdlib `ThreadingTCPServer` (not Flask; `backend/app.py` is deprecated legacy). Enforces PBKDF2-SHA256 auth, DB sessions, `HttpOnly; SameSite=Strict` cookies, TOTP 2FA, CSRF exact-origin checks, RBAC, and hospital-level ABAC.
- **Central Identity DB (MySQL):** `hospitals`, `users`, `user_sessions`, `mfa_challenges`, `password_reset_tokens`, `audit_logs`, `edge_model_updates`, `fl_rounds`.
- **Per-Hospital Isolated DBs (`backend/data/hospitals/<hospital_id>.db`):** One SQLite WAL database + `*_uploads/` directory per hospital containing `ehr_records`, `ehr_versions`, `patient_profiles`, `patient_reports`, `patient_consents`, `break_glass_events`, `privacy_budget_log`, `adopted_global_models`, and `local_training_samples`.
- **Flower FL Network (`fl_core/`):** 1 central `StrictVerifiedCKKSFedAvg` server (`127.0.0.1:8085`, TLS gRPC) + 4 independent hospital `HospitalFlowerClient` processes communicating TenSEAL CKKS ciphertexts + ECDSA challenge-response auth + real CMO ECDSA approvals.
- **Blockchain (`blockchain/`):** `SecureHealthRegistry.sol` (Shanghai EVM target) on local Ganache (`127.0.0.1:7545`). Stores only SHA-256 identity/EHR/model hashes, unique node/CMO addresses, and replay protection.
- **Observability:** `GET /api/health` and `GET /api/readiness` (zero PHI).
