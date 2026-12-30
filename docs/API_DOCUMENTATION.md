# API Documentation (Active `backend/server.py` Endpoints)

## Health & Observability
- `GET /api/health` — Liveness probe (no PHI, no auth).
- `GET /api/readiness` — MySQL, Ganache, global-model hash, and TLS cert readiness (no PHI).

## Authentication & Sessions
- `POST /api/auth/login` — PBKDF2 login with rate-limit/DB lockout + optional TOTP MFA challenge.
- `POST /api/auth/register` — Public patient registration with strong password policy.
- `POST /api/auth/logout`, `GET /api/auth/me`, `GET /api/auth/sessions`, `POST /api/auth/sessions/revoke-others`.
- `POST /api/auth/mfa/{verify-login,setup,enable,disable}`.
- `POST /api/auth/{change-password,forgot-password,reset-password}`.

## Hospitals & Admin Management
- `GET /api/hospitals/list` (auth), `GET /api/hospitals/databases` (admin metadata only).
- `POST /api/hospitals/register`, `POST /api/hospitals/assign-doctor`, `POST /api/hospitals/assign-head-doctor` (admin).
- `POST /api/backup/hospital` (admin) — AES-256-GCM `.shbak` encrypted backup.
- `GET /api/admin/stats` (admin) — Live Ganache & DB stats.

## Patient Portal & EHRs (Hospital-Isolated SQLite)
- `GET /api/ehr/list`, `POST /api/ehr/create` (doctor), `POST /api/ehr/update` (doctor), `GET /api/ehr/versions`.
- `GET/POST /api/patient/profile`, `GET /api/patient/reports`, `POST /api/patient/reports/upload`, `GET /api/reports/download/<uuid>`.
- `GET/POST /api/patient/consent` — Manages `research_consent` & `record_sharing_consent`.
- `POST /api/doctor/break-glass` (doctor, ≥15-char justification), `GET /api/cmo/break-glass-events` (CMO).

## Federated Learning, Models & Risk Screening
- `GET /api/doctor/verify-credentials` (doctor), `GET /api/doctor/fl-edge-info` (doctor), `GET /api/doctor/apply-global-model` (doctor).
- `POST /api/doctor/train-local-model` (doctor, held-out val + RDP persist).
- `GET /api/doctor/pending-updates` (CMO), `POST /api/doctor/approve-edge-update` (CMO only, 403 for non-CMO).
- `POST /api/doctor/push-model-update` (doctor, requires CMO approval + live 4-point gate).
- `GET /api/fl/incoming-updates` (hospital-scoped for doctors), `GET /api/fl/models`, `POST /api/fl/models/rollback` (admin).
- `POST /api/fl/aggregate-verified` (admin), `POST /api/fl/run-flower-network` (admin, launches real 5-process TLS+ECDSA+CKKS Flower + verifies fresh manifest & chain hash).
- `GET /api/fl/global-model/verify`, `POST /api/ai/predict-risk` (doctor/patient).

## QR Verification & Blockchain
- `GET /static/qrcodes/<uuid>.png` (authorized owner/same-hospital doctor).
- `POST /api/verify/record` — SHA-256 + Ganache integrity check.
- `GET /api/blockchain/status`, `GET /api/blockchain/blocks`.
