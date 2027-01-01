# API Documentation (Active `backend/server.py` Endpoints)

## Health & Observability
- `GET /api/health` — Liveness probe (no PHI, no auth).
- `GET /api/readiness` — Returns 200 when the MySQL read probe, ledger connection, publication ABI, local non-simulation model checks and TLS file presence pass. Otherwise returns 503 with component flags and model_issue. This does not verify certificate validity, remote model provenance, hospital adoption or clinical suitability. Use /api/health for process liveness.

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
- `GET /api/doctor/verify-credentials` (doctor), `GET /api/doctor/fl-edge-info` (doctor), `POST /api/doctor/apply-global-model` and `POST /api/doctor/dismiss-global-update` (doctor). Simulation or inconsistent models cannot be applied.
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

### Patient choices

`POST /api/patient/consent` requires both `research_consent` and `record_sharing_consent` as JSON booleans. Omitted or non-boolean choices return 400 without saving. Patients can read their own newest-first history at `GET /api/patient/consent/history`.

### Browser and CLI behavior

Use the HttpOnly session cookie in the portal. Browser sign-in and MFA responses omit bearer tokens. Non-browser clients without cookies or browser headers still receive a bearer token. Cookie-based POST requests require an allowed Origin or Referer. Send JSON objects with a single Content-Length, up to 8 MiB total. Reports retain their separate 5 MiB decoded limit.

Only administrators can call GET /api/db/status. It reports database connectivity without connection details. Registration requires a unique registered hospital name. Password reset delivery needs SMTP. The token is in the link fragment and is never logged by the reset handler.
