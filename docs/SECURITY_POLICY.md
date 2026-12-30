# Security Policy & Regulatory Compliance Mapping

## Implemented Security Controls
- Password hashing: PBKDF2-HMAC-SHA256 (310,000 iterations) + complexity + common-password blocklist.
- Sessions: SHA-256 hashed tokens in MySQL (`HttpOnly; SameSite=Strict` cookies; `Secure` when HTTPS).
- MFA: RFC-6238 TOTP with AES-256-GCM encrypted secrets at rest + 8 single-use recovery codes.
- CSRF / XSS / SQLi: Exact-origin CSRF check, parameterized SQL queries, output escaping in new UI panels.
- Backups: AES-256-GCM `.shbak` backups requiring `BACKUP_ENCRYPTION_KEY`.
- Secrets: `.env`, `fl_core/certs/`, `backend/data/hospitals/`, `backend/data/backups/` are gitignored.

## India Healthcare & Privacy Mapping (Informational — Not Legal Certification)
| Framework | Relevant Requirement | Current Status |
|---|---|---|
| DPDP Act 2023 | Explicit purpose-limited consent & withdrawal | `patient_consents` implemented; legal notice/DPO workflow **needs review** |
| DPDP Act 2023 | Breach notification & retention/erasure SLA | Automated deletion/erasure & breach workflow **pending** |
| ABDM / NDHM | FHIR R4 interoperability, ABHA IDs, HFR/HPR | **Not yet implemented** |
| CERT-In | NTP-synced logs, 180-day immutable retention | Local MySQL audit logs exist; centralized SIEM **pending** |
| CDSCO / Clinical AI | Clinical validation before diagnostic use | Model strictly labelled **decision-support screening only** |

## Vulnerability Disclosure
Do not report security issues with real patient data. Rotate any secret exposed in logs or `.env` immediately.
