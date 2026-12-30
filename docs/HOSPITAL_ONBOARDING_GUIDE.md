# Hospital Onboarding Guide

## Onboarding Checklist for a New Independent Hospital
1. **Legal & Governance:** Sign inter-hospital data-governance agreement, confirm institutional ethics/IRB approval, appoint a hospital DPO and Head Doctor (CMO).
2. **Infrastructure:** Provision an isolated host with Docker (`Dockerfile.hospital`), private EHR volume, encrypted backups (`BACKUP_ENCRYPTION_KEY`), and TLS certificate signed by the consortium CA.
3. **Blockchain Identity:** Provision a unique Ethereum `nodeAddress` for the hospital and a unique `signerAddress` for the CMO (stored in HSM/hardware wallet in production). Register via `registerHospitalWithNode` and `registerDoctorWithSigner` (contract owner only).
4. **Central Registry:** Admin calls `POST /api/hospitals/register` and `POST /api/hospitals/assign-doctor` (`is_head_doctor: true` for CMO).
5. **Data Preparation:** Map local EHR exports to the canonical 13-feature schema (`fl_core/common.py`) and record explicit patient `research_consent` before enabling training.
6. **Dry-Run Verification:** Run `GET /api/readiness`, verify QR PNG generation, verify CMO approval rejection for non-CMOs, and verify one encrypted TLS Flower round before joining multi-hospital rounds.
