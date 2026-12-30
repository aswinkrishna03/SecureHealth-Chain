# Hospital Onboarding Guide

## Onboarding Checklist for a New Independent Hospital
1. **Legal & Governance:** Sign inter-hospital data-governance agreement, confirm institutional ethics/IRB approval, appoint a hospital DPO and Head Doctor (CMO).
2. **Infrastructure:** Provision an isolated host with Docker (`Dockerfile.hospital`), private EHR volume, encrypted backups (`BACKUP_ENCRYPTION_KEY`), and TLS certificate signed by the consortium CA.
3. **Blockchain Identity:** Provision a unique Ethereum `nodeAddress` for the hospital and a unique `signerAddress` for the CMO (stored in HSM/hardware wallet in production). Register via `registerHospitalWithNode` and `registerDoctorWithSigner` (contract owner only).
4. **Central Registry:** Admin calls `POST /api/hospitals/register` and `POST /api/hospitals/assign-doctor` (`is_head_doctor: true` for CMO).
5. **Data Preparation:** Map local EHR exports to the canonical 13-feature schema (`fl_core/common.py`) and record explicit patient `research_consent` before enabling training.
6. **Identity & Trust Registry (Phase 14 — 5th/6th+ Hospitals, Zero Code Edits):**
   - Submit onboarding with real legal registration, institutional licence, and SHA-256 of evidence document via `POST /api/identity/hospitals` (starts strictly `PENDING_VERIFICATION`; issues X.509 client cert signed by CA).
   - For legacy hospital databases, run `python backend\scripts\bootstrap_existing_hospitals.py --dry-run` first; real runs only create `PENDING_VERIFICATION` entries with `PENDING-REG-*` / `PENDING-LIC-*` placeholders that must be replaced via `POST /api/identity/hospitals/credentials`.
   - Independent verifier calls `POST /api/identity/hospitals/verify` (distinct from submitter; records `verification_reviews` row distinguishing manual review from external NMC/ABDM API).
   - Independent approver calls `POST /api/identity/hospitals/activate` (distinct from submitter and verifier).
   - Register and independently verify attending doctor(s) and CMO (`POST /api/identity/doctors/submit`, `/verify`, `/cmo/authorize`).
   - Rotate or revoke compromised client certificates via `POST /api/identity/hospitals/cert/rotate` (`overlap_seconds=0` immediately revokes the old cert) or `/cert/revoke`.
7. **Dry-Run Verification:** Run `GET /api/readiness`, verify QR PNG generation, verify CMO approval rejection for non-CMOs, and run `python fl_core\run_flower_network.py --rounds 2 --epsilon 1.0` (discovers all active verified hospitals dynamically with genuine gRPC mTLS).
