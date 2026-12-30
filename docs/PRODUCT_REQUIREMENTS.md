# Product Requirements — SecureHealth Chain

## Purpose
Multi-hospital healthcare records and privacy-preserving collaborative disease research platform. Raw patient EHR data remains inside each originating hospital's private database while authorized DP-SGD + CKKS model updates are verified via blockchain and aggregated with Flower FedAvg.

## Active Roles
- **Patient:** Own records, profile editing, medical report upload/download, consent management (`research_consent`, `record_sharing_consent`), QR integrity verification.
- **Doctor:** Same-hospital EHR create/update/versioning, report upload, local DP-SGD model training, research risk screening (decision-support only), break-glass emergency access (with justification + audit).
- **Head Doctor (CMO):** Doctor oversight, pending model-update approval/rejection, break-glass review queue, hospital-level governance.
- **Central Admin:** Hospital onboarding, isolated DB metadata inventory, Flower CKKS+TLS orchestration, global model versioning/rollback, encrypted backups, audit review.

## Non-Negotiable Principles
1. Raw patient records never transmit to the central FL coordinator.
2. Unverified, plaintext, duplicate, or incomplete-quorum FL rounds are rejected.
3. No regulatory compliance (HIPAA, DPDP, ABDM) or clinical diagnostic claim is made without independent validation and certification.
