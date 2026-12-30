# Database Architecture

## 1. Central Platform Database (MySQL — `securehealth_db`)
- `hospitals`: hospital metadata, `node_id`, `hospital_hash`, `eth_address`.
- `users`: accounts across `admin`, `doctor`, `patient`, roles, licenses, `is_head_doctor`, `doctor_hash`, `mfa_enabled`, `mfa_secret` (AES-256-GCM), lockout counters.
- `user_sessions`, `mfa_challenges`, `password_reset_tokens`: SHA-256 hashed tokens only.
- `edge_model_updates`: metadata/hash/CMO approval status (no raw weights or patient rows).
- `fl_rounds`: aggregated round hashes, accuracy, F1, tx hashes, node count.
- `audit_logs`: append-only platform & security audit trail.

## 2. Isolated Per-Hospital EHR Databases (SQLite WAL — `backend/data/hospitals/<hospital_id>.db`)
Each hospital maintains its own independent `.db` file and `<hospital_id>_uploads/` directory:
- `ehr_records` & `ehr_versions`: versioned clinical entries + SHA-256 hashes + tx hashes.
- `patient_profiles`: editable demographics kept local to the hospital.
- `patient_reports`: file metadata + SHA-256 hash (max 5 MB, `.pdf/.png/.jpg/.jpeg/.txt/.csv`).
- `patient_consents`: `research_consent` and `record_sharing_consent` (gates training inclusion).
- `break_glass_events`: append-only emergency access log with mandatory justification & expiry.
- `privacy_budget_log`: full per-round RDP vectors (`rdp_vector_json`) + `target_epsilon`.
- `adopted_global_models`: verified global model weights adopted by this hospital.
- `local_training_samples`: real UCI cohort rows assigned strictly to this hospital (303 / 294 / 123 / 200).
