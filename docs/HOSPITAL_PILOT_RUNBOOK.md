# Controlled Hospital Pilot Runbook (Phase 8)

> **Status: DRAFT RUNBOOK — NO HOSPITAL PILOT AUTHORIZED YET.**  
> Complete [CLINICAL_AND_REGULATORY_DOSSIER.md](CLINICAL_AND_REGULATORY_DOSSIER.md) and pass automated preflight checks before enrolling any real patient data.

## 1. Initial Pilot Scope (Narrow & Reversible)

- **Start with ONE hospital, records & clinic care only** (registration, EHR create/correct/verify, appointments, prescriptions, lab orders, consent).
- Keep **automated risk screening** and **cross-hospital federated training** **disabled** until separately approved by the Clinical Lead and Ethics Committee.
- Always maintain the hospital's existing paper/HIS **downtime workflow** as the primary fallback.

## 2. Automated Technical Pre-Flight Gate

Before Stage 1, run against the staging/production HTTPS host:

```bash
python scripts/pilot_preflight.py --url https://<pilot-host> --mode staging
python scripts/pilot_preflight.py --url https://<pilot-host> --mode production
```

The command **must exit `0`** (`"decision": "GO_TECHNICAL_ONLY"`) with zero blockers. Note that `"human_approvals_verified"` is always `false` — automated checks never replace human governance sign-off.

## 3. Staged Rollout Plan

| Stage | Scope | Entry Gate | Duration / Exit Evidence |
|---|---|---|---|
| **Stage 0 — Infrastructure** | Empty Linux host deploy via `docker-compose.site.yml` + HTTPS + Redis + ClamAV + KMS + CRL | CI green + `pilot_preflight.py --mode staging` exit 0 | Full backup/restore drill (`site_recovery.py`) + external OWASP ASVS report closed |
| **Stage 1 — IT & Staff Rehearsal** | Synthetic patients only; test outage, revocation, allergy override, critical lab alert, rollback | Stage 0 signed by Hospital IT | Signed staff training log + downtime drill timing recorded |
| **Stage 2 — Silent Shadow** | Real workflow mirrored alongside existing HIS; **zero decisions made solely from portal** | IEC/DPO/Legal sign-offs | 2 weeks zero wrong-patient incidents, zero broken audit chains, p95 latency within SLA |
| **Stage 3 — Limited Cohort** | One department/clinic, explicit informed consent, daily clinical review | Clinical Lead Go decision | Formal post-pilot review before expanding to a second hospital |

## 4. Daily Shift Checklist (Operations)

- [ ] `GET /api/health` and `GET /api/readiness` return `200` (`ready: true`).
- [ ] Review `/api/metrics` (admin/internal network only): check 5xx rate and p95 latency.
- [ ] Review `GET /api/admin/anchors`: resolve any `review` / `retry_limit` items before end of shift.
- [ ] Run `python scripts/reconcile_uploads.py` and verify `"clean": true`.
- [ ] Export and verify an external audit checkpoint: `python scripts/checkpoint_audit.py`.
- [ ] Confirm off-site encrypted backup completed in the last 24 hours and ClamAV signatures updated.

## 5. Rollback & Downtime Procedure

1. Freeze new writes in the portal and switch clinicians to the hospital's approved downtime form.
2. Preserve current SQLite DBs, MySQL dump, `clinical_events`, logs, and transaction receipts for forensics.
3. Roll back application image to the previously verified digest/tag; do **not** drop tables or delete audit history.
4. Re-verify `pilot_preflight.py`, `checkpoint_audit.py`, and `reconcile_uploads.py` before re-opening traffic.
5. Record root cause, affected patient count (if any), and DPO/regulatory notification determination.

## 6. Pilot Authorization Register

| Gate | Owner | Status | Date |
|---|---|---|---|
| Automated `pilot_preflight.py --mode production` | Platform / DevOps | `PENDING` | — |
| Off-site backup & restore drill signed | Hospital IT | `PENDING` | — |
| Independent security assessment (ASVS) | Security Auditor | `PENDING` | — |
| IEC / Ethics / DPO / Legal approvals | Governance Leads | `PENDING` | — |
| Go-Live Authorization | Hospital Medical Director | `PENDING` | — |
