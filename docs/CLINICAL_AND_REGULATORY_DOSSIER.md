# Clinical Validation & Regulatory Readiness Dossier

> **Status: PRE-SUBMISSION TEMPLATE — NO APPROVALS GRANTED.**  
> SecureHealth Chain is currently an engineering platform using synthetic or public benchmark data.  
> Every clinical, ethics, legal, and regulatory sign-off below remains **PENDING** until reviewed by authorized human owners.

## 1. Intended Use & Scope Statement

| Field | Current Declaration |
|---|---|
| Platform | SecureHealth Chain (EHR records, clinic workflows, research federated screening) |
| Clinical decision support status | **Research use only — NOT for clinical diagnosis or treatment selection** |
| Human oversight | Mandatory clinician review for every record, import, prescription, lab result, and research output |
| Excluded uses | Automated diagnosis, autonomous prescribing, unconsented model training, unreviewed external imports |
| Jurisdiction assumptions | India primary (DPDP Act 2023, ABDM/NRCeS R4, CDSCO MDR 2017); US HIPAA only if US PHI is handled |

## 2. Technical Validation Evidence Package

Generate objective calibration, discrimination, and subgroup metrics on authorized **patient-level held-out** data (never training data) using:

```bash
python scripts/clinical_validation_report.py \
  --input-json validation_cohort.json \
  --model-name "Cardiovascular-FL-Candidate" \
  --model-path fl_core/global_disease_model.json \
  --provenance "Authorized hospital held-out cohort (IEC ref: <REF>)" \
  --out-json artifacts/validation_card.json \
  --out-md artifacts/validation_card.md
```

Required evidence before any clinical pilot decision:
- [ ] Pre-specified sensitivity, specificity, ROC-AUC, Brier score, and ECE acceptance thresholds approved by the Clinical Lead
- [ ] Patient-level train/validation/test split verified (zero duplicate patients across splits)
- [ ] External hospital validation completed (different site from training cohorts)
- [ ] Subgroup performance audited across age, sex, and relevant clinical strata
- [ ] Model drift & rollback runbook tested with hospital IT
- [ ] Silent prospective evaluation completed under an approved Institutional Ethics Committee (IEC) protocol

## 3. India Privacy & Legal Checklist (DPDP Act 2023)

- [ ] Identify Data Fiduciary (hospital) vs Data Processor (platform operator) in executed agreements
- [ ] Plain-language privacy notice covering purpose, retention, cross-border transfers, and withdrawal rights
- [ ] Explicit, granular, revocable consent records (`research_consent` vs `record_sharing_consent`) verified
- [ ] Automated consent withdrawal propagates cleanly to subsequent FL training rounds
- [ ] Data Principal access, correction, erasure (subject to statutory medical retention & legal holds) documented
- [ ] Personal data breach detection & statutory notification procedure approved
- [ ] Appointed Grievance Officer / DPO contact details published in portal

## 4. Medical Device Software Check (CDSCO MDR 2017 / SaMD)

- [ ] Legal/regulatory counsel classifies **each module separately** (records platform vs screening algorithms)
- [ ] Confirm whether cardiovascular or diabetes risk screening crosses into Software as a Medical Device (SaMD)
- [ ] If classified as SaMD: freeze intended use, build QMS (ISO 13485), risk management file (ISO 14971), clinical evaluation report, and submit required CDSCO application **before** clinical deployment

## 5. US Scope Check (HIPAA — Only If Applicable)

- [ ] Confirm whether any Covered Entity / Business Associate handles US ePHI
- [ ] If yes: execute BAAs, complete formal HIPAA Security Risk Analysis, enable managed KMS/HSM, off-site immutable audit logs, and breach notification workflow

## 6. Pilot Stop Criteria (Immediate Pause Triggers)

Pause affected workflows and revert to the hospital's approved downtime procedure immediately upon any of:
1. Any wrong-patient record display or cross-hospital data exposure
2. Any unauthorized access, revoked clinician session remaining active, or broken audit chain
3. Any unreviewed or tampered model output influencing clinical care
4. Any failed backup restore drill or inability to reconcile clinical versions
5. Any unexplained prescription allergy bypass or missing critical lab alert

## 7. Formal Sign-Off Register

| Role | Owner Name / Institution | Decision | Date | Reference |
|---|---|---|---|---|
| Clinical Lead | *Unassigned* | `PENDING` | — | — |
| Institutional Ethics Committee (IEC) | *Unassigned* | `PENDING` | — | — |
| Privacy / DPO / Legal Counsel | *Unassigned* | `PENDING` | — | — |
| Regulatory / CDSCO Advisor | *Unassigned* | `PENDING` | — | — |
| Independent Security Auditor (OWASP ASVS) | *Unassigned* | `PENDING` | — | — |
| Hospital IT / Operations Lead | *Unassigned* | `PENDING` | — | — |
