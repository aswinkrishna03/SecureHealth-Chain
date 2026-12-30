# Model Card — SecureHealth Chain Federated Cardiovascular Screening Model

## Intended Use
**Research & educational decision-support screening demonstration ONLY.** Not clinically validated, not approved by CDSCO/FDA/CE, and **must not** be used to independently diagnose patients or prescribe treatment.

## Architecture & Training Data
- **Model:** Canonical 13-feature logistic regression (14 float64 parameters).
- **Training Cohort:** UCI Heart Disease 4-hospital dataset (`920` real rows):
  - `HOSP-METRO-01` (Cleveland Clinic): 303 rows
  - `HOSP-APOLLO-02` (Hungarian Institute): 294 rows
  - `HOSP-ASTER-03` (Zurich Switzerland): 123 rows
  - `HOSP-CITY-04` (VA Long Beach): 200 rows
- **Missing Value Handling:** Fixed public clinical priors (no cross-hospital statistical leakage).
- **Privacy:** Full-batch per-example DP-SGD (`clip_norm=1.0`, Gaussian noise, persisted RDP accounting) + TenSEAL CKKS homomorphic FedAvg over TLS gRPC.

## Evaluation Metrics (Always Read Live from Model Artifact)
- Never hardcoded in `fl_core/risk_model.py`.
- Supported metrics (`evaluate_parameters`): held-out accuracy, ROC-AUC, precision, recall/sensitivity, specificity, F1-score, Brier calibration score, confusion matrix, and sex-subgroup accuracy parity gap (`compute_subgroup_fairness`).
- Cross-validation baseline benchmark (previously audited, 5-fold × 5 seeds, `ε = 1.0`): **`~74.65% ± 2.77%` accuracy, `~0.8465` ROC-AUC**.
- `risk_model.py` never relabels held-out metrics as cross-validation metrics and flags `simulation_only=True` models explicitly as `NOT Federated`.

## Limitations & Known Bias
- Historical 1988 UCI cohorts are small (920 total rows), predominantly male in Zurich/VA cohorts, and not representative of modern diverse Indian or global hospital populations.
- Single-disease screening (coronary artery disease) only.
- Independent prospective external clinical validation is required before any patient-care deployment.
