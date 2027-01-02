"""
SecureHealth Chain - Phase 7 Clinical ML Validation & Calibration Report Generator

Computes standard, audit-ready binary classification evaluation metrics on an
authorized held-out (patient-level) validation array:
- Accuracy, Precision, Recall / Sensitivity, Specificity, F1, ROC-AUC
- Brier score & Expected Calibration Error (ECE)
- Confusion matrix (TP, FP, TN, FN)
- Optional subgroup breakdown (e.g., sex, age band) for fairness screening
- Optional SHA-256 digest of the evaluated model artifact

HONEST DISCLAIMER: This tool produces technical evaluation metrics ONLY.
Passing automated metrics NEVER constitutes clinical validation, ethics approval,
or regulatory clearance (`clinically_validated` is always `False`).
"""

import argparse
import datetime
import hashlib
import json
import os
from typing import Any, Dict, List, Optional, Sequence

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def compute_ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    """Computes Expected Calibration Error (ECE) across uniform probability bins."""
    edges = np.linspace(0.0, 1.0, max(2, int(n_bins)) + 1)
    total = len(y_true)
    if total == 0:
        return 0.0
    ece = 0.0
    for i in range(len(edges) - 1):
        lo, hi = edges[i], edges[i + 1]
        if i == len(edges) - 2:
            mask = (y_prob >= lo) & (y_prob <= hi)
        else:
            mask = (y_prob >= lo) & (y_prob < hi)
        count = int(np.sum(mask))
        if count == 0:
            continue
        avg_conf = float(np.mean(y_prob[mask]))
        avg_acc = float(np.mean(y_true[mask]))
        ece += (count / total) * abs(avg_acc - avg_conf)
    return round(float(ece), 6)


def compute_calibration_bins(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 5) -> List[Dict[str, Any]]:
    edges = np.linspace(0.0, 1.0, max(2, int(n_bins)) + 1)
    bins: List[Dict[str, Any]] = []
    for i in range(len(edges) - 1):
        lo, hi = float(edges[i]), float(edges[i + 1])
        mask = (y_prob >= lo) & (y_prob <= hi) if i == len(edges) - 2 else (y_prob >= lo) & (y_prob < hi)
        cnt = int(np.sum(mask))
        bins.append({
            "range": f"{lo:.2f}-{hi:.2f}",
            "count": cnt,
            "mean_predicted_prob": round(float(np.mean(y_prob[mask])), 4) if cnt else None,
            "observed_rate": round(float(np.mean(y_true[mask])), 4) if cnt else None,
        })
    return bins


def compute_binary_metrics(y_true: Sequence[int], y_prob: Sequence[float], threshold: float = 0.5) -> Dict[str, Any]:
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_prob, dtype=np.float64)
    if yt.shape[0] != yp.shape[0] or yt.shape[0] == 0:
        raise ValueError("y_true and y_prob must be non-empty arrays of equal length.")
    if not np.all(np.isfinite(yp)):
        raise ValueError("y_prob contains NaN or infinite values.")
    yp = np.clip(yp, 0.0, 1.0)
    pred = (yp >= float(threshold)).astype(int)

    tn, fp, fn, tp = [int(v) for v in confusion_matrix(yt, pred, labels=[0, 1]).ravel()]
    specificity = float(tn / (tn + fp)) if (tn + fp) > 0 else 0.0
    sensitivity = float(recall_score(yt, pred, zero_division=0))
    auc = float(roc_auc_score(yt, yp)) if len(set(yt.tolist())) == 2 else None

    return {
        "n_samples": int(yt.shape[0]),
        "positive_rate": round(float(np.mean(yt)), 4),
        "threshold": float(threshold),
        "accuracy": round(float(accuracy_score(yt, pred)), 4),
        "precision": round(float(precision_score(yt, pred, zero_division=0)), 4),
        "recall_sensitivity": round(sensitivity, 4),
        "specificity": round(specificity, 4),
        "f1_score": round(float(f1_score(yt, pred, zero_division=0)), 4),
        "roc_auc": round(auc, 4) if auc is not None else None,
        "brier_score": round(float(brier_score_loss(yt, yp)), 6),
        "ece_10_bin": compute_ece(yt, yp, n_bins=10),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "calibration_bins": compute_calibration_bins(yt, yp, n_bins=5),
    }


def sha256_file(path: str) -> Optional[str]:
    if not path or not os.path.isfile(path):
        return None
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return "0x" + h.hexdigest()


def build_validation_report(
    y_true: Sequence[int],
    y_prob: Sequence[float],
    dataset_provenance: str,
    model_name: str,
    model_path: str = "",
    threshold: float = 0.5,
    subgroups: Optional[Dict[str, Sequence[str]]] = None,
    min_subgroup_size: int = 10,
) -> Dict[str, Any]:
    """Generates a complete technical evaluation card (never claims clinical approval)."""
    overall = compute_binary_metrics(y_true, y_prob, threshold=threshold)
    yt = np.asarray(y_true, dtype=int)
    yp = np.asarray(y_prob, dtype=np.float64)

    subgroup_results: Dict[str, Dict[str, Any]] = {}
    if subgroups:
        for dim_name, labels in subgroups.items():
            lbl_arr = np.asarray(list(labels), dtype=str)
            if lbl_arr.shape[0] != yt.shape[0]:
                raise ValueError(f"Subgroup '{dim_name}' length does not match y_true.")
            dim_out: Dict[str, Any] = {}
            for grp in sorted(set(lbl_arr.tolist())):
                mask = lbl_arr == grp
                cnt = int(np.sum(mask))
                if cnt < min_subgroup_size:
                    dim_out[grp] = {"status": "INSUFFICIENT_SAMPLE_SIZE", "n_samples": cnt}
                else:
                    dim_out[grp] = {
                        "status": "EVALUATED",
                        **compute_binary_metrics(yt[mask], yp[mask], threshold=threshold),
                    }
            subgroup_results[dim_name] = dim_out

    return {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "model_name": model_name,
        "model_sha256": sha256_file(model_path),
        "dataset_provenance": dataset_provenance,
        "clinically_validated": False,
        "regulatory_clearance": "NONE",
        "intended_use_note": "Research screening / technical evaluation only. Not for clinical diagnosis.",
        "overall": overall,
        "subgroups": subgroup_results,
    }


def render_markdown_report(report: Dict[str, Any]) -> str:
    ov = report["overall"]
    cm = ov["confusion_matrix"]
    lines = [
        f"# Model Technical Validation Card — {report['model_name']}",
        "",
        "> **NOT CLINICALLY VALIDATED.** Regulatory clearance: **NONE**. Research evaluation only.",
        "",
        f"- **Generated:** `{report['generated_at']}`",
        f"- **Dataset provenance:** {report['dataset_provenance']}",
        f"- **Model SHA-256:** `{report.get('model_sha256') or 'not provided'}`",
        f"- **Samples:** `{ov['n_samples']}` (positive rate `{ov['positive_rate']}`, threshold `{ov['threshold']}`)",
        "",
        "## Overall Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Accuracy | `{ov['accuracy']}` |",
        f"| Precision | `{ov['precision']}` |",
        f"| Recall / Sensitivity | `{ov['recall_sensitivity']}` |",
        f"| Specificity | `{ov['specificity']}` |",
        f"| F1 score | `{ov['f1_score']}` |",
        f"| ROC-AUC | `{ov['roc_auc']}` |",
        f"| Brier score (lower better) | `{ov['brier_score']}` |",
        f"| ECE (10-bin, lower better) | `{ov['ece_10_bin']}` |",
        "",
        f"Confusion matrix: `TP={cm['tp']}  FP={cm['fp']}  TN={cm['tn']}  FN={cm['fn']}`",
    ]
    if report.get("subgroups"):
        lines.extend(["", "## Subgroup Evaluation", ""])
        for dim, groups in report["subgroups"].items():
            lines.append(f"### {dim}")
            lines.append("| Group | n | Status | Sens | Spec | ROC-AUC | Brier |")
            lines.append("|---|---|---|---|---|---|---|")
            for grp, m in groups.items():
                if m.get("status") != "EVALUATED":
                    lines.append(f"| {grp} | {m['n_samples']} | {m['status']} | — | — | — | — |")
                else:
                    lines.append(
                        f"| {grp} | {m['n_samples']} | OK | {m['recall_sensitivity']} | "
                        f"{m['specificity']} | {m['roc_auc']} | {m['brier_score']} |"
                    )
            lines.append("")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a technical ML validation & calibration card.")
    parser.add_argument("--input-json", required=True, help="JSON file with y_true, y_prob, optional subgroups.")
    parser.add_argument("--model-name", default="SecureHealth-Research-Model")
    parser.add_argument("--model-path", default="")
    parser.add_argument("--provenance", required=True, help="Explicit dataset provenance description.")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--out-json", default="")
    parser.add_argument("--out-md", default="")
    args = parser.parse_args()

    with open(args.input_json, "r", encoding="utf-8") as f:
        data = json.load(f)
    report = build_validation_report(
        y_true=data["y_true"],
        y_prob=data["y_prob"],
        dataset_provenance=args.provenance,
        model_name=args.model_name,
        model_path=args.model_path,
        threshold=args.threshold,
        subgroups=data.get("subgroups"),
    )
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
    if args.out_md:
        with open(args.out_md, "w", encoding="utf-8") as f:
            f.write(render_markdown_report(report))
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
