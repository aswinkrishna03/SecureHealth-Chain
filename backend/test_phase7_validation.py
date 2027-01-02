"""
Phase 7 Clinical Validation & Regulatory Dossier Verification Suite
Checks real calibration/discrimination/subgroup metrics, markdown generation,
and confirms the tool never falsely claims clinical validation or clearance.
"""

import os
import sys
import tempfile
import unittest

import numpy as np

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPTS = os.path.join(ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from clinical_validation_report import (
    build_validation_report,
    compute_binary_metrics,
    render_markdown_report,
)


class Phase7ValidationTests(unittest.TestCase):
    def test_metrics_calibration_and_subgroups(self):
        rng = np.random.default_rng(7)
        y_true = np.array([0] * 30 + [1] * 30, dtype=int)
        y_prob = np.clip(
            np.where(y_true == 1, rng.normal(0.78, 0.12, 60), rng.normal(0.24, 0.12, 60)),
            0.01,
            0.99,
        )
        subgroups = {
            "sex": ["F"] * 15 + ["M"] * 15 + ["F"] * 15 + ["M"] * 15,
            "tiny_group": ["A"] * 5 + ["B"] * 55,
        }
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as tf:
            tf.write(b"synthetic-model-bytes")
            model_path = tf.name
        try:
            report = build_validation_report(
                y_true=y_true,
                y_prob=y_prob,
                dataset_provenance="Unit test synthetic held-out array",
                model_name="Test-Cardio",
                model_path=model_path,
                subgroups=subgroups,
                min_subgroup_size=10,
            )
        finally:
            os.unlink(model_path)

        # Honest non-validation flags
        self.assertFalse(report["clinically_validated"])
        self.assertEqual(report["regulatory_clearance"], "NONE")
        self.assertTrue(report["model_sha256"].startswith("0x"))

        ov = report["overall"]
        self.assertEqual(ov["n_samples"], 60)
        self.assertGreater(ov["roc_auc"], 0.9)
        self.assertLess(ov["brier_score"], 0.15)
        self.assertGreaterEqual(ov["recall_sensitivity"], 0.85)
        self.assertGreaterEqual(ov["specificity"], 0.85)
        self.assertGreaterEqual(ov["ece_10_bin"], 0.0)
        self.assertLessEqual(ov["ece_10_bin"], 1.0)
        self.assertEqual(sum(ov["confusion_matrix"].values()), 60)

        # Tiny subgroup marked insufficient instead of noisy metric
        self.assertEqual(report["subgroups"]["tiny_group"]["A"]["status"], "INSUFFICIENT_SAMPLE_SIZE")
        self.assertEqual(report["subgroups"]["sex"]["F"]["status"], "EVALUATED")

        md = render_markdown_report(report)
        self.assertIn("NOT CLINICALLY VALIDATED", md)
        self.assertIn("ROC-AUC", md)
        self.assertIn("Brier score", md)

    def test_rejects_invalid_probabilities(self):
        with self.assertRaises(ValueError):
            compute_binary_metrics([0, 1], [0.2, float("nan")])
        with self.assertRaises(ValueError):
            compute_binary_metrics([0, 1], [0.2])

    def test_dossier_marks_all_approvals_pending(self):
        dossier_path = os.path.join(ROOT, "docs", "CLINICAL_AND_REGULATORY_DOSSIER.md")
        with open(dossier_path, "r", encoding="utf-8") as f:
            text = f.read()
        self.assertIn("NO APPROVALS GRANTED", text)
        self.assertIn("DPDP Act 2023", text)
        self.assertIn("CDSCO MDR 2017", text)
        self.assertIn("`PENDING`", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
