"""Local research screening checks. No server, database or chain required."""
import hashlib
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fl_core"))
import risk_model as risk


class ScreeningTests(unittest.TestCase):
    def setUp(self):
        values = np.zeros(len(risk.UCI_13_FEATURES) + 1, dtype=np.float64)
        self.model = dict(features=risk.UCI_13_FEATURES, coefficients=values[:-1].tolist(),
                          intercept=0.0, simulation_only=False,
                          global_model_hash="0x" + hashlib.sha256(values.tobytes()).hexdigest())

    def predict(self, model):
        with patch.object(risk, "_load_global_model", return_value=model):
            return risk.predict_with_global_model(55, 135, 220, 145, 0, require_checked_model=True)

    def test_checked_model(self):
        self.assertTrue(self.predict(self.model)["model_hash_verified"])

    def test_no_silent_fallback(self):
        with patch.object(risk, "predict_risk") as baseline:
            with self.assertRaises(risk.ModelUnavailable):
                self.predict(None)
            baseline.assert_not_called()

    def test_refuse_unusable_models(self):
        for key, value in [("intercept", 1), ("intercept", float("nan")),
                           ("global_model_hash", None), ("simulation_only", True),
                           ("coefficients", [1]), ("features", list(reversed(risk.UCI_13_FEATURES)))]:
            with self.subTest(field=key, value=value), self.assertRaises(risk.ModelUnavailable):
                self.predict({**self.model, key: value})
        del self.model["simulation_only"]
        with self.assertRaises(risk.ModelUnavailable):
            self.predict(self.model)


if __name__ == "__main__":
    unittest.main()
