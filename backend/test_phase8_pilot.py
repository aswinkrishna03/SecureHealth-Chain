"""
Phase 8 Controlled Hospital Pilot Preflight Verification Suite
"""

import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCRIPTS = os.path.join(ROOT, "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from pilot_preflight import evaluate_pilot_readiness


class Phase8PilotPreflightTests(unittest.TestCase):
    def _prod_ready_payload(self):
        return {
            "ready": True,
            "deployment_mode": "production",
            "mysql_connected": True,
            "registry_abi_supported": True,
            "global_model_hash_valid": True,
            "flower_tls_valid": True,
            "demo_seed_active": False,
            "clamav_ready": True,
            "rate_limit_backend": "redis",
            "json_logs_enabled": True,
            "crl_configured": True,
            "kms_provider": "vault",
            "sqlcipher_available": True,
        }

    def test_production_ready_passes_technical_only(self):
        res = evaluate_pilot_readiness(self._prod_ready_payload(), target_mode="production")
        self.assertTrue(res["technical_ready"])
        self.assertEqual(res["decision"], "GO_TECHNICAL_ONLY")
        self.assertFalse(res["human_approvals_verified"])
        self.assertEqual(res["blockers"], [])

    def test_dev_posture_is_blocked_for_production(self):
        dev = {
            "ready": True,
            "deployment_mode": "development",
            "mysql_connected": True,
            "registry_abi_supported": True,
            "global_model_hash_valid": True,
            "flower_tls_valid": True,
            "demo_seed_active": False,
            "clamav_ready": None,
            "rate_limit_backend": "memory",
            "json_logs_enabled": False,
            "crl_configured": False,
            "kms_provider": "env",
            "sqlcipher_available": False,
        }
        res = evaluate_pilot_readiness(dev, target_mode="production")
        self.assertFalse(res["technical_ready"])
        self.assertEqual(res["decision"], "NO_GO")
        self.assertGreaterEqual(res["blocker_count"], 6)

    def test_staging_requires_redis_clamav_crl_and_json_logs(self):
        stg = self._prod_ready_payload()
        stg["deployment_mode"] = "staging"
        stg["kms_provider"] = "env"
        stg["sqlcipher_available"] = False
        ok = evaluate_pilot_readiness(stg, target_mode="staging")
        self.assertTrue(ok["technical_ready"])
        self.assertGreaterEqual(len(ok["warnings"]), 2)

        stg["rate_limit_backend"] = "memory"
        stg["clamav_ready"] = False
        bad = evaluate_pilot_readiness(stg, target_mode="staging")
        self.assertFalse(bad["technical_ready"])
        self.assertEqual(bad["blocker_count"], 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
