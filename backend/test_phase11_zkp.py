"""
Phase 11 Real Elliptic-Curve ZKP (Pedersen + Fiat-Shamir Schnorr on secp256k1)
Proves that ANY tampering by the Central Server — even changing ONE weight by 0.001
or shifting 1 sample count — causes cryptographic verification to FAIL.
"""

import copy
import os
import sys
import unittest

import numpy as np

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FL_CORE = os.path.join(ROOT, "fl_core")
if FL_CORE not in sys.path:
    sys.path.insert(0, FL_CORE)

import zkp_fedavg


class Phase11ZKPTests(unittest.TestCase):
    def _make_round(self, round_num=1):
        w_a = [0.123456, -0.045678, 0.089123, -0.210000, 0.005500, 0.012345, -0.077777,
               0.034567, 0.011111, -0.022222, 0.044444, -0.055555, 0.066666, 0.042429]
        w_b = [0.076544, -0.014322, 0.030877, -0.190000, 0.014500, 0.007655, -0.022223,
               0.015433, 0.008889, -0.017778, 0.035556, -0.024445, 0.033334, 0.057571]
        b_a, r_a = zkp_fedavg.commit_hospital_update("HOSP-APOLLO-02", w_a, sample_count=120)
        b_b, r_b = zkp_fedavg.commit_hospital_update("HOSP-ASTER-03", w_b, sample_count=80)
        proof = zkp_fedavg.generate_fedavg_zkp(round_num, [b_a, b_b], [w_a, w_b], [r_a, r_b])
        expected = (120.0 * np.asarray(w_a) + 80.0 * np.asarray(w_b)) / 200.0
        return [b_a, b_b], proof, expected

    def test_valid_zkp_passes_and_matches_exact_weighted_average(self):
        bundles, proof, expected = self._make_round(round_num=7)
        res = zkp_fedavg.verify_fedavg_zkp(proof, bundles, candidate_weights=expected)
        self.assertTrue(res["valid"], res)
        self.assertTrue(res["proof_digest"].startswith("0x"))
        self.assertEqual(res["total_samples"], 200)
        self.assertEqual(res["num_params"], 14)

    def test_central_tampering_even_by_1_scaled_unit_is_rejected(self):
        bundles, proof, expected = self._make_round(round_num=8)

        # 1. Poison a SINGLE weighted sum by 1 scaled unit (1e-6!)
        bad_sum = copy.deepcopy(proof)
        bad_sum["weighted_sums"][3] += 1
        r1 = zkp_fedavg.verify_fedavg_zkp(bad_sum, bundles)
        self.assertFalse(r1["valid"])

        # 2. Poison candidate weights by 0.001 while keeping valid proof
        bad_cand = expected.copy()
        bad_cand[0] += 0.001
        r2 = zkp_fedavg.verify_fedavg_zkp(proof, bundles, candidate_weights=bad_cand)
        self.assertFalse(r2["valid"])

        # 3. Forge Schnorr response z
        bad_z = copy.deepcopy(proof)
        z_int = int(bad_z["proofs"][0]["response"], 16)
        bad_z["proofs"][0]["response"] = f"{(z_int + 1) % zkp_fedavg.N:064x}"
        r3 = zkp_fedavg.verify_fedavg_zkp(bad_z, bundles)
        self.assertFalse(r3["valid"])

        # 4. Replay proof against a different round number (Fiat-Shamir binds round!)
        bad_round = copy.deepcopy(proof)
        bad_round["round_number"] = 999
        r4 = zkp_fedavg.verify_fedavg_zkp(bad_round, bundles)
        self.assertFalse(r4["valid"])

        # 5. Tamper with hospital sample weight n_i
        bad_bundles = copy.deepcopy(bundles)
        bad_bundles[0]["sample_count"] = 121
        r5 = zkp_fedavg.verify_fedavg_zkp(proof, bad_bundles)
        self.assertFalse(r5["valid"])

    def test_flower_client_and_server_zkp_wiring(self):
        with open(os.path.join(ROOT, "fl_core", "flower_client.py"), "r", encoding="utf-8") as f:
            fc = f.read()
        self.assertIn("commit_hospital_update(", fc)
        self.assertIn("zkp_commitment_json", fc)
        self.assertIn("REJECTED_ZKP_INVALID", fc)
        with open(os.path.join(ROOT, "fl_core", "flower_server.py"), "r", encoding="utf-8") as f:
            fs = f.read()
        self.assertIn("zkp_hospital_bundles_json", fs)
        self.assertIn("self.last_zkp_commitments", fs)
        self.assertIn("REQUIRE_ZKP", fs)

    def test_automatic_custodian_zkp_from_real_ckks_aggregate(self):
        import secrets
        import tempfile
        import threading
        import tenseal as ts
        import custodian_service
        from ckks_custodian import CKKSAggregateCustodian, aggregate_ciphertexts_homomorphic
        from common import NUM_PARAMS

        sec_ctx = ts.context(
            ts.SCHEME_TYPE.CKKS,
            poly_modulus_degree=8192,
            coeff_mod_bit_sizes=[60, 40, 40, 60],
        )
        sec_ctx.generate_galois_keys()
        sec_ctx.global_scale = 2**40
        pub_ctx = ts.context_from(sec_ctx.serialize(save_secret_key=False))

        scale = zkp_fedavg.CKKS_ZKP_SCALE
        raw_a = np.linspace(-0.2, 0.3, NUM_PARAMS, dtype=np.float64)
        raw_b = np.linspace(0.15, -0.25, NUM_PARAMS, dtype=np.float64)
        q_a = [int(round(v * scale)) / scale for v in raw_a]
        q_b = [int(round(v * scale)) / scale for v in raw_b]

        b_a, r_a = zkp_fedavg.commit_hospital_update("HOSP-APOLLO-02", q_a, sample_count=120, scale=scale)
        b_b, r_b = zkp_fedavg.commit_hospital_update("HOSP-ASTER-03", q_b, sample_count=80, scale=scale)
        ct_a = ts.ckks_vector(pub_ctx, q_a).serialize()
        ct_b = ts.ckks_vector(pub_ctx, q_b).serialize()
        agg_ct, _ = aggregate_ciphertexts_homomorphic(pub_ctx, [(120, ct_a), (80, ct_b)])

        tok = secrets.token_urlsafe(32)
        with tempfile.TemporaryDirectory() as td:
            cust = CKKSAggregateCustodian(
                audit_log_path=os.path.join(td, "audit.log"),
                secret_ctx=sec_ctx,
                public_ctx=pub_ctx,
            )
            srv, port = custodian_service.create_custodian_server(
                host="127.0.0.1", port=0, custodian=cust, api_token=tok
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                cli = custodian_service.RemoteCKKSCustodianClient(
                    base_url=f"http://127.0.0.1:{port}", api_token=tok, allow_internal_http=True
                )
                # Hospitals submit secret blindings directly to custodian (NEVER plaintext weights!)
                cli.submit_blinding(15, "HOSP-APOLLO-02", 120, r_a)
                cli.submit_blinding(15, "HOSP-ASTER-03", 80, r_b)

                dec = cli.decrypt_verified_aggregate(
                    agg_ct,
                    round_number=15,
                    accepted_hospitals=["HOSP-APOLLO-02", "HOSP-ASTER-03"],
                    min_quorum=2,
                    hospital_bundles=[b_a, b_b],
                )
                self.assertIsNotNone(cli.last_zkp_proof)
                v_ok = zkp_fedavg.verify_fedavg_zkp(cli.last_zkp_proof, [b_a, b_b], candidate_weights=dec)
                self.assertTrue(v_ok["valid"], v_ok)

                # Even a 0.0005 tamper by Central is caught!
                bad_dec = dec.copy()
                bad_dec[0] += 0.0005
                self.assertFalse(zkp_fedavg.verify_fedavg_zkp(cli.last_zkp_proof, [b_a, b_b], candidate_weights=bad_dec)["valid"])

                # Blindings wiped after proof generation (cannot regenerate without re-submission)
                cli.decrypt_verified_aggregate(
                    agg_ct,
                    round_number=15,
                    accepted_hospitals=["HOSP-APOLLO-02", "HOSP-ASTER-03"],
                    min_quorum=2,
                    hospital_bundles=[b_a, b_b],
                )
                self.assertIsNone(cli.last_zkp_proof)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
