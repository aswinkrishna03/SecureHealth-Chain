"""
Completeness Verification Suite:
1. Multi-node 2-of-3 Shamir Threshold Custodian HTTP cluster + AES-256-GCM wrapped CKKS decrypt
2. Safe KEK re-wrapping rotation (`scripts/rotate_kek.py`) dry-run & apply
3. Pluggable drug safety adapter (`backend/services/drug_safety.py`)
4. Least-privilege `pharmacist` and `lab_tech` role definitions
"""

import os
import secrets
import sys
import tempfile
import threading
import unittest

import numpy as np

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (ROOT, os.path.join(ROOT, "backend"), os.path.join(ROOT, "fl_core"), os.path.join(ROOT, "scripts")):
    if p not in sys.path:
        sys.path.insert(0, p)

import threshold_node
from common import NUM_PARAMS
from rotate_kek import rotate_keystore_kek
from services.drug_safety import evaluate_medication_safety
from services.key_manager import EnvKEKProvider, HospitalKeyManager
from threshold_custodian import split_secret


class ThresholdClusterTests(unittest.TestCase):
    def test_three_node_2_of_3_shamir_http_cluster_decrypts_ckks(self):
        import tenseal as ts

        sec_ctx = ts.context(
            ts.SCHEME_TYPE.CKKS,
            poly_modulus_degree=8192,
            coeff_mod_bit_sizes=[60, 40, 40, 60],
        )
        sec_ctx.generate_galois_keys()
        sec_ctx.global_scale = 2**40
        pub_ctx = ts.context_from(sec_ctx.serialize(save_secret_key=False))
        w = np.linspace(-0.2, 0.25, NUM_PARAMS, dtype=np.float64)
        ct_bytes = ts.ckks_vector(pub_ctx, w.tolist()).serialize()

        master_key = secrets.token_bytes(32)
        wrapped_ckks = threshold_node.wrap_secret_bytes(master_key, sec_ctx.serialize(save_secret_key=True))
        shares = split_secret(master_key, threshold=2, total_shares=3)
        tokens = [secrets.token_urlsafe(32) for _ in range(3)]

        servers = []
        threads = []
        node_endpoints = []
        with tempfile.TemporaryDirectory() as td:
            try:
                for i, (sh, tok) in enumerate(zip(shares, tokens)):
                    srv, port = threshold_node.create_threshold_share_server(
                        sh, tok, audit_log_path=os.path.join(td, f"node_{i+1}.log")
                    )
                    th = threading.Thread(target=srv.serve_forever, daemon=True)
                    th.start()
                    servers.append(srv)
                    threads.append(th)
                    node_endpoints.append((f"http://127.0.0.1:{port}", tok))

                # 1 node alone CANNOT recover the 2-of-3 secret
                solo = threshold_node.ThresholdCustodianClient([node_endpoints[0]], threshold=2)
                with self.assertRaises(PermissionError):
                    solo.recover_master_key(round_number=1, accepted_hospitals=["HOSP-A", "HOSP-B"])

                # Below hospital quorum denied even with all 3 nodes online
                full = threshold_node.ThresholdCustodianClient(node_endpoints, threshold=2)
                with self.assertRaises(PermissionError):
                    full.recover_master_key(round_number=2, accepted_hospitals=["HOSP-A"])

                # Any 2 distinct nodes recover exact master key and decrypt CKKS aggregate
                pair = threshold_node.ThresholdCustodianClient([node_endpoints[0], node_endpoints[2]], threshold=2)
                recovered = pair.recover_master_key(round_number=3, accepted_hospitals=["HOSP-A", "HOSP-B"])
                self.assertEqual(recovered, master_key)
                raw_sec = threshold_node.unwrap_secret_bytes(recovered, wrapped_ckks)
                rec_sec = ts.context_from(raw_sec)
                dec = np.asarray(ts.ckks_vector_from(pub_ctx, ct_bytes).decrypt(rec_sec.secret_key()), dtype=np.float64)[:NUM_PARAMS]
                self.assertLess(float(np.max(np.abs(dec - w))), 1e-3)
            finally:
                for srv in servers:
                    srv.shutdown()
                    srv.server_close()
                for th in threads:
                    th.join(timeout=2)


class KEKRotationTests(unittest.TestCase):
    def test_dry_run_and_apply_preserve_existing_deks(self):
        old_kek = secrets.token_urlsafe(36)
        new_kek = secrets.token_urlsafe(36)
        with tempfile.TemporaryDirectory() as td:
            old_p = EnvKEKProvider(master_kek_secret=old_kek, keystore_dir=td)
            km = HospitalKeyManager(provider=old_p, keystore_dir=td)
            payload = b"synthetic-encrypted-ehr-content"
            enc = km.encrypt_envelope("HOSP-ROT-1", payload, aad=b"rec-1")

            dry = rotate_keystore_kek(td, old_kek, new_kek, apply=False)
            self.assertEqual(dry["mode"], "dry-run")
            self.assertIsNone(dry["backup_dir"])

            app = rotate_keystore_kek(td, old_kek, new_kek, apply=True)
            self.assertEqual(app["mode"], "apply")
            self.assertTrue(os.path.isdir(app["backup_dir"]))
            self.assertEqual(app["keys_processed"], 1)

            # New KEK decrypts previously encrypted ciphertext identically
            new_p = EnvKEKProvider(master_kek_secret=new_kek, keystore_dir=td)
            km_new = HospitalKeyManager(provider=new_p, keystore_dir=td)
            self.assertEqual(km_new.decrypt_envelope("HOSP-ROT-1", enc, aad=b"rec-1"), payload)


class DrugSafetyAndRolesTests(unittest.TestCase):
    def test_local_drug_safety_reports_honest_source(self):
        res = evaluate_medication_safety("Aspirin", "Penicillin", ["Warfarin"])
        self.assertEqual(res["source"], "local_helper")
        self.assertFalse(res["licensed_cds_verified"])
        self.assertTrue(any("interaction" in w.lower() for w in res["warnings"]))

    def test_pharmacist_and_lab_tech_roles_wired(self):
        with open(os.path.join(ROOT, "backend", "services", "db_service.py"), "r", encoding="utf-8") as f:
            dbs = f.read()
        self.assertIn("'pharmacist'", dbs)
        self.assertIn("'lab_tech'", dbs)
        with open(os.path.join(ROOT, "backend", "static", "workflows.js"), "r", encoding="utf-8") as f:
            wf = f.read()
        self.assertIn("pharmacist: ['tab-clinic']", wf)
        self.assertIn("lab_tech: ['tab-clinic']", wf)


if __name__ == "__main__":
    unittest.main(verbosity=2)
