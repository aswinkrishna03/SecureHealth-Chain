"""
Phase 10 Security Hardening Verification Suite
- Automated AST security & route audit (`scripts/security_route_audit.py`)
- Per-route API rate limiting (`APIRateLimiter` -> 429 & Retry-After)
- Off-site WORM hash-chained audit checkpoint shipper + tamper detection
"""

import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (ROOT, os.path.join(ROOT, "backend"), os.path.join(ROOT, "scripts")):
    if p not in sys.path:
        sys.path.insert(0, p)

import security_route_audit
import ship_audit_checkpoint
from services.runtime_infra import APIRateLimiter, SessionIdleTracker


class Phase10SecurityHardeningTests(unittest.TestCase):
    def test_session_idle_timeout_and_forget(self):
        tr = SessionIdleTracker(idle_timeout_seconds=120)
        self.assertTrue(tr.touch_and_check("hash-1", now=1000.0))
        self.assertTrue(tr.touch_and_check("hash-1", now=1119.0))
        # Idle gap > 120s expires session
        self.assertFalse(tr.touch_and_check("hash-1", now=1250.0))
        # After forget, a fresh token starts clean
        tr.forget("hash-1")
        self.assertTrue(tr.touch_and_check("hash-1", now=2000.0))
    def test_ast_security_audit_clean(self):
        report = security_route_audit.run_audit()
        self.assertTrue(report["clean"], json.dumps(report, indent=2))
        self.assertGreater(report["files_scanned"], 40)
        self.assertGreater(report["api_routes_checked"], 80)
        self.assertEqual(report["unauthenticated_api_routes"], [])

    def test_per_route_api_rate_limiter(self):
        rl = APIRateLimiter()
        # Health/readiness probes are exempt
        for i in range(200):
            ok, _ = rl.check("/api/health", "10.0.0.1", now=1000.0)
            self.assertTrue(ok)
        # FL launch limited to 5 req / 60s
        for i in range(5):
            ok, retry = rl.check("/api/fl/run-flower-network", "10.0.0.2", now=1000.0)
            self.assertTrue(ok)
            self.assertEqual(retry, 0)
        ok, retry = rl.check("/api/fl/run-flower-network", "10.0.0.2", now=1005.0)
        self.assertFalse(ok)
        self.assertGreater(retry, 0)
        # Window resets cleanly after 60s
        ok, _ = rl.check("/api/fl/run-flower-network", "10.0.0.2", now=1061.0)
        self.assertTrue(ok)
        # Upload endpoint limited to 10 req / 60s
        for i in range(10):
            self.assertTrue(rl.check("/api/patient/reports/upload", "10.0.0.3", now=2000.0)[0])
        self.assertFalse(rl.check("/api/patient/reports/upload", "10.0.0.3", now=2001.0)[0])

    def test_worm_ndjson_hash_chain_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as td:
            log = os.path.join(td, "worm.ndjson")
            ship_audit_checkpoint.append_worm_ndjson(log, {"hospital_id": "H1", "seq": 1, "digest": "aaa"})
            ship_audit_checkpoint.append_worm_ndjson(log, {"hospital_id": "H1", "seq": 2, "digest": "bbb"})
            ok = ship_audit_checkpoint.verify_worm_ndjson(log)
            self.assertTrue(ok["valid"])
            self.assertEqual(ok["entries"], 2)

            # Tamper with line 1 -> verify_worm_ndjson catches it immediately
            with open(log, "r", encoding="utf-8") as f:
                lines = f.readlines()
            lines[0] = lines[0].replace('"seq": 1', '"seq": 99')
            with open(log, "w", encoding="utf-8") as f:
                f.writelines(lines)
            bad = ship_audit_checkpoint.verify_worm_ndjson(log)
            self.assertFalse(bad["valid"])

    def test_gate2_model_adoption_requires_cmo_and_no_auto_adopt(self):
        with open(os.path.join(ROOT, "backend", "server.py"), "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn('if not doctor.get("is_head_doctor"):', src)
        self.assertIn('if body.get("confirmed") is not True:', src)
        self.assertIn('GLOBAL_MODEL_ADOPTED_BY_CMO', src)
        self.assertIn('"adoption_mode": "pending_cmo_approval"', src)
        self.assertNotIn('Persist redistributed global model in every participating hospital', src)
        # Independent on-chain cross-check prevents dual weights+hash JSON tampering
        self.assertIn("chain_verify = blockchain_ledger.get_global_model_hash_on_chain(latest_round)", src)
        with open(os.path.join(ROOT, "fl_core", "flower_client.py"), "r", encoding="utf-8") as f:
            fc_src = f.read()
        self.assertIn("REJECTED_CHAIN_MISMATCH", fc_src)
        self.assertIn("blockchain_ledger.get_global_model_hash_on_chain(server_round)", fc_src)

    def test_upload_exif_stripping_and_pdf_polyglot_blocking(self):
        import io
        from PIL import Image
        from services.malware_scanner import scan_document_bytes, strip_image_metadata

        # Disguised Windows PE executable rejected
        pe = scan_document_bytes(b"MZ\x90\x00fake-binary", ext=".pdf")
        self.assertFalse(pe["clean"])
        self.assertEqual(pe["signature"], "DISGUISED_EXECUTABLE")

        # PDF with embedded JavaScript / EmbeddedFile rejected
        js_pdf = scan_document_bytes(b"%PDF-1.4\n1 0 obj << /JavaScript (app.alert(1)) >> endobj", ext=".pdf")
        self.assertFalse(js_pdf["clean"])
        emb_pdf = scan_document_bytes(b"%PDF-1.4\n1 0 obj << /EmbeddedFile >> endobj", ext=".pdf")
        self.assertFalse(emb_pdf["clean"])

        # JPEG EXIF GPS/Make metadata stripped cleanly
        img = Image.new("RGB", (16, 16), color=(100, 150, 200))
        exif = img.getexif()
        exif[271] = "SecretCameraMake"
        buf = io.BytesIO()
        img.save(buf, format="JPEG", exif=exif.tobytes())
        raw_jpeg = buf.getvalue()
        self.assertIn(b"SecretCameraMake", raw_jpeg)
        cleaned = strip_image_metadata(raw_jpeg, ".jpg")
        self.assertNotIn(b"SecretCameraMake", cleaned)
        with Image.open(io.BytesIO(cleaned)) as check:
            self.assertEqual(check.size, (16, 16))
            self.assertEqual(len(check.getexif()), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
