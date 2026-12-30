"""
Automated Tests for Patient Data Upload, Encryption at Rest, Magic-Byte Validation & Integrity
Run:
    python backend/test_patient_uploads.py
"""

import hashlib
import os
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
for p in (ROOT, os.path.join(ROOT, "backend"), os.path.join(ROOT, "fl_core")):
    if p not in sys.path:
        sys.path.insert(0, p)

from services.hospital_db_manager import HospitalDatabaseManager


def run():
    print("=" * 72)
    print(" [*] RUNNING PATIENT DATA UPLOAD & ENCRYPTION-AT-REST TESTS")
    print("=" * 72)
    with tempfile.TemporaryDirectory() as td:
        mgr = HospitalDatabaseManager(root_dir=td)

        # 1. Valid PDF encrypted at rest
        pdf_bytes = b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"
        rpt = mgr.save_report(
            "HOSP-METRO-01", "RPT-PDF-01", 7, "lab_panel.pdf", pdf_bytes,
            "application/pdf", "Lab Result", "Lipid panel", 7, "0x" + "a" * 64,
        )
        assert rpt["encrypted_at_rest"] is True and rpt["cipher"] == "AES-256-GCM-ENVELOPE-V2"
        # Raw bytes on disk MUST NOT contain plaintext PDF header!
        _, stored_path = mgr.get_report_file("HOSP-METRO-01", "RPT-PDF-01")
        disk_bytes = open(stored_path, "rb").read()
        assert b"%PDF-1.4" not in disk_bytes and disk_bytes.startswith(b"SHENV2")
        # Authorized in-memory decrypt matches byte-for-byte
        _, dec_bytes = mgr.get_report_bytes("HOSP-METRO-01", "RPT-PDF-01")
        assert dec_bytes == pdf_bytes
        assert "0x" + hashlib.sha256(dec_bytes).hexdigest() == rpt["file_hash"]
        print(" [PASS] 1. PDF encrypted at rest (AES-256-GCM), zero plaintext on disk, exact decrypt + SHA-256 match.")

        # 2. Disguised executable renamed to .pdf MUST be rejected!
        try:
            mgr.save_report("HOSP-METRO-01", "RPT-BAD-01", 7, "malware.pdf", b"MZ\x90\x00FAKE_EXE", "application/pdf", "Lab", "", 7)
            raise AssertionError("Executable disguised as PDF must be rejected!")
        except ValueError:
            pass
        # Fake PNG rejected
        try:
            mgr.save_report("HOSP-METRO-01", "RPT-BAD-02", 7, "fake.png", b"NOT_A_PNG", "image/png", "Scan", "", 7)
            raise AssertionError("Fake PNG must be rejected!")
        except ValueError:
            pass
        # Binary null bytes inside .txt rejected
        try:
            mgr.save_report("HOSP-METRO-01", "RPT-BAD-03", 7, "bad.txt", b"hello\x00world", "text/plain", "Note", "", 7)
            raise AssertionError("Binary null bytes in TXT must be rejected!")
        except ValueError:
            pass
        print(" [PASS] 2. Disguised EXE/.pdf, fake PNG, and binary-in-TXT all rejected by magic-byte check.")

        # 3. Hospital isolation: Apollo cannot see or download Metro's report
        assert mgr.list_reports("HOSP-APOLLO-02") == []
        assert mgr.get_report_bytes("HOSP-APOLLO-02", "RPT-PDF-01") is None
        print(" [PASS] 3. Cross-hospital report isolation enforced.")

        # 4. Tampering encrypted file on disk fails GCM authentication!
        buf = bytearray(disk_bytes)
        buf[-3] ^= 0xFF
        with open(stored_path, "wb") as f:
            f.write(buf)
        try:
            mgr.get_report_bytes("HOSP-METRO-01", "RPT-PDF-01")
            raise AssertionError("Tampered encrypted report must fail GCM authentication!")
        except ValueError:
            pass
        print(" [PASS] 4. Tampered encrypted report fails AES-256-GCM authentication.")

        # 5. Delete removes both DB row and encrypted file
        deleted = mgr.delete_report("HOSP-METRO-01", "RPT-PDF-01")
        assert deleted is not None
        assert mgr.list_reports("HOSP-METRO-01") == []
        assert not os.path.exists(stored_path)
        print(" [PASS] 5. Report delete removes both DB entry and encrypted file.")

    print("=" * 72)
    print(" [ALL 5 PATIENT UPLOAD & ENCRYPTION TESTS PASSED!]")
    print("=" * 72)


if __name__ == "__main__":
    run()
