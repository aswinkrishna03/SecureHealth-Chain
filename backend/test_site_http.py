"""Private fixture for scripts/test_site_mysql.py. Never run against a deployed portal."""
import base64
import contextlib
import datetime
import hashlib
import http.client
import json
import os
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


def exercise(server, port):
    site = server.SITE
    hid = site.hospital
    db = server.db_service
    password = os.environ["BOOTSTRAP_ADMIN_PASSWORD"]
    hospital = "Test Clinic " + hid
    evidence = hashlib.sha256(b"synthetic review fixture").hexdigest()
    expiry = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=5)).isoformat()
    review = dict(credential_expires_at=expiry, evidence_doc_ref="fixture-review",
                  review_reason="Independent test review", verification_source="manual_document_review")

    def request(path, token="", body=None, expected=200, key=None, *, retried=False):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Idempotency-Key"] = key
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            conn.request("GET" if body is None else "POST", "/api/" + path,
                         None if body is None else json.dumps(body), headers=headers)
            response = conn.getresponse()
            result = json.loads(response.read())
            if response.status == 429 and expected != 429 and path.startswith("auth/") and not retried:
                # Seven independent fixtures share one IP. Respect the production rate window.
                delay = int(response.getheader("Retry-After"))
                assert 1 <= delay <= 60
                conn.close()
                time.sleep(delay + 1)
                return request(path, token, body, expected, key, retried=True)
            assert response.status == expected, (path, response.status, expected)
            return result
        finally:
            conn.close()

    def login(email):
        return request("auth/login", body=dict(email=email, password=password))["token"]

    from manage_site import add_reviewer, add_operator_account
    add_reviewer("Fixture Reviewer", "review@example.test", password)
    add_reviewer("Fixture Approver", "approve@example.test", password)
    admin = login("operator@example.test")
    reviewer = login("review@example.test")
    approver = login("approve@example.test")
    request("hospitals/databases?hospital_id=" + hid + "&hospital_id=OTHER", admin, expected=403)
    request("hospitals/register", admin, {"hospital_id": "OTHER"}, 403)
    request("fl/run-flower-network", admin, {"hospitals": [hid]}, 403)
    request("hospitals/register", admin, dict(hospital_id=hid, hospital_name=hospital,
            legal_registration_no="TEST-100", institutional_licence_no="TEST-200",
            node_address="0x" + "1" * 40, evidence_doc_sha256=evidence), 201)
    assert not request("hospitals/public-list")["hospitals"]
    verify = dict(review, hospital_id=hid, approve=True)
    request("identity/hospitals/verify", admin, verify, 403)
    request("identity/hospitals/verify", reviewer, verify)
    request("identity/hospitals/activate", reviewer, {"hospital_id": hid}, 403)
    request("identity/hospitals/activate", approver, {"hospital_id": hid})
    directory = request("hospitals/public-list")
    assert directory["invitation_required"] and [h["hospital_id"] for h in directory["hospitals"]] == [hid]
    print("PASS", hid, "three independent administrators, scoped directory, query and body checks")
    email = "patient@example.test"
    register = dict(name="Test Account", email=email, password=password, hospital_name=hospital)
    request("auth/register", body=register, expected=400)
    params = dict(email=email, chart_ref="CHART-TEST-1", identity_checked=True, action="issue")

    def invite():
        return request("admin/patient-invitations", admin, params)["invitation"]

    first = invite()
    request("admin/patient-invitations", admin, dict(params, action="revoke"))
    request("auth/register", body=dict(register, invitation=first), expected=202)
    expired = invite()
    with db._get_raw_connection() as conn, conn.cursor() as cursor:
        cursor.execute("UPDATE site_invitations SET expires_at=UTC_TIMESTAMP()")
    request("auth/register", body=dict(register, invitation=expired), expected=202)
    old = invite()
    code = invite()
    request("auth/register", body=dict(register, invitation=old), expected=202)
    request("auth/register", body=dict(register, invitation=code, email="other@example.test"), expected=202)
    assert not db.get_user_by_email(email) and not db.get_user_by_email("other@example.test")
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda _: request("auth/register", body=dict(register, invitation=code), expected=202), range(2)))
    patient = login(email)
    pid = request("auth/me", patient)["user"]["id"]
    request("admin/patient-invitations", patient, params, 403)
    request("admin/patient-invitations", admin, dict(params, email="other@example.test"), 409)
    with db._get_raw_connection() as conn, conn.cursor() as cursor:
        cursor.execute("SELECT COUNT(*) n FROM users WHERE role='patient'")
        assert cursor.fetchone()["n"] == 1
        cursor.execute("SELECT COUNT(*) n FROM audit_logs WHERE action='PATIENT_LINKED'")
        assert cursor.fetchone()["n"] == 1
        cursor.execute("SELECT token_digest FROM site_invitations")
        assert cursor.fetchone()["token_digest"] is None
    print("PASS single-use invitation, revocation, expiry, reissue, concurrent redemption, RBAC and chart binding")
    doctor = dict(hospital_id=hid, name="Clinical Fixture", email="doctor@example.test", password=password,
                  license_number="TEST-1234", registration_council="Test", specialty="Medicine",
                  evidence_doc_sha256=evidence)
    request("hospitals/assign-doctor", admin, doctor, 201)
    request("hospitals/assign-doctor", admin, dict(doctor, email="duplicate@example.test",
                                                 license_number="TEST1234"), 409)
    assert not db.get_user_by_email("duplicate@example.test")
    doc = login(doctor["email"])
    did = server.get_doctor_chain_id(db.get_user_by_email(doctor["email"]))
    request("ehr/list", doc, expected=403)
    assert not request("clinical/summary", patient)["doctors"]
    check = dict(review, doctor_id=did, verify_affiliation=True)
    request("identity/doctors/verify", admin, check, 403)
    request("identity/doctors/verify", reviewer, dict(check, evidence_doc_ref=""), 400)
    request("identity/doctors/verify", reviewer, dict(check, verification_source="authoritative_registry_api"), 503)
    request("identity/doctors/verify", reviewer, check)
    assert request("auth/me", doc)["user"]["is_verified"]
    doctor_uid = db.get_user_by_email(doctor["email"])["id"]
    assert request("clinical/summary", patient)["doctors"][0]["id"] == doctor_uid
    assert not request("auth/me", doc)["user"]["is_head_doctor"]
    request("identity/doctors/cmo/authorize", approver, dict(doctor_id=did, hospital_id=hid,
                                                            signer_address="0x" + "0" * 40), 400)
    request("identity/doctors/cmo/authorize", approver, dict(doctor_id=did, hospital_id=hid,
                                                            signer_address="0x" + "2" * 40))
    assert request("auth/me", doc)["user"]["is_head_doctor"]
    request("identity/doctors/cmo/revoke", approver, dict(doctor_id=did, reason="Fixture"))
    assert not request("auth/me", doc)["user"]["is_head_doctor"]
    print("PASS canonical licence uniqueness, manual verification, unavailable registry, CMO grant and revocation")
    profile = "patient/profile?patient_id=" + str(pid)

    def consent(share):
        request("patient/consent", patient, dict(record_sharing_consent=share, research_consent=False))

    request(profile, doc, expected=403)
    assert not request("ehr/patients", doc)["patients"]
    assert not request("clinical/summary", doc)["patients"]
    add_operator_account("Pharmacy Fixture", "pharmacy@example.test", password, "pharmacist")
    add_operator_account("Lab Fixture", "lab@example.test", password, "lab_tech")
    pharmacy, lab = login("pharmacy@example.test"), login("lab@example.test")
    request("labs", pharmacy, expected=403)
    request("prescriptions", lab, expected=403)
    request("prescriptions/create", pharmacy, {}, 403)
    request("labs/create", lab, {}, 403)
    request("ehr/list", lab, expected=403)
    assert request("auth/sessions", pharmacy)["sessions"]
    assert not request("clinical/summary", pharmacy)["doctors"]
    assert set(request("clinical/summary", lab)["summary"]) == {"labs_pending","labs_critical","labs_total"}
    request("patient/consent/history?patient_id=" + str(pid), doc, expected=403)
    consent(True)
    assert request("ehr/patients", doc)["patients"][0]["id"] == pid
    request(profile, doc)
    assert request("clinical/summary", doc)["patients"][0]["id"] == pid
    rx_data = dict(patient_id=pid, medication_name="Synthetic item", dosage="fixture", frequency="test")
    request("prescriptions/create", doc, dict(rx_data, allergy_override="false"), 400)
    request("prescriptions/create", doc, dict(rx_data, ehr_record_uuid="UNKNOWN"), 409)
    rx = request("prescriptions/create", doc, rx_data, 201)["prescription"]
    order = request("labs/create", doc, dict(patient_id=pid, test_name="Fixture test"), 201)["lab_order"]
    dispense = dict(rx_uuid=rx["rx_uuid"], status="DISPENSED")
    collect = dict(order_uuid=order["order_uuid"], status="SAMPLE_COLLECTED")
    assert len(request("prescriptions", pharmacy)["prescriptions"]) == 1
    assert len(request("labs", lab)["labs"]) == 1
    consent(False)
    for token in (doc, pharmacy):
        request("prescriptions/status", token, dispense, 403)
        assert not request("prescriptions", token)["prescriptions"]
    for token in (doc, lab):
        request("labs/status", token, collect, 403)
        assert not request("labs", token)["labs"]
    request("abdm/export/lab?order_uuid=" + order["order_uuid"], lab, expected=403)
    request("abdm/export/prescription?rx_uuid=" + rx["rx_uuid"], pharmacy, expected=403)
    consent(True)
    request("prescriptions/status", pharmacy, dispense)
    request("labs/status", lab, collect)
    consent(False)
    request("labs/result", lab, dict(order_uuid=order["order_uuid"], result_value="Synthetic"), 403)
    print("PASS scoped staff, patient directory privacy, prescription and lab consent on reads, writes and exports")
    request(profile, doc, expected=403)
    record = dict(patient_id=pid, diagnosis="Synthetic workflow test", clinical_metrics={"age": 40})
    request("ehr/create", doc, record, 403)
    consent(True)
    with ThreadPoolExecutor(max_workers=2) as pool:
        writes = list(pool.map(lambda _: request("ehr/create", doc, record, 201, "first-visit-1"), range(2)))
    assert {w["replayed"] for w in writes} == {False, True}
    assert len({w["record"]["record_uuid"] for w in writes}) == 1
    request("ehr/create", doc, dict(record, diagnosis="Changed"), 409, "first-visit-1")
    request("ehr/create", doc, record, 400, "short")
    request("admin/anchors", patient, expected=403)
    info = request("admin/anchors", admin)
    assert info["audit_valid"] and len(info["jobs"]) == 1
    print("PASS two concurrent writes, conflicting replay, invalid key, queue authorization and local audit")
    rows = request("ehr/list", patient)["records"]
    assert len(rows) == 1 and not rows[0].get("blockchain_tx_hash")
    assert not server.EHR_RECORDS_DB
    rid = rows[0]["record_uuid"]
    revision = dict(record_uuid=rid, expected_version=1, diagnosis="Revised synthetic finding",
                    change_note="Corrected fixture finding", confirmed=True)
    request("ehr/update", doc, dict(revision, confirmed=False), 400)
    request("ehr/update", doc, revision, key="correct-1")
    assert request("ehr/update", doc, revision, key="correct-1")["replayed"]
    request("ehr/update", doc, revision, 409)
    replay = request("ehr/create", doc, record, 201, "first-visit-1")
    assert replay["record"]["version"] == 1 and replay["record"]["diagnosis"] == record["diagnosis"]
    assert len(request("admin/anchors", admin)["jobs"]) == 2
    for token, status in ((patient, 200), (admin, 403)):
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        try:
            conn.request("GET", rows[0]["qr_code_url"], headers={"Authorization": "Bearer " + token})
            resp = conn.getresponse()
            assert resp.status == status
            if status == 200:
                assert resp.read().startswith(b"\x89PNG") and "no-store" in resp.getheader("Cache-Control")
        finally:
            conn.close()
    versions = request("ehr/versions?record_uuid=" + rid, patient)["versions"]
    assert [v["version"] for v in versions] == [2, 1]
    assert versions[0]["change_note"] == revision["change_note"]
    assert versions[0]["diagnosis"] == revision["diagnosis"] and versions[1]["diagnosis"] == record["diagnosis"]
    assert request("ehr/list", patient)["records"][0]["version"] == 2
    print("PASS confirmed correction, stale update conflict, patient version history")
    consent(False)
    request(profile, doc)  # Option A treating clinician exception
    request("identity/doctors/status", approver, dict(doctor_id=did, status="SUSPENDED", reason="Fixture"))
    request("ehr/list", doc, expected=403)
    request("identity/doctors/verify", reviewer, check, 403)
    assert not request("auth/me", doc)["user"]["is_verified"]
    assert not request("clinical/summary", patient)["doctors"]
    request("appointments/create", patient, dict(doctor_id=doctor_uid, scheduled_at=expiry), 403)
    print("PASS pending and suspended clinicians excluded from appointment booking")
    print("PASS private by default, consent grant and withdrawal, local EHR, treating doctor, suspended session")
    from services.site_scope import ScopeDenied
    from services.hospital_db_manager import HospitalDatabaseManager
    worker = HospitalDatabaseManager()
    content = b"Synthetic integration fixture"
    payload = dict(filename="example.txt", content_type="text/plain",
                   content_base64=base64.b64encode(content).decode(), report_type="Other", notes="Fixture only")
    upload = "patient/reports/upload"
    result = request(upload, patient, payload, 201, "upload-report-1")["report"]
    report_id = result["report_uuid"]
    assert request(upload, patient, payload, 201, "upload-report-1")["report"]["report_uuid"] == report_id
    assert worker.get_report_bytes(hid, report_id)[1] == content
    verify_file = request("patient/reports/verify", patient, {"report_uuid":report_id})
    assert not verify_file["is_authentic"] and verify_file["status"] == "UNANCHORED"
    assert request("admin/anchors", admin)["counts"]["local"] == 1
    print("PASS encrypted report, single upload on retry and local integrity without false chain confirmation")
    assert worker.list_ehrs(hid)[0]["record_uuid"] == rows[0]["record_uuid"]
    assert worker.load_local_training_matrix(hid)[0] == []
    for method in (worker.db_path, worker.uploads_dir, worker.key_manager.get_active_dek):
        try:
            method("OTHER")
        except ScopeDenied:
            continue
        raise AssertionError("Expected restricted storage")
    worker.key_manager.rotate_hospital_dek(hid)
    assert worker.get_report_bytes(hid, report_id)[1] == content
    assert worker.list_ehrs(hid)[0]["version"] == 2
    print("PASS pre-rotation clinical history and encrypted report remain readable after key rotation")
    with contextlib.closing(db._get_raw_connection()) as conn, contextlib.closing(conn.cursor()) as cur:
        cur.execute("UPDATE user_sessions SET last_activity_at=UNIX_TIMESTAMP()-3601 WHERE token_hash=%s",
                    (server.hash_session_token(lab),))
    request("auth/me", lab, expected=401)
    assert db.get_session(server.hash_session_token(lab)) is None
    next_password = "B8!" + secrets.token_hex(20)
    change = request("auth/change-password", pharmacy, dict(current_password=password, new_password=next_password))
    assert change["token"] != pharmacy
    request("auth/me", pharmacy, expected=401)
    assert request("auth/me", change["token"])["user"]["role"] == "pharmacist"
    with contextlib.closing(db._get_raw_connection()) as conn, contextlib.closing(conn.cursor()) as cur:
        cur.execute("UPDATE users SET is_verified=FALSE WHERE email=%s", ("pharmacy@example.test",))
    request("prescriptions", change["token"], expected=403)
    print("PASS persisted idle expiry, bearer session rotation, old token rejection and staff revocation")
    request("identity/hospitals/credentials", admin, dict(hospital_id=hid, legal_registration_no="TEST-100",
            institutional_licence_no="TEST-202", evidence_doc_sha256=evidence, evidence_doc_ref="fixture"))
    assert not request("hospitals/public-list")["hospitals"]
    request("admin/patient-invitations", admin, dict(params, chart_ref="TEST-02"), 403)
    print("PASS replacement institutional credentials require renewed verification")
    request("auth/logout", patient, {})
    request("auth/me", patient, expected=401)
    print("PASS independent reader sees the same EHR, no unconsented training data, scoped keys and session logout")


def main():
    here = Path(__file__).resolve()
    if (not __debug__ or not os.getenv("SHC_TEST_ROOT") or os.getenv("MYSQL_HOST") != "127.0.0.1"
            or os.getenv("MYSQL_USER") not in {"alpha", "beta"} or os.getenv("SHC_ENV") != "development"
            or here.parents[2] != Path(os.environ["SHC_TEST_ROOT"]).resolve()):
        raise SystemExit("Use scripts/test_site_mysql.py with a disposable database.")
    with open(os.devnull, "w") as sink, contextlib.redirect_stdout(sink):
        import server
    class QuietHandler(server.SecureHealthHandler):
        def log_message(self, *args):
            pass

    with server.ThreadedSecureHealthServer(("127.0.0.1", 0), QuietHandler) as httpd:
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            exercise(server, httpd.server_address[1])
        finally:
            httpd.shutdown()
            thread.join()


if __name__ == "__main__":
    main()
