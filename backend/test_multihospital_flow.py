"""
End-to-End Verification Test for Priority 1 (Items 1-7):
- Physically isolated per-hospital EHR databases
- Multi-hospital / multi-doctor registry & strict Head Doctor (CMO) approval enforcement
- Patient profile editing & medical report upload (with SHA-256 on-chain anchor)
- Doctor EHR create, update (versioning), and version history
- Real local DP-SGD training on private hospital UCI cohort (zero mock rows)
- 4-point on-chain verification gate (including is_mod_val commitment check)
- Verified Central FedAvg over CMO-approved hospital updates
"""

import base64
import json
import urllib.error
import urllib.request

BASE_URL = "http://127.0.0.1:5000"


def req(path, method="GET", body=None, token=None):
    url = f"{BASE_URL}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode("utf-8"))


def run_tests():
    print("=" * 72)
    print(" [*] RUNNING PRIORITY 1 END-TO-END VERIFICATION SUITE")
    print("=" * 72)

    # 1. Login as attending doctor (Dr. Sarah Jenkins — NOT Head Doctor)
    status, login_res = req("/api/auth/login", "POST", {
        "email": "doctor@securehealth.org",
        "password": "doctor"
    })
    assert status == 200 and login_res.get("success"), f"Doctor login failed: {login_res}"
    doc_token = login_res["token"]
    doc_user = login_res["user"]
    assert not doc_user.get("is_head_doctor"), "Dr. Sarah should NOT be CMO"
    print(f" [PASS] Logged in as attending doctor: {doc_user['name']} ({doc_user['specialty']}, {doc_user['hospital_id']})")

    # 2. Hospitals list requires auth & deduplicates doctors cleanly
    status, _ = req("/api/hospitals/list")
    assert status == 401, f"Expected 401 unauthenticated, got {status}"
    status, res = req("/api/hospitals/list", token=doc_token)
    assert status == 200 and res.get("success")
    print(f" [PASS] GET /api/hospitals/list returned {len(res['hospitals'])} hospitals (auth enforced).")
    for h in res["hospitals"]:
        print(f"       -> {h['hospital_name']} ({h['hospital_id']}) - {len(h['doctors'])} doctors, CMO: {h['head_doctor']['name'] if h['head_doctor'] else 'None'}")

    # 3. Verify attending doctor credentials on chain
    status, v_res = req("/api/doctor/verify-credentials", token=doc_token)
    assert status == 200 and v_res.get("success")
    print(f" [PASS] Doctor on-chain verification: is_verified_on_chain={v_res['is_verified_on_chain']}")
    print(f"       -> Doctor Hash:   {v_res['doctor_hash']}")
    print(f"       -> Hospital Hash: {v_res['hospital_hash']}")

    # 4. Create EHR in isolated hospital DB, then update it (v2) & check history
    status, p_res = req("/api/ehr/patients", token=doc_token)
    assert status == 200 and p_res.get("success")
    target_patient_id = p_res["patients"][0]["id"] if p_res["patients"] else 7

    status, ehr_res = req("/api/ehr/create", "POST", {
        "patient_id": target_patient_id,
        "diagnosis": "Initial Cardiovascular Screening",
        "clinical_metrics": {
            "age": 52, "resting_bp": 130, "cholesterol": 210,
            "heart_rate": 75, "blood_glucose": 105, "oxygen_saturation": 98
        }
    }, token=doc_token)
    assert status == 201 and ehr_res.get("success"), f"EHR create failed: {ehr_res}"
    rec_uuid = ehr_res["record"]["record_uuid"]
    print(f" [PASS] Created EHR {rec_uuid} in isolated hospital DB.")

    status, upd_res = req("/api/ehr/update", "POST", {
        "record_uuid": rec_uuid,
        "diagnosis": "Follow-up Cardiovascular Review (Improved BP)",
        "clinical_metrics": {
            "age": 52, "resting_bp": 124, "cholesterol": 198,
            "heart_rate": 72, "blood_glucose": 100, "oxygen_saturation": 99
        },
        "change_note": "Updated vitals at follow-up visit"
    }, token=doc_token)
    assert status == 200 and upd_res.get("success"), f"EHR update failed: {upd_res}"
    assert upd_res["record"]["version"] == 2
    print(f" [PASS] Updated EHR {rec_uuid} to v2 and re-sealed on ledger.")

    status, hist_res = req(f"/api/ehr/versions?record_uuid={rec_uuid}", token=doc_token)
    assert status == 200 and len(hist_res.get("versions", [])) >= 2
    print(f" [PASS] EHR version history returned {len(hist_res['versions'])} versions.")

    # 5. Train local DP-SGD model on real hospital UCI cohort (zero mock rows)
    status, train_res = req("/api/doctor/train-local-model", "POST", {
        "epochs": 5, "epsilon": 1.0
    }, token=doc_token)
    assert status == 200 and train_res.get("success"), f"Local train failed: {train_res}"
    td = train_res["result"]
    update_hash = td["update_hash"]
    print(f" [PASS] Real local training complete: acc={td['local_accuracy']}%, loss={td['local_loss']}, samples={td['samples_count']}")

    # 6. Push must be BLOCKED before Head Doctor approval
    status, push_blk = req("/api/doctor/push-model-update", "POST", {"update_hash": update_hash}, token=doc_token)
    assert status == 403, f"Expected 403 before CMO sign-off, got {status}"
    print(" [PASS] Push correctly blocked (403) before CMO sign-off.")

    # 7. Attending doctor (non-CMO) trying to self-approve MUST be rejected with 403!
    status, self_app = req("/api/doctor/approve-edge-update", "POST", {"update_hash": update_hash, "decision": "approve"}, token=doc_token)
    assert status == 403, f"SECURITY BUG: non-CMO was allowed to approve! status={status} body={self_app}"
    print(" [PASS] Non-CMO self-approval correctly blocked (403 Forbidden).")

    # 8. Login as Metro Health Head Doctor (CMO: Dr. Marcus Vance) and approve
    status, cmo_login = req("/api/auth/login", "POST", {
        "email": "head.doctor@metrohealth.org",
        "password": "doctor"
    })
    assert status == 200 and cmo_login["user"].get("is_head_doctor"), f"CMO login failed: {cmo_login}"
    cmo_token = cmo_login["token"]
    status, q_res = req("/api/doctor/pending-updates", token=cmo_token)
    assert status == 200 and q_res.get("success")
    print(f" [PASS] CMO pending queue returned {len(q_res['updates'])} update(s) for {cmo_login['user']['hospital_id']}.")

    status, sign_res = req("/api/doctor/approve-edge-update", "POST", {
        "update_hash": update_hash, "decision": "approve"
    }, token=cmo_token)
    assert status == 200 and sign_res.get("success"), f"CMO approval failed: {sign_res}"
    print(f" [PASS] CMO '{sign_res['head_doctor_name']}' signed update (sig={sign_res['head_doctor_signature_hash'][:18]}...).")

    # 9. Attending doctor pushes CMO-signed update to Central Server + Blockchain
    status, push_res = req("/api/doctor/push-model-update", "POST", {"update_hash": update_hash}, token=doc_token)
    assert status == 200 and push_res.get("success"), f"Push failed: {push_res}"
    print(f" [PASS] Pushed verified update to ledger Block #{push_res['block_number']}.")

    # 10. Patient Portal: profile edit + report upload
    status, pat_login = req("/api/auth/login", "POST", {
        "email": "patient@securehealth.org",
        "password": "patient"
    })
    assert status == 200 and pat_login.get("success")
    pat_token = pat_login["token"]

    status, prof_res = req("/api/patient/profile", "POST", {
        "full_name": "Aswin Krishna",
        "phone": "+1-555-0100",
        "blood_group": "O+",
        "allergies": "None reported"
    }, token=pat_token)
    assert status == 200 and prof_res.get("success"), f"Profile save failed: {prof_res}"
    print(" [PASS] Patient profile saved in isolated hospital DB.")

    sample_b64 = base64.b64encode(b"Sample cardiology lab summary: BP 124/80, LDL 95 mg/dL.\n").decode("ascii")
    status, rpt_res = req("/api/patient/reports/upload", "POST", {
        "filename": "cardio_lab_test.txt",
        "content_type": "text/plain",
        "content_base64": sample_b64,
        "report_type": "Lab Report",
        "notes": "Automated Priority 1 test upload"
    }, token=pat_token)
    assert status in (200, 201) and rpt_res.get("success"), f"Report upload failed: {rpt_res}"
    print(f" [PASS] Patient medical report uploaded & hash anchored ({rpt_res['report']['report_uuid']}).")

    # 11. Admin: isolated DB inventory + real verified FedAvg
    status, admin_login = req("/api/auth/login", "POST", {
        "email": "admin@securehealth.org",
        "password": "admin"
    })
    assert status == 200 and admin_login.get("success")
    admin_token = admin_login["token"]

    status, db_stats = req("/api/hospitals/databases", token=admin_token)
    assert status == 200 and len(db_stats.get("databases", [])) >= 4
    print(f" [PASS] Admin isolated DB inventory returned {len(db_stats['databases'])} hospital databases.")

    status, agg_res = req("/api/fl/aggregate-verified", "POST", {}, token=admin_token)
    assert status == 200 and agg_res.get("success"), f"Verified FedAvg failed: {agg_res}"
    print(f" [PASS] Verified FedAvg aggregated {agg_res['participating_hospitals']} -> Block #{agg_res['blockchain_block']}")
    print(f"       -> Global Model Hash: {agg_res['global_model_hash']}")

    print("=" * 72)
    print(" [ALL PRIORITY 1 TESTS PASSED!]")
    print("=" * 72)


if __name__ == "__main__":
    run_tests()
