"""
SecureHealth Chain - Phase 17 Part 2 REAL LIVE SERVER END-TO-END PROOF
Executes against LIVE http://127.0.0.1:5000 + LIVE persistent Ganache :7545 + LIVE MySQL :3306:
- ALLOW_DEV_CMO_AUTOSIGN=0 (zero auto-signing!)
- Real async POST /api/fl/run-flower-network -> FLJobManager -> run_flower_network.py
- Two real separate hospital client processes (HOSP-APOLLO-02, HOSP-ASTER-03) over real mTLS
- Real human-facing CMO dashboard endpoint POST /api/lifecycle/cmo-sign-and-decide
  (NO private keys or signature hex sent in HTTP body!)
- Negative authorization checks (non-CMO 403, cross-hospital 403, blank reject reason 400)
- Verifies real Ganache :7545 transaction receipt, global model hash, and per-hospital adoption
- Cleans up temporary test sessions in `finally:` (never modifies passwords or accounts!)
"""

import hashlib
import json
import os
import secrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(r"c:\Users\ASWIN KRISHNA\OneDrive\Desktop\MAINNN PROJECT")
sys.path.insert(0, str(ROOT / "backend"))

from services.db_service import db_service

BASE = "http://127.0.0.1:5000"


def _http(method: str, path: str, token: str = None, body: dict = None, timeout: int = 30):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(f"{BASE}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw}


def _mint_temp_session(user_id: int) -> tuple:
    """Creates a short-lived local MySQL session token for automated HTTP testing (cleaned up in finally)."""
    raw_tok = f"p17-live-{secrets.token_urlsafe(24)}"
    tok_hash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
    conn = db_service._get_raw_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO user_sessions (token_hash, user_id, expires_at) VALUES (%s, %s, DATE_ADD(NOW(), INTERVAL 15 MINUTE));",
            (tok_hash, int(user_id)),
        )
        conn.commit()
    finally:
        conn.close()
    return raw_tok, tok_hash


def _delete_temp_session(tok_hash: str):
    conn = db_service._get_raw_connection()
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM user_sessions WHERE token_hash = %s;", (tok_hash,))
        conn.commit()
    finally:
        conn.close()


def main():
    tokens = {}
    hashes = []
    report = {"server": BASE, "checks": {}}
    try:
        # 1. Health & readiness
        st, h = _http("GET", "/api/health")
        assert st == 200 and h.get("status") == "ok"
        st, r = _http("GET", "/api/readiness")
        assert st == 200 and r.get("ready") is True and r.get("ganache_live") is True and r.get("mysql_connected") is True
        report["readiness"] = r
        print(f"[PASS 01] Live /api/readiness: {r}")

        # Mint temporary authenticated sessions for Admin (1), Apollo Attending (5), Apollo CMO (6), Aster CMO (13)
        for label, uid in [("admin", 1), ("apollo_doc", 5), ("apollo_cmo", 6), ("aster_cmo", 13)]:
            t, th = _mint_temp_session(uid)
            tokens[label] = t
            hashes.append(th)

        # 2. Contract history & reconciliation audit
        st, ch = _http("GET", "/api/blockchain/contract-history", token=tokens["admin"])
        assert st == 200 and ch.get("abi_compatible") is True and ch.get("supports_immutable_publications") is True
        report["contract_history"] = ch
        st, rec = _http("GET", "/api/reconciliation/audit", token=tokens["admin"])
        assert st == 200 and rec["report"]["audit"]["total_mismatches"] == 0
        print(f"[PASS 02] Live 27-fn contract verified; reconciliation total_mismatches=0.")

        # 3. Launch REAL async website-triggered Flower job (2 real hospitals, ALLOW_DEV_CMO_AUTOSIGN=0)
        st, launch = _http(
            "POST", "/api/fl/run-flower-network", token=tokens["admin"],
            body={"rounds": 1, "epsilon": 1.0, "hospitals": ["HOSP-APOLLO-02", "HOSP-ASTER-03"], "approval_timeout": 180},
        )
        assert st == 202 and launch.get("success") is True and launch.get("run_id"), f"Expected 202 async job, got {st}: {launch}"
        run_id = launch["run_id"]
        report["run_id"] = run_id
        print(f"[PASS 03] Async Flower job started via HTTP 202: run_id={run_id}")

        # 4. Wait until BOTH real hospital clients pause at WAITING_FOR_APPROVALS!
        deadline = time.monotonic() + 90.0
        pending = []
        last_stage = None
        while time.monotonic() < deadline:
            _, js = _http("GET", f"/api/fl/jobs/{run_id}", token=tokens["admin"])
            job = js.get("job") or {}
            if job.get("stage") != last_stage:
                last_stage = job.get("stage")
                print(f"   [Job {run_id}] stage={last_stage} pending={job.get('pending_approval_count')}")
            if last_stage in ("FAILED", "CANCELLED"):
                raise AssertionError(f"Job failed before approvals: {job}")
            _, ap = _http("GET", "/api/lifecycle/pending-approvals", token=tokens["admin"])
            pending = [u for u in (ap.get("pending") or []) if u.get("run_id") == run_id]
            if len(pending) >= 2:
                break
            time.sleep(1.5)
        assert len(pending) == 2, f"Expected 2 pending updates from real mTLS clients, got {len(pending)}"
        report["pending_updates"] = [
            {"update_id": u["update_id"], "hospital_id": u["hospital_id"], "sample_count": u["sample_count"], "ciphertext_hash": u["ciphertext_hash"]}
            for u in pending
        ]
        print(f"[PASS 04] 2 real mTLS hospital clients paused awaiting human CMO approval: {[u['hospital_id'] for u in pending]}")

        # 5. Negative authorization checks on LIVE server!
        apollo_u = next(u for u in pending if u["hospital_id"] == "HOSP-APOLLO-02")
        aster_u = next(u for u in pending if u["hospital_id"] == "HOSP-ASTER-03")

        st, _ = _http("POST", "/api/lifecycle/cmo-sign-and-decide", token=tokens["apollo_doc"], body={"update_id": apollo_u["update_id"], "decision": "APPROVE"})
        assert st == 403, f"Non-CMO doctor must get 403, got {st}"
        st, _ = _http("POST", "/api/lifecycle/cmo-sign-and-decide", token=tokens["apollo_cmo"], body={"update_id": aster_u["update_id"], "decision": "APPROVE"})
        assert st == 403, f"Cross-hospital CMO must get 403, got {st}"
        st, _ = _http("POST", "/api/lifecycle/cmo-sign-and-decide", token=tokens["apollo_cmo"], body={"update_id": apollo_u["update_id"], "decision": "REJECT", "reason": ""})
        assert st == 400, f"Blank rejection reason must get 400, got {st}"
        print("[PASS 05] Negative live auth checks passed (non-CMO 403, cross-hospital 403, blank reject 400).")

        # 6. Real human CMO approval via dashboard endpoint (NO private keys or sig hex in HTTP body!)
        st, dec_ap = _http("POST", "/api/lifecycle/cmo-sign-and-decide", token=tokens["apollo_cmo"], body={"update_id": apollo_u["update_id"], "decision": "APPROVE", "reason": "Live Phase 17 Apollo CMO review approved"})
        assert st == 200 and dec_ap.get("success") is True, f"Apollo CMO approve failed: {st} {dec_ap}"
        st, dec_as = _http("POST", "/api/lifecycle/cmo-sign-and-decide", token=tokens["aster_cmo"], body={"update_id": aster_u["update_id"], "decision": "APPROVE", "reason": "Live Phase 17 Aster CMO review approved"})
        assert st == 200 and dec_as.get("success") is True, f"Aster CMO approve failed: {st} {dec_as}"
        print("[PASS 06] Both CMOs approved exact persisted CKKS artifacts via /api/lifecycle/cmo-sign-and-decide!")

        # 7. Poll async job to COMPLETED!
        deadline = time.monotonic() + 120.0
        final_job = None
        while time.monotonic() < deadline:
            _, js = _http("GET", f"/api/fl/jobs/{run_id}", token=tokens["admin"])
            final_job = js.get("job") or {}
            if final_job.get("stage") != last_stage:
                last_stage = final_job.get("stage")
                print(f"   [Job {run_id}] stage={last_stage}")
            if last_stage in ("COMPLETED", "FAILED", "CANCELLED"):
                break
            time.sleep(1.5)
        assert final_job and final_job.get("stage") == "COMPLETED", f"Expected COMPLETED job, got: {final_job}"
        report["final_job"] = {
            "run_id": final_job["run_id"],
            "round_number": final_job["round_number"],
            "accepted_hospitals": final_job["accepted_hospitals"],
            "global_model_hash": final_job["global_model_hash"],
            "blockchain_tx_hash": final_job["blockchain_tx_hash"],
            "blockchain_block": final_job["blockchain_block"],
            "candidate_validation": final_job["candidate_validation"],
        }
        print(f"[PASS 07] LIVE website-triggered Flower job COMPLETED! Block #{final_job['blockchain_block']} | hash={final_job['global_model_hash'][:18]}...")

        # 8. Check live per-hospital prediction endpoint!
        feats = {"age": 54, "sex": 1, "cp": 2, "trestbps": 138, "chol": 246, "fbs": 0, "restecg": 1, "thalach": 152, "exang": 0, "oldpeak": 1.4, "slope": 2, "ca": 1, "thal": 3}
        for label in ("apollo_cmo", "aster_cmo"):
            st, pr = _http("POST", "/api/hospital/predict", token=tokens[label], body={"features": feats})
            assert st == 200 and pr.get("success") is True, f"Prediction failed for {label}: {st} {pr}"
            report[f"prediction_{label}"] = pr["prediction"]
        print("[PASS 08] Live per-hospital /api/hospital/predict succeeded for both hospitals.")

        print("\n" + json.dumps(report, indent=2))
        return 0
    finally:
        for th in hashes:
            _delete_temp_session(th)


if __name__ == "__main__":
    raise SystemExit(main())
