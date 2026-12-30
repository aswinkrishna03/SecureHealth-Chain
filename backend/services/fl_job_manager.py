"""
SecureHealth Chain - Phase 17G Persistent Asynchronous Federated Learning Job Manager

Replaces blocking HTTP requests with a WAL-safe SQLite-backed job state machine supporting:
- Unique run_id, round_number, model_version
- Atomic overlap prevention (only one active FL job at a time per federation)
- All 14 observable lifecycle stages
- Safe cancellation, timeout handling, stale-job recovery on restart
- Full audit trail of accepted/rejected hospitals, rejection reasons, tx hashes & privacy params
"""

import datetime
import json
import os
import secrets
import sqlite3
from typing import Any, Dict, List, Optional

JOB_STATES = (
    "CREATED",
    "DISCOVERING_HOSPITALS",
    "WAITING_FOR_PARTICIPANTS",
    "TRAINING",
    "WAITING_FOR_APPROVALS",
    "COLLECTING_UPDATES",
    "VERIFYING_UPDATES",
    "AGGREGATING",
    "VALIDATING_CANDIDATE",
    "PUBLISHING",
    "REDISTRIBUTING",
    "COMPLETED",
    "FAILED",
    "CANCELLED",
)

TERMINAL_STATES = {"COMPLETED", "FAILED", "CANCELLED"}
DEFAULT_FL_JOBS_DB = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "data", "fl_jobs.db")
)


def _utc_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


class FLJobManager:
    def __init__(self, db_path: str = DEFAULT_FL_JOBS_DB):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS fl_jobs (
                    run_id TEXT PRIMARY KEY,
                    federation_id TEXT NOT NULL,
                    round_number INTEGER NOT NULL,
                    model_version INTEGER NOT NULL,
                    stage TEXT NOT NULL,
                    initiated_by TEXT NOT NULL,
                    selected_hospitals_json TEXT NOT NULL,
                    required_quorum INTEGER NOT NULL,
                    participating_hospitals_json TEXT NOT NULL,
                    accepted_hospitals_json TEXT NOT NULL,
                    rejected_hospitals_json TEXT NOT NULL,
                    pending_approval_count INTEGER NOT NULL DEFAULT 0,
                    target_epsilon REAL NOT NULL,
                    achieved_epsilon REAL,
                    blockchain_tx_hash TEXT,
                    blockchain_block INTEGER,
                    global_model_hash TEXT,
                    candidate_validation_json TEXT,
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    error_message TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS fl_job_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    from_stage TEXT,
                    to_stage TEXT NOT NULL,
                    detail TEXT,
                    created_at TEXT NOT NULL
                );
            """)
            conn.commit()
        finally:
            conn.close()

    def recover_interrupted_jobs(self) -> List[str]:
        """Marks stale non-terminal jobs FAILED on process restart so they never block future runs."""
        now = _utc_iso()
        recovered = []
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            rows = conn.execute(
                "SELECT run_id, stage FROM fl_jobs WHERE stage NOT IN ('COMPLETED','FAILED','CANCELLED');"
            ).fetchall()
            for r in rows:
                conn.execute(
                    "UPDATE fl_jobs SET stage='FAILED', error_message='Interrupted by server restart', updated_at=? WHERE run_id=?;",
                    (now, r["run_id"]),
                )
                conn.execute(
                    "INSERT INTO fl_job_events (run_id, from_stage, to_stage, detail, created_at) VALUES (?, ?, 'FAILED', 'Recovered on restart', ?);",
                    (r["run_id"], r["stage"], now),
                )
                recovered.append(r["run_id"])
            conn.commit()
        finally:
            conn.close()
        return recovered

    def create_job(
        self,
        initiated_by: str,
        selected_hospitals: List[str],
        required_quorum: int,
        target_epsilon: float = 1.0,
        federation_id: str = "securehealth-main",
    ) -> Dict[str, Any]:
        """Atomically creates a new FL job; rejects if another non-terminal job is active."""
        now = _utc_iso()
        run_id = f"FLRUN-{secrets.token_hex(6).upper()}"
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            active = conn.execute(
                "SELECT run_id, stage FROM fl_jobs WHERE federation_id = ? AND stage NOT IN ('COMPLETED','FAILED','CANCELLED') LIMIT 1;",
                (federation_id,),
            ).fetchone()
            if active:
                raise RuntimeError(f"Overlapping FL job rejected: {active['run_id']} is currently in stage {active['stage']}.")
            row = conn.execute("SELECT COALESCE(MAX(round_number), 0) AS r, COALESCE(MAX(model_version), 0) AS v FROM fl_jobs WHERE federation_id = ?;", (federation_id,)).fetchone()
            round_num = int(row["r"]) + 1
            model_ver = int(row["v"]) + 1
            conn.execute("""
                INSERT INTO fl_jobs (
                    run_id, federation_id, round_number, model_version, stage, initiated_by,
                    selected_hospitals_json, required_quorum, participating_hospitals_json,
                    accepted_hospitals_json, rejected_hospitals_json, target_epsilon,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, 'CREATED', ?, ?, ?, '[]', '[]', '[]', ?, ?, ?);
            """, (
                run_id, federation_id, round_num, model_ver, str(initiated_by),
                json.dumps(list(selected_hospitals)), max(2, int(required_quorum)),
                float(target_epsilon), now, now,
            ))
            conn.execute(
                "INSERT INTO fl_job_events (run_id, from_stage, to_stage, detail, created_at) VALUES (?, NULL, 'CREATED', ?, ?);",
                (run_id, f"initiated_by={initiated_by} quorum={required_quorum}", now),
            )
            conn.commit()
        finally:
            conn.close()
        return self.get_job(run_id)

    def advance_stage(self, run_id: str, new_stage: str, detail: str = "", **fields) -> Dict[str, Any]:
        if new_stage not in JOB_STATES:
            raise ValueError(f"Invalid FL job stage: {new_stage}")
        now = _utc_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute("SELECT * FROM fl_jobs WHERE run_id = ?;", (run_id,)).fetchone()
            if not row:
                raise ValueError(f"Unknown FL job: {run_id}")
            if row["stage"] in TERMINAL_STATES:
                return self._row_to_dict(row)
            sets = ["stage = ?", "updated_at = ?"]
            vals: List[Any] = [new_stage, now]
            json_map = {
                "participating_hospitals": "participating_hospitals_json",
                "accepted_hospitals": "accepted_hospitals_json",
                "rejected_hospitals": "rejected_hospitals_json",
                "candidate_validation": "candidate_validation_json",
            }
            scalar_keys = {
                "pending_approval_count", "achieved_epsilon", "blockchain_tx_hash",
                "blockchain_block", "global_model_hash", "error_message",
            }
            for k, v in fields.items():
                if k in json_map:
                    sets.append(f"{json_map[k]} = ?")
                    vals.append(json.dumps(v))
                elif k in scalar_keys:
                    sets.append(f"{k} = ?")
                    vals.append(v)
            vals.append(run_id)
            conn.execute(f"UPDATE fl_jobs SET {', '.join(sets)} WHERE run_id = ?;", tuple(vals))
            conn.execute(
                "INSERT INTO fl_job_events (run_id, from_stage, to_stage, detail, created_at) VALUES (?, ?, ?, ?, ?);",
                (run_id, row["stage"], new_stage, detail, now),
            )
            conn.commit()
        finally:
            conn.close()
        return self.get_job(run_id)

    def request_cancel(self, run_id: str, actor_id: str) -> Dict[str, Any]:
        now = _utc_iso()
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute("SELECT stage FROM fl_jobs WHERE run_id = ?;", (run_id,)).fetchone()
            if not row:
                raise ValueError(f"Unknown FL job: {run_id}")
            if row["stage"] in TERMINAL_STATES:
                raise ValueError(f"Job {run_id} already finished ({row['stage']}).")
            conn.execute(
                "UPDATE fl_jobs SET cancel_requested = 1, stage = 'CANCELLED', error_message = ?, updated_at = ? WHERE run_id = ?;",
                (f"Cancelled by {actor_id}", now, run_id),
            )
            conn.execute(
                "INSERT INTO fl_job_events (run_id, from_stage, to_stage, detail, created_at) VALUES (?, ?, 'CANCELLED', ?, ?);",
                (run_id, row["stage"], f"Cancelled by {actor_id}", now),
            )
            conn.commit()
        finally:
            conn.close()
        return self.get_job(run_id)

    def _row_to_dict(self, row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "run_id": row["run_id"],
            "federation_id": row["federation_id"],
            "round_number": row["round_number"],
            "model_version": row["model_version"],
            "stage": row["stage"],
            "initiated_by": row["initiated_by"],
            "selected_hospitals": json.loads(row["selected_hospitals_json"] or "[]"),
            "required_quorum": row["required_quorum"],
            "participating_hospitals": json.loads(row["participating_hospitals_json"] or "[]"),
            "accepted_hospitals": json.loads(row["accepted_hospitals_json"] or "[]"),
            "rejected_hospitals": json.loads(row["rejected_hospitals_json"] or "[]"),
            "pending_approval_count": row["pending_approval_count"],
            "target_epsilon": row["target_epsilon"],
            "achieved_epsilon": row["achieved_epsilon"],
            "blockchain_tx_hash": row["blockchain_tx_hash"],
            "blockchain_block": row["blockchain_block"],
            "global_model_hash": row["global_model_hash"],
            "candidate_validation": json.loads(row["candidate_validation_json"]) if row["candidate_validation_json"] else None,
            "cancel_requested": bool(row["cancel_requested"]),
            "error_message": row["error_message"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def get_job(self, run_id: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM fl_jobs WHERE run_id = ?;", (run_id,)).fetchone()
            if not row:
                return None
            out = self._row_to_dict(row)
            evs = conn.execute("SELECT from_stage, to_stage, detail, created_at FROM fl_job_events WHERE run_id = ? ORDER BY id ASC;", (run_id,)).fetchall()
            out["events"] = [dict(e) for e in evs]
            return out
        finally:
            conn.close()

    def list_jobs(self, limit: int = 25) -> List[Dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM fl_jobs ORDER BY created_at DESC LIMIT ?;", (int(limit),)).fetchall()
            return [self._row_to_dict(r) for r in rows]
        finally:
            conn.close()


fl_job_manager = FLJobManager()
