"""
SecureHealth Chain - Transactional Blockchain Anchor Outbox Worker

Decouples durable hospital clinical writes from blockchain RPC availability:
1. Clinical EHR create/update writes the EHR row, version row, AND an `ehr_outbox`
   row atomically in one SQLite transaction.
2. This worker (invoked immediately for low-latency happy paths and periodically
   in the background) submits pending items to `blockchain_ledger.register_ehr_record`,
   verifies `on_chain is True` (mined receipt.status == 1), updates both
   `ehr_outbox` and `ehr_records`, and invalidates the anchor cache.
3. Failed/unavailable RPC calls back off exponentially and stop at `max_attempts`
   (`EXHAUSTED`), leaving the local clinical record intact and auditable.
"""

import threading
import time
from typing import Any, Callable, Dict, List, Optional


class AnchorOutboxWorker:
    def __init__(
        self,
        hospital_db_manager: Any,
        blockchain_ledger: Any,
        audit_callback: Optional[Callable[..., Any]] = None,
        poll_interval_seconds: float = 15.0,
        base_backoff_seconds: float = 10.0,
        max_backoff_seconds: float = 600.0,
    ):
        self.hdm = hospital_db_manager
        self.ledger = blockchain_ledger
        self.audit_callback = audit_callback
        self.poll_interval_seconds = float(poll_interval_seconds)
        self.base_backoff_seconds = float(base_backoff_seconds)
        self.max_backoff_seconds = float(max_backoff_seconds)
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._dispatch_lock = threading.Lock()

    def _backoff_seconds(self, attempts: int) -> float:
        return min(self.max_backoff_seconds, self.base_backoff_seconds * (3 ** max(0, attempts - 1)))

    def process_entry(self, hospital_id: str, entry: Dict[str, Any]) -> Dict[str, Any]:
        """Submits one claimed outbox item and persists its outcome atomically."""
        with self._dispatch_lock:
            chain_key = entry["chain_key"]
            record_hash = entry["record_hash"]
            doctor_chain_id = entry.get("doctor_chain_id") or "DOC-UNSPECIFIED"
            attempts = int(entry.get("attempts") or 0) + 1
            max_attempts = int(entry.get("max_attempts") or 5)

            tx_hash: Optional[str] = None
            block_number: Optional[int] = None
            status = "FAILED"
            last_error: Optional[str] = None

            try:
                result = self.ledger.register_ehr_record(
                    chain_key,
                    record_hash,
                    doctor_id=doctor_chain_id,
                    hospital_id=hospital_id,
                )
                if result.get("on_chain") is True and result.get("tx_hash"):
                    tx_hash = result["tx_hash"]
                    block_number = result.get("block_number")
                    status = "ANCHORED"
                else:
                    last_error = str(result.get("consensus") or "On-chain receipt unavailable or reverted")
                    status = "EXHAUSTED" if attempts >= max_attempts else "FAILED"
            except Exception as exc:
                last_error = str(exc)[:300]
                status = "EXHAUSTED" if attempts >= max_attempts else "FAILED"

            next_retry_at = None if status in ("ANCHORED", "EXHAUSTED") else (time.time() + self._backoff_seconds(attempts))
            updated = self.hdm.mark_outbox_result(
                hospital_id=hospital_id,
                outbox_id=int(entry["id"]),
                status=status,
                attempts=attempts,
                tx_hash=tx_hash,
                block_number=block_number,
                last_error=last_error,
                next_retry_at=next_retry_at,
            )

            if hasattr(self.ledger, "invalidate_anchor_cache"):
                self.ledger.invalidate_anchor_cache(tx_hash)

            if self.audit_callback is not None:
                try:
                    self.audit_callback(
                        record_uuid=entry["record_uuid"],
                        action="EHR_HASH_SEALED_ON_CHAIN" if status == "ANCHORED" else "EHR_OUTBOX_RETRY_DEFERRED",
                        status="VERIFIED_AUTHENTIC" if status == "ANCHORED" else status,
                        details=(
                            f"Outbox anchored v{entry['version']} on block #{block_number}."
                            if status == "ANCHORED"
                            else f"Outbox attempt {attempts}/{max_attempts} ({status}): {last_error}"
                        ),
                        tx_hash=tx_hash,
                    )
                except Exception:
                    pass

            return updated or {
                "id": entry["id"],
                "status": status,
                "tx_hash": tx_hash,
                "block_number": block_number,
                "attempts": attempts,
                "last_error": last_error,
            }

    def process_hospital(self, hospital_id: str, limit: int = 10, only_outbox_id: Optional[int] = None) -> List[Dict[str, Any]]:
        entries = self.hdm.claim_outbox_entries(hospital_id, limit=limit, only_outbox_id=only_outbox_id)
        return [self.process_entry(hospital_id, entry) for entry in entries]

    def process_all(self, limit_per_hospital: int = 10) -> Dict[str, List[Dict[str, Any]]]:
        summary: Dict[str, List[Dict[str, Any]]] = {}
        try:
            hospital_ids = self.hdm.list_hospital_ids()
        except Exception:
            hospital_ids = []
        for hid in hospital_ids:
            results = self.process_hospital(hid, limit=limit_per_hospital)
            if results:
                summary[hid] = results
        return summary

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.wait(self.poll_interval_seconds):
                try:
                    self.process_all()
                except Exception:
                    pass

        self._thread = threading.Thread(target=_loop, name="shc-anchor-outbox", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
