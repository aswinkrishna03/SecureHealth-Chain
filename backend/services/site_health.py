"""Read-only probes for a hospital portal, independent of coordinator-only assets."""
from contextlib import closing
import shutil
import time

from .site_scope import DATA


def probe(check):
    try:
        return bool(check())
    except Exception:
        # No driver, RPC, filesystem or credential details in probe output.
        return False


def registry_matches(ledger):
    if not ledger.check_live_ganache() or not ledger.supports_immutable_publications():
        return False
    chain, contract = ledger.ehr_target()
    return bool(chain and contract and ledger.contract_address == contract
                and ledger.w3.eth.chain_id == chain and ledger.w3.eth.get_code(contract))


def local_store(site, manager, data=DATA):
    site.preflight(data)
    key_id, active = manager.key_manager.get_active_dek(site.hospital)
    if not key_id or len(active) != 32:
        return False
    with closing(site.open_sqlite(site.files(data)[0][0], "clinical")) as conn:
        conn.execute("SELECT record_uuid,version FROM ehr_records LIMIT 0")
        conn.execute("SELECT state,created,due FROM clinical_writes LIMIT 0")
        conn.execute("SELECT seq,digest FROM clinical_events LIMIT 0")
    return True


def delivery_stats(site, data=DATA):
    """Operational counts only. Never return record identifiers or clinical content."""
    with closing(site.open_sqlite(site.files(data)[0][0], "clinical")) as conn:
        row = conn.execute("""SELECT COUNT(*), MIN(created),
            COALESCE(SUM(CASE WHEN state='review' THEN 1 ELSE 0 END),0)
            FROM clinical_writes WHERE state IN ('queued','running','review')""").fetchone()
    return {"unresolved": row[0], "oldest_seconds": max(0, int(time.time()) - row[1]) if row[1] else 0,
            "needs_review": row[2], "storage_free_bytes": shutil.disk_usage(data).free}


def site_readiness(site, manager, database, registry, ledger, scanner, limiter, worker, data=DATA):
    if not site.hospital:
        return {"ready": False, "scope": "site", "checks": {"site_bound": False}}
    checks = {
        "accounts": probe(database.probe_database),
        "clinical_store": probe(lambda: local_store(site, manager, data)),
        "site_active": probe(lambda: any(h["hospital_id"] == site.hospital
                                       for h in registry.discover_active_verified_hospitals())),
        "scanner": probe(scanner),
        "rate_limits": probe(limiter),
        "delivery_worker": probe(lambda: worker is not None and worker.is_alive()),
        "registry": probe(lambda: registry_matches(ledger)),
    }
    return {"ready": all(checks.values()), "scope": "site", "checks": checks}
