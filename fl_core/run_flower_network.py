"""
SecureHealth Chain - Strict Dynamic Multi-Process Flower Federated Network Launcher
Discovers ACTIVE, verified hospital nodes dynamically from the authoritative
IdentityTrustRegistry (NO hardcoded 4-hospital list), enforces configurable quorum,
checks EVERY child process return code, and verifies the fresh run manifest before exiting 0.
"""

import argparse
import json
import math
import os
import secrets
import subprocess
import sys
import time
from typing import List, Optional, Tuple

_backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "backend"))
if _backend_dir not in sys.path:
    sys.path.insert(0, _backend_dir)

from services.governance_service import GovernanceService, governance_service as default_governance_service
from services.identity_registry import IdentityTrustRegistry, identity_registry as default_identity_registry


def discover_hospitals_for_round(
    registry: Optional[IdentityTrustRegistry] = None,
    governance: Optional[GovernanceService] = None,
    requested_hospitals: Optional[List[str]] = None,
) -> Tuple[List[str], int]:
    """
    Dynamically discovers ACTIVE, verified, non-expired hospitals for an FL round.
    Excludes PENDING_VERIFICATION, SUSPENDED, REVOKED, and expired hospitals.
    Returns (selected_hospital_ids, required_quorum).
    """
    reg = registry or default_identity_registry
    gov = governance or default_governance_service
    active = reg.discover_active_verified_hospitals()
    active_ids = [h["hospital_id"] for h in active]

    if requested_hospitals:
        wanted = [h.strip().upper() for h in requested_hospitals if h.strip()]
        invalid = [hid for hid in wanted if hid not in active_ids]
        if invalid:
            raise ValueError(
                f"Cannot include unverified, suspended, revoked, or expired hospital(s) in FL round: {invalid}"
            )
        selected = wanted
    else:
        selected = active_ids

    if not selected:
        raise RuntimeError(
            "No ACTIVE verified hospitals found in the authoritative IdentityTrustRegistry. "
            "Onboard, verify, and activate hospitals via /api/identity/hospitals before starting Flower."
        )

    policy = gov.get_quorum_policy()
    min_p = int(policy.get("min_participants", 2))
    min_ratio = float(policy.get("min_ratio", 0.5))
    max_p = int(policy.get("max_participants", 100))
    if len(selected) > max_p:
        selected = selected[:max_p]
    if len(selected) < min_p:
        raise RuntimeError(
            f"Quorum policy not met: {len(selected)} active verified hospital(s) available, "
            f"but min_participants={min_p}."
        )
    required_quorum = max(min_p, math.ceil(len(selected) * min_ratio))
    return selected, required_quorum


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", default="127.0.0.1:8085")
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--epsilon", type=float, default=1.0)
    parser.add_argument("--run-id", default="")
    parser.add_argument("--hospitals", default="", help="Optional comma-separated subset of ACTIVE verified hospital IDs.")
    parser.add_argument("--registry-db", default="", help="Optional override path to identity_registry.db.")
    parser.add_argument("--approval-timeout", type=float, default=180.0, help="Seconds each client waits for independent CMO approval.")
    args = parser.parse_args()

    reg = IdentityTrustRegistry(db_path=args.registry_db) if args.registry_db else default_identity_registry
    requested = [h for h in args.hospitals.split(",") if h.strip()] if args.hospitals else None
    try:
        hospitals, required_quorum = discover_hospitals_for_round(registry=reg, requested_hospitals=requested)
    except (ValueError, RuntimeError) as exc:
        print(f"[Launcher ERROR] {exc}", file=sys.stderr)
        sys.exit(6)

    here = os.path.dirname(os.path.abspath(__file__))
    manifest_path = os.path.join(here, "last_flower_run.json")
    run_id = args.run_id or secrets.token_hex(8)
    py = sys.executable

    server_cmd = [
        py, os.path.join(here, "flower_server.py"),
        "--address", args.address,
        "--rounds", str(args.rounds),
        "--min-clients", str(required_quorum),
        "--expected-clients", str(len(hospitals)),
        "--epsilon", str(args.epsilon),
        "--run-id", run_id,
    ]
    if args.registry_db:
        server_cmd.extend(["--registry-db", args.registry_db])
    print(f"[Launcher] Discovered {len(hospitals)} ACTIVE verified hospital(s): {hospitals} (quorum={required_quorum})")
    print(f"[Launcher] Starting Flower Central Server ({args.address}, run_id={run_id})...")
    server_proc = subprocess.Popen(server_cmd)
    time.sleep(2.5)

    client_procs = {}
    failed = []
    try:
        for hid in hospitals:
            cmd = [
                py, os.path.join(here, "flower_client.py"),
                "--hospital-id", hid,
                "--server", args.address,
                "--epsilon", str(args.epsilon),
                "--rounds", str(args.rounds),
                "--approval-timeout", str(args.approval_timeout),
            ]
            if args.registry_db:
                cmd.extend(["--registry-db", args.registry_db])
            print(f"[Launcher] Starting Hospital Flower Client: {hid}")
            client_procs[hid] = subprocess.Popen(cmd)

        server_rc = server_proc.wait()
        if server_rc != 0:
            failed.append(("flower_server", server_rc))

        for hid, cp in client_procs.items():
            try:
                rc = cp.wait(timeout=30)
            except subprocess.TimeoutExpired:
                cp.terminate()
                rc = cp.wait(timeout=5)
            if rc != 0:
                failed.append((hid, rc))
    finally:
        for cp in client_procs.values():
            if cp.poll() is None:
                cp.terminate()
        if server_proc.poll() is None:
            server_proc.terminate()

    if failed:
        print(f"[Launcher ERROR] One or more Flower processes failed: {failed}", file=sys.stderr)
        sys.exit(1)

    if not os.path.isfile(manifest_path):
        print("[Launcher ERROR] Fresh run manifest missing after Flower exit.", file=sys.stderr)
        sys.exit(2)
    with open(manifest_path, "r", encoding="utf-8") as mf:
        manifest = json.load(mf)
    if manifest.get("run_id") != run_id:
        print(f"[Launcher ERROR] Stale run manifest detected (expected {run_id}, got {manifest.get('run_id')}).", file=sys.stderr)
        sys.exit(3)
    if int(manifest.get("distinct_accepted_count", 0)) < required_quorum:
        print(f"[Launcher ERROR] Only {manifest.get('distinct_accepted_count')}/{required_quorum} required hospitals accepted.", file=sys.stderr)
        sys.exit(4)
    if not manifest.get("on_chain") or not manifest.get("blockchain_tx_hash"):
        print("[Launcher ERROR] Global model hash was not anchored on live Ethereum.", file=sys.stderr)
        sys.exit(5)

    print(
        f"[Launcher PASS] run_id={run_id} | {manifest['distinct_accepted_count']}/{len(hospitals)} hospitals accepted "
        f"(quorum={required_quorum}) | acc={manifest['held_out_accuracy']}% | Block #{manifest['blockchain_block']}"
    )


if __name__ == "__main__":
    main()
