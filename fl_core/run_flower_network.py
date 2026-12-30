"""
SecureHealth Chain - Strict Multi-Process Flower Federated Network Launcher
Checks EVERY child process return code (central server + all 4 hospital clients)
and verifies the fresh run manifest before exiting 0.
"""

import argparse
import json
import os
import secrets
import subprocess
import sys
import time

HOSPITALS = ["HOSP-METRO-01", "HOSP-APOLLO-02", "HOSP-ASTER-03", "HOSP-CITY-04"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", default="127.0.0.1:8085")
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--epsilon", type=float, default=1.0)
    parser.add_argument("--run-id", default="")
    args = parser.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    manifest_path = os.path.join(here, "last_flower_run.json")
    run_id = args.run_id or secrets.token_hex(8)
    py = sys.executable

    server_cmd = [
        py, os.path.join(here, "flower_server.py"),
        "--address", args.address,
        "--rounds", str(args.rounds),
        "--min-clients", str(len(HOSPITALS)),
        "--epsilon", str(args.epsilon),
        "--run-id", run_id,
    ]
    print(f"[Launcher] Starting Flower Central Server ({args.address}, run_id={run_id})...")
    server_proc = subprocess.Popen(server_cmd)
    time.sleep(2.5)

    client_procs = {}
    failed = []
    try:
        for hid in HOSPITALS:
            cmd = [
                py, os.path.join(here, "flower_client.py"),
                "--hospital-id", hid,
                "--server", args.address,
                "--epsilon", str(args.epsilon),
                "--rounds", str(args.rounds),
            ]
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
    if int(manifest.get("distinct_accepted_count", 0)) < len(HOSPITALS):
        print(f"[Launcher ERROR] Only {manifest.get('distinct_accepted_count')}/{len(HOSPITALS)} hospitals accepted.", file=sys.stderr)
        sys.exit(4)
    if not manifest.get("on_chain") or not manifest.get("blockchain_tx_hash"):
        print("[Launcher ERROR] Global model hash was not anchored on live Ethereum.", file=sys.stderr)
        sys.exit(5)

    print(
        f"[Launcher PASS] run_id={run_id} | {manifest['distinct_accepted_count']}/{len(HOSPITALS)} hospitals accepted | "
        f"acc={manifest['held_out_accuracy']}% | Block #{manifest['blockchain_block']}"
    )


if __name__ == "__main__":
    main()
