"""
SecureHealth Chain - Real Multi-Process Flower Federated Network Launcher
Starts:
  - 1 Central Flower FL Server (with 4-point on-chain verification gate + FedAvg)
  - 4 Separate Hospital Flower Client processes (each reading ONLY its own isolated DB):
      HOSP-METRO-01 (Cleveland Cohort)
      HOSP-APOLLO-02 (Hungarian Cohort)
      HOSP-ASTER-03 (Zurich Cohort)
      HOSP-CITY-04 (VA Long Beach Cohort)

Run:
    python fl_core/run_flower_network.py
"""

import argparse
import os
import subprocess
import sys
import time

HOSPITALS = ["HOSP-METRO-01", "HOSP-APOLLO-02", "HOSP-ASTER-03", "HOSP-CITY-04"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--address", default="127.0.0.1:8085")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--epsilon", type=float, default=1.0)
    args = parser.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    py = sys.executable
    server_cmd = [
        py, os.path.join(here, "flower_server.py"),
        "--address", args.address,
        "--rounds", str(args.rounds),
        "--min-clients", str(len(HOSPITALS)),
        "--epsilon", str(args.epsilon),
    ]
    print(f"[Launcher] Starting Flower Central Server ({args.address})...")
    server_proc = subprocess.Popen(server_cmd)
    time.sleep(2.5)

    client_procs = []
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
            client_procs.append(subprocess.Popen(cmd))
        server_proc.wait()
        for cp in client_procs:
            cp.wait(timeout=30)
    finally:
        for cp in client_procs:
            if cp.poll() is None:
                cp.terminate()
        if server_proc.poll() is None:
            server_proc.terminate()
    print("[Launcher] Flower multi-hospital federated training finished.")


if __name__ == "__main__":
    main()
