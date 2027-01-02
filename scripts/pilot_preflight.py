"""
SecureHealth Chain - Phase 8 Controlled Hospital Pilot Go/No-Go Pre-Flight Checker

Evaluates a running portal's `/api/health` and `/api/readiness` responses (or a
readiness JSON dictionary in unit tests) against strict mode-aware pilot gates.

Exits 0 ONLY when every mandatory automated gate passes ("GO_FOR_STAGING_REVIEW"
— never claims legal/clinical approval, which remains a human sign-off).
Exits 1 with an explicit blocker list otherwise ("NO_GO").
"""

import argparse
import json
import sys
import urllib.request
from typing import Any, Dict, List


def evaluate_pilot_readiness(
    readiness: Dict[str, Any],
    target_mode: str = "production",
) -> Dict[str, Any]:
    mode = (target_mode or "production").strip().lower()
    blockers: List[str] = []
    warnings: List[str] = []

    def _require(cond: bool, msg: str) -> None:
        if not cond:
            blockers.append(msg)

    # Core gates required in every mode
    _require(bool(readiness.get("ready")), "Readiness probe reported ready=false.")
    _require(bool(readiness.get("mysql_connected")), "MySQL database is not connected.")
    _require(bool(readiness.get("registry_abi_supported")), "Blockchain registry ABI check failed or offline.")
    _require(bool(readiness.get("global_model_hash_valid")), "Global model artifact integrity check failed.")
    _require(bool(readiness.get("flower_tls_valid")), "Flower mTLS certificates are missing or invalid.")
    _require(readiness.get("demo_seed_active") is False, "Demo account seeding is active (must be disabled).")

    if mode in {"staging", "production"}:
        _require(
            str(readiness.get("deployment_mode") or "").lower() in {"staging", "production"},
            f"Server is running in '{readiness.get('deployment_mode')}' mode (expected staging/production).",
        )
        _require(readiness.get("clamav_ready") is True, "ClamAV malware scanner is not ready.")
        _require(
            str(readiness.get("rate_limit_backend") or "").lower() == "redis",
            "Rate limiter is not backed by Redis (in-memory limiter is unsafe across replicas).",
        )
        _require(readiness.get("json_logs_enabled") is True, "Structured JSON logging (SHC_JSON_LOGS=1) is disabled.")
        _require(readiness.get("crl_configured") is True, "Signed X.509 CRL (FL_CRL_PATH) is not configured.")

    if mode == "production":
        _require(
            str(readiness.get("deployment_mode") or "").lower() == "production",
            "Production pilot requires SHC_ENV=production.",
        )
        kms = str(readiness.get("kms_provider") or "env").lower()
        _require(kms != "env", "External KMS/HSM provider is not configured (currently 'env').")
        _require(readiness.get("sqlcipher_available") is True, "SQLCipher page-level encryption is not installed.")
    else:
        if str(readiness.get("kms_provider") or "env").lower() == "env":
            warnings.append("Using environment-based KEK (acceptable for staging only, not production).")
        if readiness.get("sqlcipher_available") is not True:
            warnings.append("SQLCipher not installed (field-level SHENV2 encryption only).")

    return {
        "target_mode": mode,
        "decision": "GO_TECHNICAL_ONLY" if not blockers else "NO_GO",
        "technical_ready": len(blockers) == 0,
        "human_approvals_verified": False,
        "blocker_count": len(blockers),
        "blockers": blockers,
        "warnings": warnings,
    }


def fetch_readiness(base_url: str, timeout: float = 5.0) -> Dict[str, Any]:
    url = base_url.rstrip("/") + "/api/readiness"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return json.loads(err.read().decode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SecureHealth Chain pilot Go/No-Go preflight checks.")
    parser.add_argument("--url", default="http://127.0.0.1:5000", help="Target portal base URL.")
    parser.add_argument("--mode", choices=("development", "staging", "production"), default="production")
    args = parser.parse_args()

    try:
        readiness = fetch_readiness(args.url)
    except Exception as exc:
        print(json.dumps({"decision": "NO_GO", "blockers": [f"Unable to reach {args.url}/api/readiness: {exc}"]}, indent=2))
        sys.exit(1)

    result = evaluate_pilot_readiness(readiness, target_mode=args.mode)
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["technical_ready"] else 1)


if __name__ == "__main__":
    main()
