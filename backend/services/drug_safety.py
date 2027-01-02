"""
SecureHealth Chain - Pluggable Drug Safety & Interaction Adapter

Allows connecting an authorized external drug-interaction REST endpoint
(`DRUG_INTERACTION_API_URL` + optional `DRUG_INTERACTION_API_KEY`).
When unconfigured or unreachable, transparently falls back to the local
reference helper in `clinical_workflows.py` and always labels the exact
source (`"external_api"` vs `"local_helper"`) so clinicians never mistake
a local helper for a licensed RxNorm/SNOMED/commercial CDS database.
"""

import json
import os
import urllib.request
from typing import Any, Dict, List

from services.clinical_workflows import check_active_interactions, check_allergy_match


def evaluate_medication_safety(
    medication_name: str,
    allergies_text: str,
    active_med_names: List[str],
    timeout_seconds: float = 4.0,
) -> Dict[str, Any]:
    api_url = os.getenv("DRUG_INTERACTION_API_URL", "").strip()
    api_key = os.getenv("DRUG_INTERACTION_API_KEY", "").strip()
    warnings: List[str] = []
    source = "local_helper"

    allergy_w = check_allergy_match(medication_name, allergies_text)
    if allergy_w:
        warnings.append(allergy_w)

    if api_url:
        try:
            headers = {"Content-Type": "application/json"}
            if api_key:
                headers["Authorization"] = f"Bearer {api_key}"
            req = urllib.request.Request(
                api_url,
                data=json.dumps({
                    "medication_name": medication_name,
                    "active_medications": list(active_med_names),
                    "allergies": allergies_text,
                }).encode("utf-8"),
                headers=headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            if isinstance(body.get("warnings"), list):
                for w in body["warnings"]:
                    s = str(w).strip()
                    if s and s not in warnings:
                        warnings.append(s)
                source = "external_api"
        except Exception:
            local_w = check_active_interactions(medication_name, active_med_names)
            if local_w:
                warnings.append(local_w)
            source = "local_helper_fallback"
    else:
        local_w = check_active_interactions(medication_name, active_med_names)
        if local_w:
            warnings.append(local_w)

    return {
        "source": source,
        "licensed_cds_verified": source == "external_api",
        "warnings": warnings,
    }
