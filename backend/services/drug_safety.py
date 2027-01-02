"""
SecureHealth Chain - Pluggable Drug Safety & Interaction Adapter

Allows connecting an authorized external drug-interaction REST endpoint
(`DRUG_INTERACTION_API_URL` + optional `DRUG_INTERACTION_API_KEY`).
Reports whether the external service responded, the local reference helper
was used, or a configured provider failed. The prescribing workflow blocks
configured provider failures in protected deployments.
"""

import json
import os
import urllib.request
from urllib.parse import urlsplit
from typing import Any, Dict, List

from services.clinical_workflows import check_active_interactions, check_allergy_match


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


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
            endpoint = urlsplit(api_url)
            if endpoint.scheme != "https" or not endpoint.hostname or endpoint.username is not None:
                raise ValueError("The configured provider requires HTTPS without embedded credentials.")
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
            with urllib.request.build_opener(_NoRedirect()).open(req, timeout=timeout_seconds) as resp:
                raw = resp.read(65537)
            if len(raw) > 65536:
                raise ValueError("Unexpected provider response size.")
            body = json.loads(raw.decode("utf-8"))
            if not isinstance(body, dict) or not isinstance(body.get("warnings"), list):
                raise ValueError("Invalid provider response.")
            for item in body["warnings"]:
                if not isinstance(item, str) or not item.strip():
                    raise ValueError("Invalid warning format.")
                if item.strip() not in warnings:
                    warnings.append(item.strip())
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
        "licensed_cds_verified": False,  # An HTTP response cannot establish provider licensing.
        "warnings": warnings,
    }
