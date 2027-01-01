"""
SecureHealth Chain - External Managed KMS / HSM Provider Adapters

Implements the `KMSProvider` ABC from `services.key_manager` for:
- `VaultTransitProvider`: HashiCorp Vault Transit Engine HTTP API (`VAULT_ADDR`,
  `VAULT_TOKEN`, optional `VAULT_TRANSIT_MOUNT`, `VAULT_KEY_PREFIX`)
- `AWSKMSProvider`: AWS KMS (`boto3` opt-in, `AWS_KMS_KEY_ID`)
- `GCPKMSProvider`: Explicit fail-closed interface (`GCP_KMS_KEY_NAME`)

Every external provider fails CLOSED — never silently falls back to `EnvKEKProvider`
or plaintext storage when credentials are missing or the KMS service is unreachable.
"""

import base64
import os
from typing import Optional

import requests

from .key_manager import EnvKEKProvider, KMSConfigurationError, KMSProvider


class VaultTransitProvider(KMSProvider):
    """Wraps/unwraps per-hospital DEKs via HashiCorp Vault Transit Secrets Engine."""

    def __init__(
        self,
        vault_addr: Optional[str] = None,
        vault_token: Optional[str] = None,
        mount: Optional[str] = None,
        key_prefix: str = "shc-",
        timeout_seconds: float = 5.0,
    ):
        self.vault_addr = (vault_addr or os.getenv("VAULT_ADDR", "")).strip().rstrip("/")
        self.vault_token = (vault_token or os.getenv("VAULT_TOKEN", "")).strip()
        self.mount = (mount or os.getenv("VAULT_TRANSIT_MOUNT", "transit")).strip().strip("/")
        self.key_prefix = key_prefix
        self.timeout_seconds = float(timeout_seconds)
        if not self.vault_addr or not self.vault_token:
            raise KMSConfigurationError("VaultTransitProvider requires VAULT_ADDR and VAULT_TOKEN.")

    @property
    def provider_id(self) -> str:
        return "hashicorp-vault-transit"

    def _key_name(self, hospital_id: str) -> str:
        safe = "".join(c.lower() if c.isalnum() or c == "-" else "-" for c in str(hospital_id))
        return f"{self.key_prefix}{safe}"

    def _headers(self) -> dict:
        return {"X-Vault-Token": self.vault_token, "Content-Type": "application/json"}

    def wrap_dek(self, hospital_id: str, plaintext_dek: bytes) -> str:
        if len(plaintext_dek) != 32:
            raise ValueError("DEK must be 32 bytes.")
        url = f"{self.vault_addr}/v1/{self.mount}/encrypt/{self._key_name(hospital_id)}"
        payload = {
            "plaintext": base64.b64encode(plaintext_dek).decode("ascii"),
            "context": base64.b64encode(hospital_id.encode("utf-8")).decode("ascii"),
        }
        try:
            resp = requests.post(url, json=payload, headers=self._headers(), timeout=self.timeout_seconds)
            resp.raise_for_status()
            ct = resp.json()["data"]["ciphertext"]
        except Exception as exc:
            raise KMSConfigurationError(f"Vault Transit wrap failed (fail-closed): {exc}") from exc
        return base64.b64encode(ct.encode("utf-8")).decode("ascii")

    def unwrap_dek(self, hospital_id: str, wrapped_b64: str) -> bytes:
        url = f"{self.vault_addr}/v1/{self.mount}/decrypt/{self._key_name(hospital_id)}"
        ciphertext = base64.b64decode(wrapped_b64.encode("ascii")).decode("utf-8")
        payload = {
            "ciphertext": ciphertext,
            "context": base64.b64encode(hospital_id.encode("utf-8")).decode("ascii"),
        }
        try:
            resp = requests.post(url, json=payload, headers=self._headers(), timeout=self.timeout_seconds)
            resp.raise_for_status()
            pt_b64 = resp.json()["data"]["plaintext"]
            dek = base64.b64decode(pt_b64.encode("ascii"))
        except Exception as exc:
            raise KMSConfigurationError(f"Vault Transit unwrap failed (fail-closed): {exc}") from exc
        if len(dek) != 32:
            raise KMSConfigurationError("Vault Transit returned invalid DEK length.")
        return dek


class AWSKMSProvider(KMSProvider):
    """Wraps/unwraps per-hospital DEKs via AWS KMS (requires `boto3` + IAM credentials)."""

    def __init__(self, key_id: Optional[str] = None, region_name: Optional[str] = None):
        self.key_id = (key_id or os.getenv("AWS_KMS_KEY_ID", "")).strip()
        self.region_name = (region_name or os.getenv("AWS_REGION", "")).strip() or None
        if not self.key_id:
            raise KMSConfigurationError("AWSKMSProvider requires AWS_KMS_KEY_ID.")
        try:
            import boto3  # type: ignore
        except ImportError as exc:
            raise KMSConfigurationError("AWSKMSProvider requires optional package 'boto3'.") from exc
        self._client = boto3.client("kms", region_name=self.region_name)

    @property
    def provider_id(self) -> str:
        return "aws-kms"

    def wrap_dek(self, hospital_id: str, plaintext_dek: bytes) -> str:
        if len(plaintext_dek) != 32:
            raise ValueError("DEK must be 32 bytes.")
        try:
            res = self._client.encrypt(
                KeyId=self.key_id,
                Plaintext=plaintext_dek,
                EncryptionContext={"hospital_id": str(hospital_id)},
            )
            return base64.b64encode(res["CiphertextBlob"]).decode("ascii")
        except Exception as exc:
            raise KMSConfigurationError(f"AWS KMS wrap failed (fail-closed): {exc}") from exc

    def unwrap_dek(self, hospital_id: str, wrapped_b64: str) -> bytes:
        try:
            blob = base64.b64decode(wrapped_b64.encode("ascii"))
            res = self._client.decrypt(
                CiphertextBlob=blob,
                EncryptionContext={"hospital_id": str(hospital_id)},
            )
            dek = res["Plaintext"]
        except Exception as exc:
            raise KMSConfigurationError(f"AWS KMS unwrap failed (fail-closed): {exc}") from exc
        if len(dek) != 32:
            raise KMSConfigurationError("AWS KMS returned invalid DEK length.")
        return dek


class GCPKMSProvider(KMSProvider):
    """Fail-closed Cloud KMS adapter placeholder requiring `google-cloud-kms` + `GCP_KMS_KEY_NAME`."""

    def __init__(self, key_name: Optional[str] = None):
        self.key_name = (key_name or os.getenv("GCP_KMS_KEY_NAME", "")).strip()
        if not self.key_name:
            raise KMSConfigurationError("GCPKMSProvider requires GCP_KMS_KEY_NAME.")
        try:
            from google.cloud import kms  # type: ignore
        except ImportError as exc:
            raise KMSConfigurationError("GCPKMSProvider requires optional package 'google-cloud-kms'.") from exc
        self._client = kms.KeyManagementServiceClient()

    @property
    def provider_id(self) -> str:
        return "gcp-cloud-kms"

    def wrap_dek(self, hospital_id: str, plaintext_dek: bytes) -> str:
        if len(plaintext_dek) != 32:
            raise ValueError("DEK must be 32 bytes.")
        res = self._client.encrypt(
            request={
                "name": self.key_name,
                "plaintext": plaintext_dek,
                "additional_authenticated_data": hospital_id.encode("utf-8"),
            }
        )
        return base64.b64encode(res.ciphertext).decode("ascii")

    def unwrap_dek(self, hospital_id: str, wrapped_b64: str) -> bytes:
        ct = base64.b64decode(wrapped_b64.encode("ascii"))
        res = self._client.decrypt(
            request={
                "name": self.key_name,
                "ciphertext": ct,
                "additional_authenticated_data": hospital_id.encode("utf-8"),
            }
        )
        if len(res.plaintext) != 32:
            raise KMSConfigurationError("GCP Cloud KMS returned invalid DEK length.")
        return res.plaintext


def build_kms_provider_from_env() -> KMSProvider:
    """Selects KMS provider strictly from `SHC_KMS_PROVIDER` (`env`, `vault`, `aws`, `gcp`)."""
    choice = (os.getenv("SHC_KMS_PROVIDER", "env") or "env").strip().lower()
    if choice == "env":
        return EnvKEKProvider()
    if choice == "vault":
        return VaultTransitProvider()
    if choice == "aws":
        return AWSKMSProvider()
    if choice == "gcp":
        return GCPKMSProvider()
    raise KMSConfigurationError(f"Unsupported SHC_KMS_PROVIDER '{choice}'. Choose env, vault, aws, or gcp.")
