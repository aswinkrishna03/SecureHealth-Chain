"""
SecureHealth Chain - Hospital-Specific Envelope Encryption Key Manager (KMS)

Architecture:
- Separates KEK (Key-Encryption Key, managed via KMSProvider) from per-hospital DEKs (Data-Encryption Keys).
- Each hospital receives an independent CSPRNG 256-bit DEK (`secrets.token_bytes(32)`).
- DEKs are NEVER stored in plaintext in databases, logs, API responses, or error messages.
  Only AES-256-GCM wrapped DEKs (`key_id`, `version`, `wrapped_dek`, `status`) are persisted.
- Supports seamless key rotation: new writes use the latest `active` DEK version while older
  documents/fields decrypt using the `key_id` recorded in their envelope header.
- Fail-closed in production: when `SECUREHEALTH_ENV=production`, missing or weak `KMS_MASTER_KEK`
  raises RuntimeError immediately at startup (no MYSQL_DATABASE-derived fallback!).
"""

import abc
import base64
import datetime
import hashlib
import json
import os
import secrets
import tempfile
import threading
from typing import Any, Dict, List, Optional, Tuple

from Crypto.Cipher import AES
from .site_scope import Site

KEYSTORE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "data", "keystore"))
ENVELOPE_MAGIC = b"SHENV2"  # SHENV2 + uint8(len(key_id)) + key_id + 12B nonce + 16B tag + ciphertext


class KMSConfigurationError(RuntimeError):
    """Raised when required KMS / master key material is missing or invalid."""


class KMSProvider(abc.ABC):
    """Abstract interface for managed KMS/HSM backends (AWS KMS, GCP KMS, Azure Key Vault, PKCS#11)."""

    @property
    @abc.abstractmethod
    def provider_id(self) -> str:
        ...

    @abc.abstractmethod
    def wrap_dek(self, hospital_id: str, plaintext_dek: bytes) -> str:
        """Wraps a 32-byte DEK and returns a base64-encoded envelope string."""
        ...

    @abc.abstractmethod
    def unwrap_dek(self, hospital_id: str, wrapped_b64: str) -> bytes:
        """Unwraps a previously wrapped DEK using AAD bound to `hospital_id`."""
        ...


class EnvKEKProvider(KMSProvider):
    """
    Environment-configured KEK provider using AES-256-GCM key wrapping with AAD bound
    to `hospital_id` (prevents cross-hospital wrapped-key transplantation!).
    In production (`SECUREHEALTH_ENV=production`), `KMS_MASTER_KEK` (base64 32 bytes or
    >=32-char secret) is STRICTLY REQUIRED.
    """

    def __init__(self, master_kek_secret: Optional[str] = None, keystore_dir: str = KEYSTORE_DIR):
        self._keystore_dir = keystore_dir
        os.makedirs(self._keystore_dir, exist_ok=True)
        self._env = os.environ.get("SECUREHEALTH_ENV", "development").strip().lower()
        raw = (master_kek_secret if master_kek_secret is not None else os.environ.get("KMS_MASTER_KEK", "")).strip()

        if not raw:
            if self._env == "production":
                raise KMSConfigurationError(
                    "KMS_MASTER_KEK is required when SECUREHEALTH_ENV=production. Refusing to start."
                )
            # Non-production local dev: persist a CSPRNG 256-bit key in gitignored keystore dir
            # (NEVER derived from MYSQL_DATABASE or any predictable string!)
            dev_kek_path = os.path.join(self._keystore_dir, ".dev_master_kek")
            if os.path.isfile(dev_kek_path):
                with open(dev_kek_path, "r", encoding="utf-8") as f:
                    raw = f.read().strip()
            else:
                raw = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
                with open(dev_kek_path, "w", encoding="utf-8") as f:
                    f.write(raw)
                try:
                    os.chmod(dev_kek_path, 0o600)
                except OSError:
                    pass
            self._provider_id = "env-kek-dev-csprng"
        else:
            if len(raw) < 24:
                raise KMSConfigurationError("KMS_MASTER_KEK must be at least 24 characters (32 random bytes recommended).")
            self._provider_id = "env-kek-production"

        try:
            decoded = base64.b64decode(raw, validate=True)
            self._kek = decoded if len(decoded) == 32 else hashlib.sha256(raw.encode("utf-8")).digest()
        except Exception:
            self._kek = hashlib.sha256(raw.encode("utf-8")).digest()

    @property
    def provider_id(self) -> str:
        return self._provider_id

    def wrap_dek(self, hospital_id: str, plaintext_dek: bytes) -> str:
        if len(plaintext_dek) != 32:
            raise ValueError("DEK must be exactly 32 bytes (AES-256).")
        nonce = secrets.token_bytes(12)
        cipher = AES.new(self._kek, AES.MODE_GCM, nonce=nonce)
        cipher.update(f"hospital:{hospital_id}".encode("utf-8"))
        ct, tag = cipher.encrypt_and_digest(plaintext_dek)
        return base64.b64encode(nonce + tag + ct).decode("ascii")

    def unwrap_dek(self, hospital_id: str, wrapped_b64: str) -> bytes:
        try:
            raw = base64.b64decode(wrapped_b64.encode("ascii"), validate=True)
            if len(raw) != 12 + 16 + 32:
                raise ValueError("Invalid wrapped DEK length.")
            nonce, tag, ct = raw[:12], raw[12:28], raw[28:]
            cipher = AES.new(self._kek, AES.MODE_GCM, nonce=nonce)
            cipher.update(f"hospital:{hospital_id}".encode("utf-8"))
            return cipher.decrypt_and_verify(ct, tag)
        except Exception as exc:
            raise KMSConfigurationError(f"Failed to unwrap DEK for hospital '{hospital_id}'.") from exc


class HospitalKeyManager:
    """Manages independent, rotatable, envelope-encrypted AES-256-GCM DEKs per hospital."""

    def __init__(self, provider: Optional[KMSProvider] = None, keystore_dir: str = KEYSTORE_DIR):
        self.site = Site.from_env(os.environ)
        self.keystore_dir = keystore_dir
        os.makedirs(self.keystore_dir, exist_ok=True)
        if provider is not None:
            self.provider: KMSProvider = provider
        else:
            kms_choice = (os.getenv("SHC_KMS_PROVIDER", "env") or "env").strip().lower()
            if kms_choice != "env":
                from .kms_providers import build_kms_provider_from_env
                self.provider = build_kms_provider_from_env()
            else:
                self.provider = EnvKEKProvider(keystore_dir=self.keystore_dir)
        self._cache: Dict[Tuple[str, str], bytes] = {}
        self._writer = threading.RLock()

    def _keystore_path(self, hospital_id: str) -> str:
        self.site.require(hospital_id)
        safe = "".join(c for c in hospital_id if c.isalnum() or c in ("-", "_"))
        if not safe:
            raise ValueError("Invalid hospital_id")
        return os.path.join(self.keystore_dir, f"{safe}_keys.json")

    def _load_metadata(self, hospital_id: str) -> List[Dict[str, Any]]:
        path = self._keystore_path(hospital_id)
        if not os.path.isfile(path):
            return []
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def _save_metadata(self, hospital_id: str, entries: List[Dict[str, Any]]) -> None:
        path = self._keystore_path(hospital_id)
        # Write the entire wrapped key set before replacing the current version.
        fd, tmp = tempfile.mkstemp(dir=self.keystore_dir, prefix=".wrapped-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(entries, stream, indent=2)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def provision_site_key(self, hospital_id: str):
        """Only the offline provisioner can initialize a fresh site's key set."""
        with self._writer:
            if not self.site.hospital or os.path.exists(self._keystore_path(hospital_id)):
                raise KMSConfigurationError("Provision a new hospital volume.")
            self._mint_dek(hospital_id, [])

    def _mint_dek(self, hospital_id: str, entries: List[Dict[str, Any]]) -> Dict[str, Any]:
        for e in entries:
            if e.get("status") == "active":
                e["status"] = "rotated"
        next_ver = (max((int(e["version"]) for e in entries), default=0)) + 1
        key_id = f"{hospital_id}:v{next_ver}"
        dek = secrets.token_bytes(32)
        wrapped = self.provider.wrap_dek(hospital_id, dek)
        entry = {
            "key_id": key_id,
            "hospital_id": hospital_id,
            "version": next_ver,
            "provider_id": self.provider.provider_id,
            "wrapped_dek": wrapped,
            "status": "active",
            "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        entries.append(entry)
        self._save_metadata(hospital_id, entries)
        self._cache[(hospital_id, key_id)] = dek
        return entry

    def get_active_dek(self, hospital_id: str) -> Tuple[str, bytes]:
        entries = self._load_metadata(hospital_id)
        active = next((e for e in reversed(entries) if e.get("status") == "active"), None)
        if not active:
            if self.site.hospital:
                raise KMSConfigurationError("Restore the original wrapped key set for this hospital.")
            active = self._mint_dek(hospital_id, entries)
        key_id = active["key_id"]
        if (hospital_id, key_id) not in self._cache:
            self._cache[(hospital_id, key_id)] = self.provider.unwrap_dek(hospital_id, active["wrapped_dek"])
        return key_id, self._cache[(hospital_id, key_id)]

    def get_dek_by_id(self, hospital_id: str, key_id: str) -> bytes:
        self.site.require(hospital_id)
        if not key_id.startswith(f"{hospital_id}:"):
            raise PermissionError("Cross-hospital key access denied.")
        if (hospital_id, key_id) in self._cache:
            return self._cache[(hospital_id, key_id)]
        entries = self._load_metadata(hospital_id)
        entry = next((e for e in entries if e.get("key_id") == key_id), None)
        if not entry:
            raise KMSConfigurationError(f"Key version '{key_id}' not found for hospital '{hospital_id}'.")
        dek = self.provider.unwrap_dek(hospital_id, entry["wrapped_dek"])
        self._cache[(hospital_id, key_id)] = dek
        return dek

    def rotate_hospital_dek(self, hospital_id: str) -> Dict[str, Any]:
        with self._writer:
            if self.site.hospital:
                self.get_active_dek(hospital_id)
            entries = self._load_metadata(hospital_id)
            new_entry = self._mint_dek(hospital_id, entries)
        return {k: new_entry[k] for k in ("key_id", "hospital_id", "version", "status", "provider_id", "created_at")}

    def list_key_metadata(self, hospital_id: str) -> List[Dict[str, Any]]:
        """Safe public metadata only — NEVER exposes plaintext or wrapped DEK bytes."""
        return [
            {k: e.get(k) for k in ("key_id", "hospital_id", "version", "status", "provider_id", "created_at")}
            for e in self._load_metadata(hospital_id)
        ]

    def export_wrapped_keystore(self, hospital_id: str) -> Dict[str, Any]:
        """Exports wrapped DEK entries for encrypted disaster-recovery backup."""
        self.get_active_dek(hospital_id)
        return {"hospital_id": hospital_id, "provider_id": self.provider.provider_id, "keys": self._load_metadata(hospital_id)}

    def import_wrapped_keystore(self, hospital_id: str, bundle: Dict[str, Any]) -> int:
        if bundle.get("hospital_id") != hospital_id or not isinstance(bundle.get("keys"), list):
            raise ValueError("Invalid wrapped keystore bundle for this hospital.")
        # Verify every wrapped key unwraps cleanly with current provider before saving
        for e in bundle["keys"]:
            self.provider.unwrap_dek(hospital_id, e["wrapped_dek"])
        self._save_metadata(hospital_id, bundle["keys"])
        self._cache = {k: v for k, v in self._cache.items() if k[0] != hospital_id}
        return len(bundle["keys"])

    def encrypt_envelope(self, hospital_id: str, plaintext: bytes, aad: bytes = b"") -> bytes:
        key_id, dek = self.get_active_dek(hospital_id)
        kid_bytes = key_id.encode("utf-8")
        if len(kid_bytes) > 255:
            raise ValueError("key_id exceeds 255 bytes.")
        nonce = secrets.token_bytes(12)
        cipher = AES.new(dek, AES.MODE_GCM, nonce=nonce)
        cipher.update(kid_bytes + b"|" + aad)
        ct, tag = cipher.encrypt_and_digest(plaintext)
        return ENVELOPE_MAGIC + bytes([len(kid_bytes)]) + kid_bytes + nonce + tag + ct

    def decrypt_envelope(self, hospital_id: str, blob: bytes, aad: bytes = b"") -> bytes:
        if not blob.startswith(ENVELOPE_MAGIC) or len(blob) < len(ENVELOPE_MAGIC) + 1 + 28:
            raise ValueError("Invalid SHENV2 encrypted envelope.")
        off = len(ENVELOPE_MAGIC)
        kid_len = blob[off]
        off += 1
        key_id = blob[off:off + kid_len].decode("utf-8")
        off += kid_len
        nonce = blob[off:off + 12]
        tag = blob[off + 12:off + 28]
        ct = blob[off + 28:]
        dek = self.get_dek_by_id(hospital_id, key_id)
        cipher = AES.new(dek, AES.MODE_GCM, nonce=nonce)
        cipher.update(key_id.encode("utf-8") + b"|" + aad)
        return cipher.decrypt_and_verify(ct, tag)

    def encrypt_field(self, hospital_id: str, value: str, field_name: str = "") -> str:
        if value is None or value == "":
            return ""
        if not self.site.hospital and str(value).startswith("env2:"):
            return str(value)
        env = self.encrypt_envelope(hospital_id, str(value).encode("utf-8"), aad=field_name.encode("utf-8"))
        return "env2:" + base64.b64encode(env).decode("ascii")

    def decrypt_field(self, hospital_id: str, stored: str, field_name: str = "") -> str:
        if not stored or not str(stored).startswith("env2:"):
            return str(stored or "")
        env = base64.b64decode(str(stored)[5:].encode("ascii"))
        return self.decrypt_envelope(hospital_id, env, aad=field_name.encode("utf-8")).decode("utf-8")


hospital_key_manager = HospitalKeyManager()
