"""
SecureHealth Chain - Authentication & Cryptographic Security Helpers
- Password complexity + common/breached password blocklist + personal-info check
- SHA-256 session & recovery token hashing (never store raw tokens in DB)
- AES-256-GCM encryption at rest for TOTP MFA secrets (PyCryptodome)
- RFC 6238 TOTP 2FA (Google Authenticator / Authy / 1Password)
- Single-use 2FA recovery backup codes
- Dummy PBKDF2 hash for constant-time unknown-email login defense
- Strict exact-origin CSRF allowlist & PUBLIC_BASE_URL helper
- Thread-safe sliding-window IP/email rate limiter
"""

import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import threading
import time
import urllib.parse
from typing import Dict, List, Optional, Tuple

try:
    from Crypto.Cipher import AES
    HAS_AES_GCM = True
except ImportError:
    AES = None
    HAS_AES_GCM = False


# ==========================================
# PASSWORD POLICY & BREACHED-PASSWORD BLOCKLIST
# ==========================================
COMMON_WEAK_PASSWORDS = {
    "password", "password1", "password12", "password123", "password1234",
    "passw0rd", "p@ssword1", "p@ssw0rd", "qwerty123", "qwerty1234",
    "admin123", "admin1234", "administrator1", "welcome1", "welcome123",
    "letmein1", "letmein123", "doctor123", "patient123", "hospital1",
    "hospital123", "health123", "changeme1", "default123", "abc12345",
    "iloveyou1", "12345678", "123456789", "1234567890", "00000000",
    "sunshine1", "princess1", "football1", "monkey123", "dragon123",
    "summer2024", "summer2025", "summer2026", "winter2026", "secure123",
}


def validate_password_strength(password: str, email: str = "", name: str = "") -> Tuple[bool, str]:
    """Enforces real-world hospital password rules including common-password & PII checks."""
    if not password or len(password) < 10:
        return False, "Password must be at least 10 characters long."
    if len(password) > 128:
        return False, "Password must be 128 characters or fewer."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must include at least one number."
    if password.lower() in COMMON_WEAK_PASSWORDS:
        return False, "This password is too common. Choose a stronger passphrase."
    pw_low = password.lower()
    if email and "@" in email:
        local = email.split("@", 1)[0].strip().lower()
        if len(local) >= 4 and local in pw_low:
            return False, "Password must not contain your email username."
    if name:
        for part in re.split(r"[\s._-]+", name.lower()):
            if len(part) >= 4 and part in pw_low:
                return False, "Password must not contain your name."
    return True, ""


def hash_session_token(raw_token: str) -> str:
    """Stores only SHA-256 digest of session/reset/challenge tokens in the database."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


# Dummy PBKDF2 hash used when an email doesn't exist so response timing matches valid-email checks.
_DUMMY_SALT = secrets.token_bytes(16)
DUMMY_PASSWORD_HASH = (
    f"{_DUMMY_SALT.hex()}$"
    f"{hashlib.pbkdf2_hmac('sha256', b'timing-defense-sentinel', _DUMMY_SALT, 310000).hex()}"
)


# ==========================================
# AES-256-GCM ENCRYPTION AT REST (FOR MFA SECRETS)
# ==========================================
_EPHEMERAL_MFA_KEY: Optional[bytes] = None
_KEY_WARNED = False


def _get_mfa_key() -> bytes:
    """Derives a 32-byte AES-256 key from MFA_ENCRYPTION_KEY env var."""
    global _EPHEMERAL_MFA_KEY, _KEY_WARNED
    env_key = os.environ.get("MFA_ENCRYPTION_KEY", "").strip()
    if env_key:
        return hashlib.sha256(env_key.encode("utf-8")).digest()
    if _EPHEMERAL_MFA_KEY is None:
        # Stable per-host local dev key derived from DATABASE name + MYSQL host so local restarts keep dev 2FA working.
        # Production deployments MUST set MFA_ENCRYPTION_KEY explicitly in environment / secret manager.
        if not _KEY_WARNED:
            print("[Security Notice] MFA_ENCRYPTION_KEY not set; using local derived dev key. Set MFA_ENCRYPTION_KEY in production.")
            _KEY_WARNED = True
        seed = f"sh-dev-mfa:{os.environ.get('MYSQL_DATABASE', 'securehealth_db')}:{os.environ.get('MYSQL_HOST', '127.0.0.1')}"
        _EPHEMERAL_MFA_KEY = hashlib.sha256(seed.encode("utf-8")).digest()
    return _EPHEMERAL_MFA_KEY


def encrypt_mfa_secret(plaintext: str) -> str:
    """Encrypts a TOTP secret using AES-256-GCM. Stored format: enc:v1:<b64(nonce|tag|ct)>."""
    if not plaintext:
        return ""
    if plaintext.startswith("enc:v1:"):
        return plaintext
    if not HAS_AES_GCM:
        raise RuntimeError("PyCryptodome (Crypto.Cipher.AES) is required to encrypt MFA secrets at rest.")
    key = _get_mfa_key()
    nonce = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    blob = base64.b64encode(nonce + tag + ciphertext).decode("ascii")
    return f"enc:v1:{blob}"


def decrypt_mfa_secret(stored: str) -> str:
    """Decrypts AES-256-GCM MFA secrets. Transparently supports legacy plaintext secrets during migration."""
    if not stored:
        return ""
    if not stored.startswith("enc:v1:"):
        return stored
    if not HAS_AES_GCM:
        raise RuntimeError("PyCryptodome (Crypto.Cipher.AES) is required to decrypt MFA secrets.")
    raw = base64.b64decode(stored[len("enc:v1:"):].encode("ascii"))
    nonce, tag, ciphertext = raw[:12], raw[12:28], raw[28:]
    cipher = AES.new(_get_mfa_key(), AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag).decode("utf-8")


# ==========================================
# RFC 6238 TOTP & RECOVERY BACKUP CODES
# ==========================================
def generate_totp_secret(num_bytes: int = 20) -> str:
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def _totp_at(secret_b32: str, counter: int, digits: int = 6) -> str:
    padded = secret_b32.strip().upper()
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def verify_totp_code(secret_b32: str, code: str, window: int = 1, interval: int = 30) -> bool:
    if not secret_b32 or not code:
        return False
    clean_code = re.sub(r"\s+", "", str(code))
    if not re.fullmatch(r"\d{6}", clean_code):
        return False
    now_counter = int(time.time() // interval)
    for offset in range(-window, window + 1):
        try:
            expected = _totp_at(secret_b32, now_counter + offset)
            if hmac.compare_digest(clean_code, expected):
                return True
        except Exception:
            return False
    return False


def build_otpauth_uri(secret_b32: str, email: str, issuer: str = "SecureHealth Chain") -> str:
    label = urllib.parse.quote(f"{issuer}:{email}")
    params = urllib.parse.urlencode({
        "secret": secret_b32,
        "issuer": issuer,
        "algorithm": "SHA1",
        "digits": 6,
        "period": 30,
    })
    return f"otpauth://totp/{label}?{params}"


def normalize_recovery_code(code: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", str(code or "")).upper()


def hash_recovery_code(code: str) -> str:
    return hashlib.sha256(f"sh-recovery:{normalize_recovery_code(code)}".encode("utf-8")).hexdigest()


def generate_recovery_codes(count: int = 8) -> Tuple[List[str], List[str]]:
    """Returns (plaintext_codes_to_show_once, sha256_hashes_to_store)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # excludes ambiguous 0/O/1/I
    plain_codes: List[str] = []
    hashed_codes: List[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(alphabet) for _ in range(8))
        formatted = f"{raw[:4]}-{raw[4:]}"
        plain_codes.append(formatted)
        hashed_codes.append(hash_recovery_code(formatted))
    return plain_codes, hashed_codes


# ==========================================
# STRICT ORIGIN & BASE URL VALIDATION
# ==========================================
def get_public_base_url(port: int) -> str:
    """Returns strictly configured PUBLIC_BASE_URL (no header injection)."""
    configured = os.environ.get("PUBLIC_BASE_URL", "").strip().rstrip("/")
    if configured:
        parsed = urllib.parse.urlparse(configured)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
    return f"http://127.0.0.1:{port}"


def get_allowed_origins(port: int) -> set:
    origins = {get_public_base_url(port)}
    protected = os.getenv("SHC_ENV", "").lower() in {"production", "prod", "staging"}
    if not protected:
        origins.update({f"http://127.0.0.1:{port}", f"http://localhost:{port}"})
    extra = os.environ.get("ALLOWED_ORIGINS", "").strip()
    if extra:
        for item in extra.split(","):
            parsed = urllib.parse.urlparse(item.strip())
            if parsed.scheme in ("http", "https") and parsed.netloc:
                origins.add(f"{parsed.scheme}://{parsed.netloc}")
    return origins


def is_exact_allowed_origin(raw_url: str, port: int) -> bool:
    if not raw_url:
        return False
    try:
        parsed = urllib.parse.urlparse(raw_url.strip())
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    return f"{parsed.scheme}://{parsed.netloc}" in get_allowed_origins(port)


# ==========================================
# BRUTE-FORCE RATE LIMITER
# ==========================================
class LoginRateLimiter:
    """Thread-safe sliding-window limiter with optional shared Redis backend (`REDIS_URL`)."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 900, lockout_seconds: int = 900, redis_store=None):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self.lockout_seconds = lockout_seconds
        self._failures: Dict[str, List[float]] = {}
        self._locked_until: Dict[str, float] = {}
        self._lock = threading.Lock()
        from .runtime_infra import shared_rate_store
        self._redis_store = shared_rate_store if redis_store is None else redis_store

    @staticmethod
    def _allow_memory_fallback():
        from .runtime_infra import require_rate_store
        require_rate_store()

    @property
    def backend_name(self) -> str:
        return self._redis_store.backend_name if (self._redis_store and self._redis_store.active) else "memory"

    def _keys(self, ip: str, email: str) -> List[str]:
        clean_ip = (ip or "unknown").strip()
        clean_email = (email or "").strip().lower()
        keys = [f"ip:{clean_ip}"]
        if clean_email:
            keys.append(f"pair:{clean_ip}:{clean_email}")
            keys.append(f"email:{clean_email}")
        return keys

    def is_locked(self, ip: str, email: str) -> Tuple[bool, int]:
        keys = self._keys(ip, email)
        if self._redis_store and self._redis_store.active:
            try:
                return self._redis_store.is_locked(keys)
            except Exception:
                self._allow_memory_fallback()
        self._allow_memory_fallback()
        now = time.time()
        with self._lock:
            max_retry = 0
            for key in keys:
                until = self._locked_until.get(key, 0.0)
                if until > now:
                    max_retry = max(max_retry, int(until - now) + 1)
                elif key in self._locked_until:
                    del self._locked_until[key]
            return (max_retry > 0, max_retry)

    def record_failure(self, ip: str, email: str) -> Tuple[bool, int, int]:
        keys = self._keys(ip, email)
        if self._redis_store and self._redis_store.active:
            try:
                return self._redis_store.record_failure(keys, self.max_attempts, self.window_seconds, self.lockout_seconds)
            except Exception:
                self._allow_memory_fallback()
        self._allow_memory_fallback()
        now = time.time()
        cutoff = now - self.window_seconds
        with self._lock:
            locked = False
            retry_after = 0
            min_remaining = self.max_attempts
            for key in keys:
                limit = self.max_attempts * 4 if key.startswith("ip:") else self.max_attempts
                recent = [t for t in self._failures.get(key, []) if t >= cutoff]
                recent.append(now)
                self._failures[key] = recent
                if len(recent) >= limit:
                    self._locked_until[key] = now + self.lockout_seconds
                    locked = True
                    retry_after = max(retry_after, self.lockout_seconds)
                    min_remaining = 0
                elif not key.startswith("ip:"):
                    min_remaining = min(min_remaining, limit - len(recent))
            return locked, retry_after, max(0, min_remaining)

    def record_success(self, ip: str, email: str) -> None:
        clean_ip = (ip or "unknown").strip()
        clean_email = (email or "").strip().lower()
        target_keys = [f"pair:{clean_ip}:{clean_email}", f"email:{clean_email}"]
        if self._redis_store and self._redis_store.active:
            try:
                self._redis_store.record_success(target_keys)
                return
            except Exception:
                self._allow_memory_fallback()
        self._allow_memory_fallback()
        with self._lock:
            for key in target_keys:
                self._failures.pop(key, None)
                self._locked_until.pop(key, None)


login_rate_limiter = LoginRateLimiter()
