"""Reject unsafe deployment settings before creating service singletons."""
from urllib.parse import urlsplit

MODES = {"dev": "development", "local": "development", "prod": "production",
         "development": "development", "test": "test", "testing": "test",
         "staging": "staging", "production": "production"}


def check_deployment(env):
    values = [env.get(key, "").strip().lower() for key in
              ("SHC_ENV", "SECUREHEALTH_ENV", "APP_ENV", "FLASK_ENV")]
    modes = {MODES.get(value) for value in values if value}
    if None in modes or len(modes) > 1:
        raise RuntimeError("Choose one consistent SecureHealth environment.")
    mode = next(iter(modes), "production")
    env["SHC_ENV"] = env["SECUREHEALTH_ENV"] = mode
    if mode in {"development", "test"}:
        return mode
    unsafe = [key for key in ("ALLOW_DEV_MNEMONIC", "ENABLE_DEMO_SEED",
              "ALLOW_DEV_CMO_AUTOSIGN", "SECUREHEALTH_ENABLE_TAMPER_DEMO",
              "ALLOW_LEGACY_CONTRACT_PATHS", "DISABLE_API_RATE_LIMIT") if env.get(key, "").strip().lower() in {"1","true","yes","on"}]
    for key in ("KMS_MASTER_KEK", "MFA_ENCRYPTION_KEY"):
        if len(env.get(key, "").strip()) < 32:
            unsafe.append(key)
    if env.get("MFA_ENCRYPTION_KEY") == env.get("KMS_MASTER_KEK"):
        unsafe.append("distinct KMS and MFA keys")
    for key in ("CLAMAV_HOST", "MYSQL_PASSWORD"):
        if not env.get(key, "").strip():
            unsafe.append(key)
    if not valid_https_origin(env.get("PUBLIC_BASE_URL", "")):
        unsafe.append("PUBLIC_BASE_URL (HTTPS origin)")
    if any(not valid_https_origin(item.strip()) for item in
           env.get("ALLOWED_ORIGINS", "").split(",") if item.strip()):
        unsafe.append("ALLOWED_ORIGINS (HTTPS origins only)")
    if env.get("FORCE_HTTPS") != "1":
        unsafe.append("FORCE_HTTPS=1")
    if unsafe:
        raise RuntimeError("Resolve deployment settings before startup: " + ", ".join(unsafe))
    return mode

def valid_https_origin(raw):
    try:
        parsed = urlsplit(raw)
        return (parsed.scheme == "https" and bool(parsed.hostname) and
                parsed.port != 0 and "@" not in parsed.netloc and
                not any(c.isspace() or c in "\\?#" for c in raw)
                and parsed.path in ("", "/"))
    except ValueError:
        return False


def doctor_access_allowed(registry, hospital_id, doctor_id):
    """Clinical access requires both current institutional and individual credentials."""
    active = registry.discover_active_verified_hospitals()
    if not any(h["hospital_id"] == hospital_id for h in active):
        return False
    return registry.has_clinical_privileges(doctor_id, hospital_id).get("allowed") is True


def tls_credentials_valid(directory):
    """Verify the configured Flower identity without generating or modifying files."""
    import datetime
    import ssl
    from pathlib import Path
    from cryptography import x509
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    root = Path(directory)
    try:
        ca = x509.load_pem_x509_certificate((root / "ca.crt").read_bytes())
        leaf = x509.load_pem_x509_certificate((root / "server.crt").read_bytes())
        now = datetime.datetime.now(datetime.timezone.utc)
        if not all(c.not_valid_before_utc <= now < c.not_valid_after_utc for c in (ca, leaf)):
            return False
        if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
            return False
        leaf.verify_directly_issued_by(ca)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "server.crt", root / "server.key", password=lambda: b"")
        return True
    except (OSError, ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm, x509.ExtensionNotFound):
        return False
