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
              "ALLOW_LEGACY_CONTRACT_PATHS") if env.get(key, "").strip().lower() in {"1","true","yes","on"}]
    for key in ("KMS_MASTER_KEK", "MFA_ENCRYPTION_KEY"):
        if len(env.get(key, "").strip()) < 32:
            unsafe.append(key)
    if env.get("MFA_ENCRYPTION_KEY") == env.get("KMS_MASTER_KEK"):
        unsafe.append("distinct KMS and MFA keys")
    for key in ("CLAMAV_HOST", "MYSQL_PASSWORD"):
        if not env.get(key, "").strip():
            unsafe.append(key)
    url = urlsplit(env.get("PUBLIC_BASE_URL", ""))
    if (url.scheme != "https" or not url.hostname or url.username or url.password
            or url.path not in ("", "/") or url.query or url.fragment):
        unsafe.append("PUBLIC_BASE_URL (HTTPS origin)")
    if env.get("FORCE_HTTPS") != "1":
        unsafe.append("FORCE_HTTPS=1")
    if unsafe:
        raise RuntimeError("Resolve deployment settings before startup: " + ", ".join(unsafe))
    return mode
