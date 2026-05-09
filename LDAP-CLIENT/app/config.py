"""LDAP-CLIENT configuration.

Loads runtime settings from environment variables (or .env). Production-mode
validation refuses to start with insecure default secrets. Set
``APP_ENV=production`` to enable strict checks.
"""

import logging
import os
import re
import secrets

from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


def _env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


_MIN_SECRET_LEN = 24


# ── Runtime ──
APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").strip().upper()

# ── LDAP Settings ──
LDAP_HOST = os.getenv("LDAP_HOST", "localhost")
LDAP_PORT = _env_int("LDAP_PORT", 389)
LDAP_BASE_DN = os.getenv("LDAP_BASE_DN", "dc=local")
LDAP_USE_SSL = _env_bool("LDAP_USE_SSL", False)

# ── Mail Settings ──
MAIL_DOMAIN = os.getenv("MAIL_DOMAIN", "local")
SMTP_HOST = os.getenv("SMTP_HOST", "localhost")
SMTP_PORT = _env_int("SMTP_PORT", 587)
SMTP_USER = os.getenv("SMTP_USER", "appmailer@local")
# No insecure default — production validation refuses to start without one.
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM = os.getenv("SMTP_FROM", "appmailer@local")
SMTP_STARTTLS = _env_bool("SMTP_STARTTLS", True)

# ── App Settings ──
# No insecure default — production validation refuses to start without one.
APP_SECRET_KEY = os.getenv("APP_SECRET_KEY", "")
OTP_TTL_SECONDS = _env_int("OTP_TTL_SECONDS", 300)
APP_HOST = os.getenv("APP_HOST", "0.0.0.0")
APP_PORT = _env_int("APP_PORT", 8000)
ROUNDCUBE_URL = os.getenv("ROUNDCUBE_URL", "http://127.0.0.1/roundcube/")

# Persistent state — replaces in-memory dicts that were lost on restart.
CLIENT_DB_PATH = os.getenv("CLIENT_DB_PATH", "./data/client.db")

# Web session lifetime (hours).
SESSION_TTL_HOURS = _env_int("SESSION_TTL_HOURS", 8)

# ── Lockout Policy ──
AUTH_FAILURE_MAX_ATTEMPTS = _env_int("AUTH_FAILURE_MAX_ATTEMPTS", 5)
AUTH_FAILURE_BLOCK_MINUTES = _env_int("AUTH_FAILURE_BLOCK_MINUTES", 15)
AUTH_FAILURE_WINDOW_MINUTES = _env_int("AUTH_FAILURE_WINDOW_MINUTES", 15)
AUTH_LOCK_REQUIRES_ADMIN_UNLOCK = _env_bool("AUTH_LOCK_REQUIRES_ADMIN_UNLOCK", False)
ADMIN_UNLOCK_SECRET = os.getenv("ADMIN_UNLOCK_SECRET", "")

# ── Per-IP form rate limit ──
RATE_LIMIT_PER_MINUTE = _env_int("RATE_LIMIT_PER_MINUTE", 5)

# ── Secure cookies ──
# Set to true behind HTTPS. Production with APP_ENV=production warns when false.
COOKIE_SECURE = _env_bool("COOKIE_SECURE", False)

# ── Proxy admin API ──
PROXY_ADMIN_API_URL = os.getenv("PROXY_ADMIN_API_URL", "http://localhost:4000/api")
PROXY_ADMIN_SECRET = os.getenv("PROXY_ADMIN_SECRET", "")

# Exact placeholders that must never be accepted in production. The validator
# also rejects anything that *starts with* one of the prefixes in
# ``_INSECURE_PREFIXES`` so common templating patterns like "change-me-*" or
# "CHANGE_ME_*" are caught regardless of the trailing label.
_INSECURE_EXACT = {
    "",
    "secret",
    "password",
    "admin",
}
_INSECURE_PREFIXES = (
    "change-me",
    "change_me",
    "changeme",
    "CHANGE_ME",
    "your-secret",
    "your_secret",
    "replace-me",
    "replace_me",
    "placeholder",
)


_WEAK_PATTERN = re.compile(
    r"^(?:secret|password|admin|root|test|demo|example|pass(?:word)?\d*[!@#$%^&*]*)$",
    re.IGNORECASE,
)


def _is_insecure(value: str) -> bool:
    v = (value or "").strip()
    if v in _INSECURE_EXACT:
        return True
    lower = v.lower()
    if any(lower.startswith(p.lower()) for p in _INSECURE_PREFIXES):
        return True
    return bool(_WEAK_PATTERN.fullmatch(v))


def is_production() -> bool:
    return APP_ENV in {"production", "prod"}


def validate() -> None:
    """Fail fast on misconfiguration; warn on risky defaults."""
    errors: list[str] = []
    warnings: list[str] = []

    secret_settings = (
        ("APP_SECRET_KEY", APP_SECRET_KEY),
        ("PROXY_ADMIN_SECRET", PROXY_ADMIN_SECRET),
    )
    for name, value in secret_settings:
        if _is_insecure(value):
            msg = f"{name} is empty or uses an insecure default"
            (errors if is_production() else warnings).append(msg)
        elif len(value) < _MIN_SECRET_LEN:
            msg = (
                f"{name} is shorter than {_MIN_SECRET_LEN} characters — "
                "regenerate with `python -c 'import secrets;print(secrets.token_urlsafe(48))'`"
            )
            (errors if is_production() else warnings).append(msg)

    # SMTP credentials are optional in development (the test mailer prints
    # the OTP to the log) but mandatory in production.
    if _is_insecure(SMTP_PASSWORD):
        msg = "SMTP_PASSWORD is empty or uses an insecure default"
        if is_production():
            errors.append(msg)
        else:
            warnings.append(msg + " — the test OTP shortcut will be used instead")

    if ADMIN_UNLOCK_SECRET and _is_insecure(ADMIN_UNLOCK_SECRET):
        msg = "ADMIN_UNLOCK_SECRET uses an insecure default placeholder"
        (errors if is_production() else warnings).append(msg)
    elif not ADMIN_UNLOCK_SECRET and is_production():
        warnings.append(
            "ADMIN_UNLOCK_SECRET unset — the /admin/unlock endpoints are disabled"
        )

    if not COOKIE_SECURE and is_production():
        errors.append(
            "COOKIE_SECURE=false in production — session cookies will be sent over plain HTTP"
        )

    for w in warnings:
        logger.warning("[Config] %s", w)
    if errors:
        raise RuntimeError("Invalid configuration:\n  - " + "\n  - ".join(errors))


def generate_secret(length: int = 48) -> str:
    return secrets.token_urlsafe(length)
