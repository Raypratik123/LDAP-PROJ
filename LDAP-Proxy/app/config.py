"""Application configuration.

Loads all runtime settings from environment variables (or a `.env` file).
`config.validate()` is called on startup to fail fast on misconfiguration.
"""

import logging
import os
import re
import secrets
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DEFAULT_CLIENT_WEB_DB_PATH = str(_REPO_ROOT / "LDAP-CLIENT" / ".runtime" / "data" / "client.db")
_LEGACY_CLIENT_WEB_DB_PATH = str(_REPO_ROOT / "LDAP-CLIENT" / "data" / "client.db")


def _env_bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        logger.warning("[Config] %s is not a valid int, using default %s", name, default)
        return default


# Minimum acceptable lengths for secrets that act as authenticators or
# encryption keys. Tuned for a balance between operational convenience and
# resistance to offline brute-force.
_MIN_ADMIN_SECRET_LEN = 24
_MIN_LDAP_ADMIN_PASSWORD_LEN = 8


def _env_list(name: str, default: list[str]) -> list[str]:
    raw = os.getenv(name)
    if not raw:
        return default
    return [item.strip() for item in raw.split(",") if item.strip()]


# Exact placeholders that must never be accepted in production. The helper
# below also rejects anything that *starts with* one of the prefixes in
# ``_INSECURE_PREFIXES`` so common templating patterns like "change-me-*",
# "CHANGE_ME_*", or "your-secret-*" are caught regardless of trailing label.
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


class Config:
    # ── Runtime environment ──
    APP_ENV = os.getenv("APP_ENV", "development").strip().lower()
    LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").strip().upper()

    # ── LDAP Backend ──
    LDAP_BACKEND_HOST = os.getenv("LDAP_BACKEND_HOST", "127.0.0.1")
    LDAP_BACKEND_PORT = _env_int("LDAP_BACKEND_PORT", 389)
    LDAP_BACKEND_URL = f"ldap://{LDAP_BACKEND_HOST}:{LDAP_BACKEND_PORT}"
    LDAP_BACKEND_BASE_DN = os.getenv("LDAP_BACKEND_BASE_DN", "dc=example,dc=org")
    LDAP_BACKEND_ADMIN_DN = os.getenv("LDAP_BACKEND_ADMIN_DN", "cn=admin,dc=example,dc=org")
    LDAP_BACKEND_ADMIN_PASSWORD = os.getenv("LDAP_BACKEND_ADMIN_PASSWORD", "")
    LDAP_BACKEND_CONNECT_TIMEOUT = _env_int("LDAP_BACKEND_CONNECT_TIMEOUT", 5)
    # Admin-bind connection pool (for searches and password resets). Pooling
    # avoids re-binding the admin DN on every API call, which is expensive
    # against a real directory server.
    LDAP_BACKEND_ADMIN_POOL_SIZE = _env_int("LDAP_BACKEND_ADMIN_POOL_SIZE", 4)
    LDAP_BACKEND_ADMIN_POOL_IDLE_SECONDS = _env_int(
        "LDAP_BACKEND_ADMIN_POOL_IDLE_SECONDS", 300
    )

    # ── Proxy ──
    PROXY_LISTEN_HOST = os.getenv("PROXY_LISTEN_HOST", "0.0.0.0")
    PROXY_LISTEN_PORT = _env_int("PROXY_LISTEN_PORT", 389)

    # ── Proxy TLS (LDAPS) ──
    # When enabled the proxy listener serves LDAPS and refuses plaintext.
    # Generate a self-signed cert for testing with:
    #   openssl req -x509 -newkey rsa:4096 -nodes -keyout proxy.key -out proxy.crt -days 365
    PROXY_TLS_ENABLED = _env_bool("PROXY_TLS_ENABLED", False)
    PROXY_TLS_CERT = os.getenv("PROXY_TLS_CERT", "")
    PROXY_TLS_KEY = os.getenv("PROXY_TLS_KEY", "")

    # ── Admin API / Dashboard ──
    ADMIN_HOST = os.getenv("ADMIN_HOST", "0.0.0.0")
    ADMIN_PORT = _env_int("ADMIN_PORT", 4000)
    ADMIN_SECRET = os.getenv("ADMIN_SECRET", "")
    # Per-IP rate limit applied to /api/* (separate from the LDAP-bind limiter).
    ADMIN_RATE_LIMIT_PER_MINUTE = _env_int("ADMIN_RATE_LIMIT_PER_MINUTE", 120)
    ADMIN_RATE_LIMIT_COOLDOWN_SECONDS = _env_int("ADMIN_RATE_LIMIT_COOLDOWN_SECONDS", 300)
    CORS_ALLOWED_ORIGINS = _env_list(
        "CORS_ALLOWED_ORIGINS",
        ["http://localhost:8000", "http://127.0.0.1:8000"],
    )

    # ── Database ──
    DB_PATH = os.getenv("DB_PATH", "./data/broker.db")
    SESSION_TTL_HOURS = _env_int("SESSION_TTL_HOURS", 8)

    # ── Risk Engine ──
    RISK_THRESHOLD_LOW = _env_int("RISK_THRESHOLD_LOW", 30)
    RISK_THRESHOLD_HIGH = _env_int("RISK_THRESHOLD_HIGH", 60)

    # ── MFA ──
    MFA_ENABLED = _env_bool("MFA_ENABLED", True)
    MFA_ISSUER = os.getenv("MFA_ISSUER", "AuthBroker")
    # 32-byte url-safe base64 key used to encrypt TOTP secrets at rest.
    # Generate with: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
    # If unset, the broker generates a per-process ephemeral key and warns —
    # you will lose all stored secrets across restarts unless the key persists.
    MFA_SECRET_ENCRYPTION_KEY = os.getenv("MFA_SECRET_ENCRYPTION_KEY", "")
    # Window in seconds during which a previously-used TOTP code is rejected as a replay.
    # Should cover the full validity window: pyotp valid_window=1 → ±30s → 90s total.
    TOTP_REPLAY_WINDOW_SECONDS = _env_int("TOTP_REPLAY_WINDOW_SECONDS", 90)

    # ── Rate Limiting ──
    RATE_LIMIT_PER_MINUTE = _env_int("RATE_LIMIT_PER_MINUTE", 10)
    RATE_LIMIT_PER_HOUR = _env_int("RATE_LIMIT_PER_HOUR", 50)
    RATE_LIMIT_COOLDOWN_MINUTES = _env_int("RATE_LIMIT_COOLDOWN_MINUTES", 15)

    # ── Account Lockout ──
    AUTH_FAILURE_MAX_ATTEMPTS = _env_int("AUTH_FAILURE_MAX_ATTEMPTS", 5)
    AUTH_FAILURE_WINDOW_MINUTES = _env_int("AUTH_FAILURE_WINDOW_MINUTES", 15)
    AUTH_FAILURE_BLOCK_MINUTES = _env_int("AUTH_FAILURE_BLOCK_MINUTES", 10)
    AUTH_FAILURE_MAX_LOCKS_PER_DAY = _env_int("AUTH_FAILURE_MAX_LOCKS_PER_DAY", 1)

    # ── Password Policy ──
    PASSWORD_MIN_LENGTH = _env_int("PASSWORD_MIN_LENGTH", 8)
    PASSWORD_CHECK_HIBP = _env_bool("PASSWORD_CHECK_HIBP", False)

    # ── Background Tasks ──
    SESSION_PURGE_INTERVAL_SECONDS = _env_int("SESSION_PURGE_INTERVAL_SECONDS", 300)
    TRUSTED_IP_PURGE_INTERVAL_SECONDS = _env_int("TRUSTED_IP_PURGE_INTERVAL_SECONDS", 3600)

    # ── Links shown in the UI / docs ──
    LOGIN_PORTAL_URL = os.getenv("LOGIN_PORTAL_URL", "http://localhost:8000")

    # ── Roundcube / Dovecot local account file ──
    DOVECOT_USERS_FILE = os.getenv("DOVECOT_USERS_FILE", "/etc/dovecot/users")
    DOVECOT_MAILBOX_ROOT = os.getenv("DOVECOT_MAILBOX_ROOT", "/var/mail/vhosts")
    MAIL_DISABLE_ON_LOCKOUT = _env_bool("MAIL_DISABLE_ON_LOCKOUT", True)
    MAIL_KICK_ON_DISABLE = _env_bool("MAIL_KICK_ON_DISABLE", False)
    WSL_DISTRO_NAME = os.getenv("WSL_DISTRO_NAME", "").strip()
    WSL_ROUNDCUBE_USER = os.getenv("WSL_ROUNDCUBE_USER", "root").strip() or "root"
    CLIENT_WEB_DB_PATH = os.getenv("CLIENT_WEB_DB_PATH", _DEFAULT_CLIENT_WEB_DB_PATH)
    CLIENT_WEB_DB_FALLBACK_PATH = os.getenv("CLIENT_WEB_DB_FALLBACK_PATH", _LEGACY_CLIENT_WEB_DB_PATH)
    BROWSER_TRUST_DAYS = _env_int("BROWSER_TRUST_DAYS", 30)

    @property
    def is_production(self) -> bool:
        return self.APP_ENV in {"production", "prod"}

    def validate(self) -> None:
        """Raise RuntimeError on misconfiguration; log warnings on risky defaults."""
        errors: list[str] = []
        warnings: list[str] = []

        # Ports must be valid
        for name, port in (
            ("PROXY_LISTEN_PORT", self.PROXY_LISTEN_PORT),
            ("ADMIN_PORT", self.ADMIN_PORT),
            ("LDAP_BACKEND_PORT", self.LDAP_BACKEND_PORT),
        ):
            if not (1 <= port <= 65535):
                errors.append(f"{name}={port} is not a valid TCP port")

        if self.PROXY_LISTEN_PORT == self.ADMIN_PORT:
            errors.append("PROXY_LISTEN_PORT and ADMIN_PORT must be different")

        # Admin secret must be set and not a known placeholder. The bar is
        # higher in production: insecure values are rejected outright and
        # length-too-short joins them rather than only triggering a warning.
        if _is_insecure(self.ADMIN_SECRET):
            msg = "ADMIN_SECRET is empty or uses an insecure default"
            if self.is_production:
                errors.append(msg)
            else:
                warnings.append(msg + " (acceptable only in development)")
        elif len(self.ADMIN_SECRET) < _MIN_ADMIN_SECRET_LEN:
            msg = (
                f"ADMIN_SECRET is shorter than {_MIN_ADMIN_SECRET_LEN} characters — "
                "regenerate with Config.generate_admin_secret()"
            )
            if self.is_production:
                errors.append(msg)
            else:
                warnings.append(msg)

        # LDAP admin password is required for the admin pool to bind. Warn
        # when missing; reject placeholder values outright.
        if not self.LDAP_BACKEND_ADMIN_PASSWORD:
            warnings.append(
                "LDAP_BACKEND_ADMIN_PASSWORD is empty — password-reset / profile-lookup endpoints will fail"
            )
        elif _is_insecure(self.LDAP_BACKEND_ADMIN_PASSWORD):
            msg = "LDAP_BACKEND_ADMIN_PASSWORD uses an insecure default placeholder"
            if self.is_production:
                errors.append(msg)
            else:
                warnings.append(msg)
        elif len(self.LDAP_BACKEND_ADMIN_PASSWORD) < _MIN_LDAP_ADMIN_PASSWORD_LEN:
            warnings.append(
                f"LDAP_BACKEND_ADMIN_PASSWORD is shorter than {_MIN_LDAP_ADMIN_PASSWORD_LEN} characters"
            )

        # Admin pool sizing must be sane
        if self.LDAP_BACKEND_ADMIN_POOL_SIZE < 1:
            errors.append(
                f"LDAP_BACKEND_ADMIN_POOL_SIZE={self.LDAP_BACKEND_ADMIN_POOL_SIZE} must be >= 1"
            )
        if self.LDAP_BACKEND_ADMIN_POOL_IDLE_SECONDS < 1:
            errors.append(
                "LDAP_BACKEND_ADMIN_POOL_IDLE_SECONDS must be a positive integer"
            )

        # Risk thresholds must be ordered and in range
        if not (0 <= self.RISK_THRESHOLD_LOW < self.RISK_THRESHOLD_HIGH <= 100):
            errors.append(
                f"RISK_THRESHOLD_LOW ({self.RISK_THRESHOLD_LOW}) must be < "
                f"RISK_THRESHOLD_HIGH ({self.RISK_THRESHOLD_HIGH}), both in [0, 100]"
            )

        # TLS configuration must be complete or absent
        if self.PROXY_TLS_ENABLED:
            if not self.PROXY_TLS_CERT or not self.PROXY_TLS_KEY:
                errors.append(
                    "PROXY_TLS_ENABLED=true requires both PROXY_TLS_CERT and PROXY_TLS_KEY"
                )
            else:
                if not os.path.isfile(self.PROXY_TLS_CERT):
                    errors.append(f"PROXY_TLS_CERT file not found: {self.PROXY_TLS_CERT}")
                if not os.path.isfile(self.PROXY_TLS_KEY):
                    errors.append(f"PROXY_TLS_KEY file not found: {self.PROXY_TLS_KEY}")
        elif self.is_production:
            errors.append(
                "PROXY_TLS_ENABLED=false in production — LDAP credentials will cross the wire in cleartext"
            )

        # MFA secret encryption key
        if not self.MFA_SECRET_ENCRYPTION_KEY:
            msg = "MFA_SECRET_ENCRYPTION_KEY is unset — TOTP secrets will be encrypted with an ephemeral key (lost on restart)"
            if self.is_production:
                errors.append(msg)
            else:
                warnings.append(msg)

        for warning in warnings:
            logger.warning("[Config] %s", warning)

        if errors:
            raise RuntimeError(
                "Invalid configuration:\n  - " + "\n  - ".join(errors)
            )

    @staticmethod
    def generate_admin_secret(length: int = 48) -> str:
        """Generate a cryptographically strong admin secret."""
        return secrets.token_urlsafe(length)


config = Config()
