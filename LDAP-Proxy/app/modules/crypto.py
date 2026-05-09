"""Symmetric encryption helpers for at-rest secrets (TOTP keys).

Uses Fernet (AES-128-CBC + HMAC-SHA256). The encryption key is read from
``MFA_SECRET_ENCRYPTION_KEY`` and must be a url-safe base64-encoded 32 bytes.
If unset, a per-process ephemeral key is generated and a warning is logged —
suitable only for development.
"""

from __future__ import annotations

import logging

from cryptography.fernet import Fernet, InvalidToken

from app.config import config

logger = logging.getLogger(__name__)

_FERNET: Fernet | None = None


def _get_fernet() -> Fernet:
    global _FERNET
    if _FERNET is not None:
        return _FERNET

    raw = (config.MFA_SECRET_ENCRYPTION_KEY or "").strip()
    if raw:
        try:
            _FERNET = Fernet(raw.encode())
            return _FERNET
        except Exception as exc:
            raise RuntimeError(
                "MFA_SECRET_ENCRYPTION_KEY is not a valid Fernet key. "
                "Generate one with: python -c \"from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())\""
            ) from exc

    ephemeral = Fernet.generate_key()
    logger.warning(
        "[Crypto] MFA_SECRET_ENCRYPTION_KEY unset — using ephemeral key. "
        "Stored TOTP secrets will be unreadable after a restart."
    )
    _FERNET = Fernet(ephemeral)
    return _FERNET


# Fernet ciphertexts are url-safe base64 starting with "gAAAA" (version + timestamp).
# We treat anything else as a legacy plaintext secret for backward compatibility.
_FERNET_PREFIX = "gAAAA"


def encrypt_secret(plaintext: str) -> str:
    """Encrypt a TOTP secret. Returns a Fernet token string."""
    if not plaintext:
        return ""
    return _get_fernet().encrypt(plaintext.encode()).decode()


def decrypt_secret(stored: str) -> str:
    """Decrypt a stored secret.

    Returns the original plaintext. If the stored value is not a Fernet token,
    it is returned unchanged (legacy plaintext compatibility — let the caller
    re-encrypt on next write).
    """
    if not stored:
        return ""
    if not stored.startswith(_FERNET_PREFIX):
        return stored
    try:
        return _get_fernet().decrypt(stored.encode()).decode()
    except InvalidToken:
        logger.error("[Crypto] Failed to decrypt TOTP secret — wrong key?")
        raise


def is_encrypted(stored: str) -> bool:
    return bool(stored) and stored.startswith(_FERNET_PREFIX)
