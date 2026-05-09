from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken

from app.config import APP_SECRET_KEY

_FERNET: Fernet | None = None


def _get_fernet() -> Fernet:
    global _FERNET
    if _FERNET is not None:
        return _FERNET

    digest = hashlib.sha256(APP_SECRET_KEY.encode()).digest()
    key = base64.urlsafe_b64encode(digest)
    _FERNET = Fernet(key)
    return _FERNET


def encrypt_value(value: str) -> str:
    if not value:
        return ""
    return _get_fernet().encrypt(value.encode()).decode()


def decrypt_value(value: str) -> str:
    if not value:
        return ""
    return _get_fernet().decrypt(value.encode()).decode()


def try_decrypt_value(value: str) -> str:
    try:
        return decrypt_value(value)
    except (InvalidToken, ValueError, TypeError):
        return ""
