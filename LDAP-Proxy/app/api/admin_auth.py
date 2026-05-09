from __future__ import annotations

import base64
import hashlib
import hmac

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException, Request

from app.config import config

ADMIN_SESSION_COOKIE = "admin_session"
ADMIN_SESSION_TTL_SECONDS = 8 * 60 * 60
_FERNET: Fernet | None = None


def _get_fernet() -> Fernet:
    global _FERNET
    if _FERNET is not None:
        return _FERNET

    digest = hashlib.sha256(config.ADMIN_SECRET.encode()).digest()
    key = base64.urlsafe_b64encode(digest)
    _FERNET = Fernet(key)
    return _FERNET


def _has_valid_bearer_token(authorization: str | None) -> bool:
    if not authorization or not config.ADMIN_SECRET:
        return False
    parts = authorization.split(" ", 1)
    return len(parts) == 2 and parts[0].lower() == "bearer" and hmac.compare_digest(parts[1], config.ADMIN_SECRET)


def create_admin_session_token() -> str:
    return _get_fernet().encrypt(b"admin").decode()


def has_valid_admin_session(request: Request) -> bool:
    raw = request.cookies.get(ADMIN_SESSION_COOKIE, "")
    if not raw or not config.ADMIN_SECRET:
        return False
    try:
        payload = _get_fernet().decrypt(raw.encode(), ttl=ADMIN_SESSION_TTL_SECONDS).decode()
    except (InvalidToken, ValueError, TypeError):
        return False
    return hmac.compare_digest(payload, "admin")


def ensure_admin(request: Request, authorization: str | None) -> None:
    if has_valid_admin_session(request) or _has_valid_bearer_token(authorization):
        return
    if not config.ADMIN_SECRET:
        raise HTTPException(status_code=503, detail="Admin API disabled (no ADMIN_SECRET set)")
    raise HTTPException(status_code=401, detail="Admin authentication required")
