"""TOTP enrollment and verification.

Hardening included:
- Secrets are encrypted at rest with Fernet (see ``app.modules.crypto``).
- Every successful TOTP code is recorded in ``used_totp_tokens`` and rejected
  on subsequent verifies within ``TOTP_REPLAY_WINDOW_SECONDS`` — defeats
  same-window replay attacks.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import logging
import time

import pyotp
import qrcode

from app.config import config
from app.db.database import get_db
from app.modules import crypto

logger = logging.getLogger(__name__)


def _hash_token(username: str, token: str) -> str:
    """Stable, non-reversible identifier for replay tracking."""
    digest = hmac.new(
        key=username.lower().encode(),
        msg=token.encode(),
        digestmod=hashlib.sha256,
    ).hexdigest()
    return digest


def _is_token_replayed(username: str, token: str) -> bool:
    db = get_db()
    cutoff = int(time.time()) - max(config.TOTP_REPLAY_WINDOW_SECONDS, 30)
    row = db.execute(
        "SELECT 1 FROM used_totp_tokens WHERE username = ? AND token_hash = ? AND used_at_ts >= ?",
        (username, _hash_token(username, token), cutoff),
    ).fetchone()
    return bool(row)


def _record_token_use(username: str, token: str) -> None:
    db = get_db()
    db.execute(
        "INSERT OR REPLACE INTO used_totp_tokens (username, token_hash, used_at_ts) VALUES (?, ?, ?)",
        (username, _hash_token(username, token), int(time.time())),
    )
    db.commit()


def purge_used_tokens() -> int:
    """Delete replay-tracking entries past the configured window. Returns count removed."""
    db = get_db()
    cutoff = int(time.time()) - max(config.TOTP_REPLAY_WINDOW_SECONDS, 30) * 2
    cur = db.execute("DELETE FROM used_totp_tokens WHERE used_at_ts < ?", (cutoff,))
    db.commit()
    return cur.rowcount


def _load_secret(username: str, *, only_verified: bool = False) -> tuple[str, dict] | tuple[None, None]:
    db = get_db()
    if only_verified:
        row = db.execute(
            "SELECT * FROM mfa_enrollments WHERE username = ? AND verified = 1",
            (username,),
        ).fetchone()
    else:
        row = db.execute(
            "SELECT * FROM mfa_enrollments WHERE username = ?",
            (username,),
        ).fetchone()
    if not row:
        return None, None
    stored = row["secret"]
    try:
        plaintext = crypto.decrypt_secret(stored)
    except Exception:
        logger.exception("[MFA] failed to decrypt secret for %s", username)
        return None, None

    # Migrate legacy plaintext rows on the fly to encrypted at rest.
    if not crypto.is_encrypted(stored):
        try:
            db.execute(
                "UPDATE mfa_enrollments SET secret = ? WHERE username = ?",
                (crypto.encrypt_secret(plaintext), username),
            )
            db.commit()
        except Exception:
            logger.warning("[MFA] in-place re-encryption failed for %s", username)

    return plaintext, dict(row)


def enroll(username: str):
    db = get_db()
    existing = db.execute(
        "SELECT * FROM mfa_enrollments WHERE username = ?", (username,)
    ).fetchone()
    if existing:
        plaintext, _row = _load_secret(username)
        if existing["verified"] and plaintext:
            raise Exception("User is already enrolled in MFA")
        # Drop incomplete or unreadable enrollment so the user can start fresh.
        db.execute("DELETE FROM mfa_enrollments WHERE username = ?", (username,))
        db.execute("DELETE FROM used_totp_tokens WHERE username = ?", (username,))
        db.commit()

    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    otpauth_url = totp.provisioning_uri(name=username, issuer_name=config.MFA_ISSUER)

    qr = qrcode.QRCode(version=1, box_size=10, border=4)
    qr.add_data(otpauth_url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffered = io.BytesIO()
    img.save(buffered, kind="PNG")
    qr_data_url = "data:image/png;base64," + base64.b64encode(buffered.getvalue()).decode()

    db.execute(
        "INSERT INTO mfa_enrollments (username, secret, verified) VALUES (?, ?, 0)",
        (username, crypto.encrypt_secret(secret)),
    )
    db.commit()

    return {"secret": secret, "otpauthUrl": otpauth_url, "qrDataUrl": qr_data_url}


def verify(username: str, token: str):
    """Verify a TOTP code. Marks the enrollment verified on first success.

    Replay-protected: a previously used code in the same time window is rejected.
    """
    token = (token or "").strip()
    if not token:
        return {"valid": False, "reason": "Missing TOTP code"}

    plaintext, row = _load_secret(username)
    if row and not plaintext:
        return {"valid": False, "reason": "Stored MFA secret is unreadable; reset MFA and enroll again"}
    if not plaintext or not row:
        return {"valid": False, "reason": "User not enrolled in MFA"}

    if _is_token_replayed(username, token):
        logger.warning("[MFA] replay rejected for %s", username)
        return {"valid": False, "reason": "TOTP code already used"}

    totp = pyotp.TOTP(plaintext)
    if not totp.verify(token, valid_window=1):
        return {"valid": False, "reason": "Invalid TOTP code"}

    _record_token_use(username, token)

    if not row["verified"]:
        db = get_db()
        db.execute(
            "UPDATE mfa_enrollments SET verified = 1 WHERE username = ?",
            (username,),
        )
        db.commit()

    return {"valid": True, "reason": "OK"}


def verify_token_only(username: str, token: str) -> bool:
    """Replay-protected verify with no enrollment side-effects (used by the proxy bind path)."""
    token = (token or "").strip()
    if not token:
        return False

    plaintext, _row = _load_secret(username, only_verified=True)
    if not plaintext:
        return False

    if _is_token_replayed(username, token):
        logger.warning("[MFA] inline replay rejected for %s", username)
        return False

    totp = pyotp.TOTP(plaintext)
    if not totp.verify(token, valid_window=1):
        return False

    _record_token_use(username, token)
    return True


def is_enrolled(username: str):
    db = get_db()
    enrollment = db.execute(
        "SELECT * FROM mfa_enrollments WHERE username = ?", (username,)
    ).fetchone()
    if not enrollment:
        return {"enrolled": False, "verified": False, "readable": False}

    plaintext, _row = _load_secret(username)
    readable = bool(plaintext)
    return {
        "enrolled": bool(enrollment and readable),
        "verified": bool(enrollment and enrollment["verified"] and readable),
        "readable": readable,
    }


def list_enrollments():
    db = get_db()
    return [
        dict(row)
        for row in db.execute(
            "SELECT id, username, verified, created_at FROM mfa_enrollments ORDER BY created_at DESC"
        ).fetchall()
    ]


def remove_enrollment(username: str):
    db = get_db()
    db.execute("DELETE FROM mfa_enrollments WHERE username = ?", (username,))
    db.execute("DELETE FROM used_totp_tokens WHERE username = ?", (username,))
    db.commit()


# ── User email (needed to send MFA-change codes) ──

def set_user_email(username: str, email: str):
    encrypted_email = crypto.encrypt_secret(email)
    db = get_db()
    db.execute(
        "INSERT INTO user_emails (username, email) VALUES (?, ?) "
        "ON CONFLICT(username) DO UPDATE SET email = ?, updated_at = datetime('now')",
        (username, encrypted_email, encrypted_email),
    )
    db.commit()


def get_user_email(username: str) -> str | None:
    db = get_db()
    row = db.execute(
        "SELECT email FROM user_emails WHERE username = ?", (username,)
    ).fetchone()
    if not row:
        return None
    return crypto.decrypt_secret(row["email"])
