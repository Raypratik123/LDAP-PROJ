"""Email OTP generator/verifier — persistent (SQLite-backed)."""

import secrets

from app import store


def generate_otp(username: str) -> str:
    """Generate a 6-digit OTP, store its hash in SQLite, and return the plaintext."""
    code = f"{secrets.randbelow(1_000_000):06d}"
    store.otp_store(username, code)
    return code


def verify_otp(username: str, code: str) -> bool:
    """Single-use, constant-time verification."""
    return store.otp_verify(username, code)


def cleanup_expired():
    """Backwards-compat shim — purge happens in store.session_purge_expired()."""
    store.session_purge_expired()
