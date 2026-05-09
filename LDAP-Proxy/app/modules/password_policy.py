"""
Password policy module (authentik-inspired).

Checks password strength and optionally queries Have I Been Pwned.
Does NOT block logins (the password already exists in LDAP),
but flags weak passwords in event logs.
"""

import hashlib
import logging
import re
import urllib.error
import urllib.request

from app.config import config

logger = logging.getLogger(__name__)


def check_strength(password: str) -> dict:
    """Check password against configured policy.

    Returns dict with 'strong' (bool) and 'issues' (list of strings).
    """
    issues = []

    if len(password) < config.PASSWORD_MIN_LENGTH:
        issues.append(f"Too short (min {config.PASSWORD_MIN_LENGTH} characters)")

    if not re.search(r"[A-Z]", password):
        issues.append("Missing uppercase letter")

    if not re.search(r"[a-z]", password):
        issues.append("Missing lowercase letter")

    if not re.search(r"\d", password):
        issues.append("Missing digit")

    if not re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>/?]", password):
        issues.append("Missing special character")

    return {"strong": len(issues) == 0, "issues": issues}


def check_hibp(password: str) -> dict:
    """Check password against Have I Been Pwned using k-anonymity.

    Only sends the first 5 chars of the SHA-1 hash (privacy-safe).
    Returns dict with 'breached' (bool) and 'count' (int).
    """
    if not config.PASSWORD_CHECK_HIBP:
        return {"breached": False, "count": 0, "checked": False}

    try:
        # The HIBP k-anonymity API mandates SHA-1 prefixes — not used as a
        # password digest, just as an opaque lookup key over HTTPS.
        sha1 = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
        prefix = sha1[:5]
        suffix = sha1[5:]

        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        req = urllib.request.Request(  # noqa: S310 - constant HTTPS URL
            url,
            headers={"User-Agent": "AuthBroker-HIBP-Check"},
        )
        resp = urllib.request.urlopen(req, timeout=3)  # noqa: S310 - same as above
        body = resp.read().decode("utf-8")

        for line in body.splitlines():
            parts = line.strip().split(":")
            if len(parts) == 2 and parts[0] == suffix:
                count = int(parts[1])
                return {"breached": True, "count": count, "checked": True}

        return {"breached": False, "count": 0, "checked": True}

    except (urllib.error.URLError, TimeoutError) as e:
        logger.warning("[HIBP] Lookup failed: %s", e)
        return {"breached": False, "count": 0, "checked": False}


def evaluate(password: str) -> dict:
    """Run full password policy evaluation.

    Returns combined result with strength check and optional HIBP check.
    """
    strength = check_strength(password)
    hibp = check_hibp(password)

    return {
        "strong": strength["strong"] and not hibp["breached"],
        "issues": strength["issues"],
        "hibp_breached": hibp["breached"],
        "hibp_count": hibp["count"],
        "hibp_checked": hibp.get("checked", False),
    }

