"""User-bind LDAP client used by the login portal.

The bind itself is synchronous (ldap3 is a sync library) so the public entry
point exposes ``bind_user_sync`` for use inside thread executors and an
``async`` wrapper ``bind_user`` that schedules the bind on a worker thread,
keeping the FastAPI event loop responsive.
"""

from __future__ import annotations

import asyncio
import logging

from ldap3 import ALL, SIMPLE, Connection, Server
from ldap3.utils.conv import escape_filter_chars

from app.config import LDAP_BASE_DN, LDAP_HOST, LDAP_PORT, LDAP_USE_SSL

logger = logging.getLogger(__name__)


def _entry_attr(entry, name: str) -> str:
    val = getattr(entry, name, None)
    if val is None:
        return ""
    s = str(val)
    return s if s.lower() not in {"", "none", "[]"} else ""


def bind_user_sync(
    username: str, password: str
) -> tuple[bool, str | None, str | None, dict, str]:
    """Synchronous LDAP bind. Use ``bind_user`` from async code instead.

    Returns:
        (success, user_dn, display_name, user_attrs, error_message)

    user_attrs keys: department, ou, title, mail.
    On failure: (False, None, None, {}, error_message).
    """
    try:
        server = Server(LDAP_HOST, port=LDAP_PORT, use_ssl=LDAP_USE_SSL, get_info=ALL)
        safe_username = escape_filter_chars(username)
        lookup = Connection(server, auto_bind=False)
        try:
            lookup_bound = lookup.bind()
        except Exception as exc:
            logger.info("Anonymous LDAP lookup unavailable for %s: %s", username, exc)
            lookup_bound = False

        if not lookup_bound:
            # Some deployments (notably the bundled LDAP-Proxy) intentionally
            # disallow anonymous binds. In that case, fall back to the proxy
            # admin API to resolve the user's real DN before binding.
            try:
                from app import proxy_admin  # local import to keep this module lightweight
            except Exception as exc:
                logger.error("LDAP DN lookup failed (no proxy admin client): %s", exc)
                return False, None, None, {}, "LDAP DN lookup unavailable"

            ok, profile, err = proxy_admin.get_user_ldap_profile_sync(username)
            if not ok or not profile:
                logger.warning("LDAP DN lookup via proxy admin failed for %s: %s", username, err)
                return False, None, None, {}, err or "Unable to look up user profile"

            user_dn = (profile.get("dn") or "").strip()
            if not user_dn:
                logger.warning("Proxy admin profile missing dn for %s", username)
                return False, None, None, {}, "User DN not found"
            if profile.get("disabled"):
                logger.warning("LDAP login disabled for %s", username)
                return False, None, None, {}, "Account is disabled"
            lock_state = profile.get("lockout") if isinstance(profile, dict) else None
            if isinstance(lock_state, dict) and not lock_state.get("allowed", True):
                reason = (lock_state.get("reason") or "Account is locked").strip()
                logger.warning("LDAP login locked for %s: %s", username, reason)
                return False, None, None, {}, reason

            conn = Connection(
                server, user=user_dn, password=password, authentication=SIMPLE
            )
            if not conn.bind():
                detail = ""
                try:
                    detail = str((conn.result or {}).get("message") or (conn.result or {}).get("description") or "")
                except Exception:
                    detail = ""
                return False, None, None, {}, detail or "Invalid credentials"

            display_name = (profile.get("display_name") or username).strip() or username
            user_attrs = {
                "department": (profile.get("department") or "") or "",
                "ou": (profile.get("ou") or "") or "",
                "title": (profile.get("title") or "") or "",
                "mail": (profile.get("mail") or "") or "",
            }
            try:
                conn.unbind()
            except Exception:
                pass
            return True, user_dn, display_name, user_attrs, ""

        lookup.search(
            search_base=LDAP_BASE_DN,
            search_filter=f"(|(uid={safe_username})(cn={safe_username})(mail={safe_username}))",
            attributes=[
                "distinguishedName",
                "cn", "displayName", "givenName", "sn", "mail",
                "ou", "title", "employeeType", "o",
            ],
        )
        if not lookup.entries:
            try:
                lookup.unbind()
            except Exception:
                pass
            return False, None, None, {}, "User not found"

        entry = lookup.entries[0]
        user_dn = entry.entry_dn
        if _entry_attr(entry, "employeeType").lower() == "disabled":
            try:
                lookup.unbind()
            except Exception:
                pass
            logger.warning("LDAP login disabled for %s", username)
            return False, None, None, {}, "Account is disabled"
        try:
            lookup.unbind()
        except Exception:
            pass

        conn = Connection(
            server, user=user_dn, password=password, authentication=SIMPLE
        )
        if not conn.bind():
            detail = ""
            try:
                detail = str((conn.result or {}).get("message") or (conn.result or {}).get("description") or "")
            except Exception:
                detail = ""
            return False, None, None, {}, detail or "Invalid credentials"

        display_name = username
        user_attrs: dict = {}

        given = _entry_attr(entry, "givenName")
        sn = _entry_attr(entry, "sn")
        display_name = (
            _entry_attr(entry, "displayName")
            or (f"{given} {sn}".strip() if given or sn else "")
            or _entry_attr(entry, "cn")
            or username
        )

        user_attrs = {
            "department": (
                _entry_attr(entry, "ou")
                or _entry_attr(entry, "o")
            ),
            "ou": _entry_attr(entry, "ou"),
            "title": (
                _entry_attr(entry, "title")
                or _entry_attr(entry, "employeeType")
            ),
            "mail": _entry_attr(entry, "mail"),
        }

        try:
            conn.unbind()
        except Exception:
            pass
        return True, user_dn, display_name, user_attrs, ""

    except Exception as exc:
        logger.error("LDAP bind error for %s: %s", username, exc)
        return False, None, None, {}, "LDAP bind error"


async def bind_user(
    username: str, password: str
) -> tuple[bool, str | None, str | None, dict, str]:
    """Async wrapper around ``bind_user_sync`` — runs on the default executor."""
    return await asyncio.to_thread(bind_user_sync, username, password)
