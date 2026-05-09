"""LDAP backend interactions.

The proxy needs three distinct kinds of LDAP traffic against the upstream
directory:

* **User binds** — one fresh connection per attempt (binds are stateful and
  their security guarantees rely on a clean socket).
* **Admin searches** — looking up directory attributes for the admin API.
* **Admin modifies** — password resets initiated from the dashboard.

The latter two are pooled so that we don't pay a full TCP + TLS + simple-bind
round trip on every admin API call. The pool is bounded by
``LDAP_BACKEND_ADMIN_POOL_SIZE`` and connections idle longer than
``LDAP_BACKEND_ADMIN_POOL_IDLE_SECONDS`` are recycled rather than reused.
"""

from __future__ import annotations

import asyncio
import logging
import re
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

from ldap3 import ALL, MODIFY_REPLACE, SIMPLE, Connection, Server
from ldap3.core.exceptions import LDAPBindError, LDAPSocketOpenError

from app.config import config

logger = logging.getLogger(__name__)


# ── Shared Server (caches schema/info per process) ─────────────────────────

_shared_server: Server | None = None
_server_lock = threading.Lock()


def _get_server() -> Server:
    """Return the process-wide ``Server`` instance, creating it on first use."""
    global _shared_server
    with _server_lock:
        if _shared_server is None:
            _shared_server = Server(
                config.LDAP_BACKEND_HOST,
                port=config.LDAP_BACKEND_PORT,
                get_info=ALL,
                connect_timeout=config.LDAP_BACKEND_CONNECT_TIMEOUT,
            )
        return _shared_server


# ── User bind (always a fresh connection) ──────────────────────────────────


def verify_backend_credentials(dn: str, password: str) -> bool:
    """Bind as a user — never pooled, since each call needs a fresh socket."""
    try:
        conn = Connection(
            _get_server(),
            user=dn,
            password=password,
            authentication=SIMPLE,
            raise_exceptions=True,
            read_only=True,
        )
        conn.bind()
        conn.unbind()
        return True
    except (LDAPBindError, LDAPSocketOpenError) as e:
        logger.warning("Backend bind failed: %s", e)
        return False
    except Exception as e:
        logger.error("Backend error: %s", e)
        return False


# ── Admin connection pool ──────────────────────────────────────────────────

_ADMIN_POOL: list[Connection] = []
_ADMIN_POOL_LOCK = threading.Lock()
_ADMIN_LAST_USED: dict[int, float] = {}


def _pool_size() -> int:
    return max(1, int(config.LDAP_BACKEND_ADMIN_POOL_SIZE))


def _max_idle_seconds() -> int:
    return max(1, int(config.LDAP_BACKEND_ADMIN_POOL_IDLE_SECONDS))


def _open_admin_connection() -> Connection | None:
    """Open a new admin-bound connection. Returns None on failure or if
    no admin password is configured."""
    if not config.LDAP_BACKEND_ADMIN_PASSWORD:
        logger.error("Admin bind attempted but LDAP_BACKEND_ADMIN_PASSWORD is empty")
        return None
    try:
        conn = Connection(
            _get_server(),
            user=config.LDAP_BACKEND_ADMIN_DN,
            password=config.LDAP_BACKEND_ADMIN_PASSWORD,
            authentication=SIMPLE,
            raise_exceptions=True,
        )
        conn.bind()
        return conn
    except Exception as e:
        logger.error("Admin bind failed: %s", e)
        return None


def _safe_unbind(conn: Connection | None) -> None:
    if conn is None:
        return
    try:
        conn.unbind()
    except Exception:
        pass


def _checkout_admin() -> Connection | None:
    """Take an admin connection from the pool, opening one if needed."""
    now = time.time()
    max_idle = _max_idle_seconds()
    with _ADMIN_POOL_LOCK:
        while _ADMIN_POOL:
            conn = _ADMIN_POOL.pop()
            last = _ADMIN_LAST_USED.pop(id(conn), 0.0)
            if now - last > max_idle or not conn.bound:
                _safe_unbind(conn)
                continue
            return conn
    return _open_admin_connection()


def _checkin_admin(conn: Connection | None, *, reuse: bool) -> None:
    """Return an admin connection to the pool (or close it on error)."""
    if conn is None:
        return
    if not reuse or not conn.bound:
        _safe_unbind(conn)
        return
    with _ADMIN_POOL_LOCK:
        if len(_ADMIN_POOL) >= _pool_size():
            _safe_unbind(conn)
            return
        _ADMIN_POOL.append(conn)
        _ADMIN_LAST_USED[id(conn)] = time.time()


@contextmanager
def admin_connection() -> Iterator[Connection | None]:
    """Yield a pooled admin connection.

    The connection is checked back into the pool on a clean exit and
    discarded on exception. Yields ``None`` when admin credentials are not
    configured — callers must handle that gracefully.
    """
    conn = _checkout_admin()
    reuse = True
    try:
        yield conn
    except Exception:
        reuse = False
        raise
    finally:
        _checkin_admin(conn, reuse=reuse)


def close_all_admin_connections() -> int:
    """Close every pooled admin connection. Call at shutdown.

    Returns the number of connections closed.
    """
    with _ADMIN_POOL_LOCK:
        conns = list(_ADMIN_POOL)
        _ADMIN_POOL.clear()
        _ADMIN_LAST_USED.clear()
    for conn in conns:
        _safe_unbind(conn)
    if conns:
        logger.info("Closed %d pooled admin LDAP connection(s)", len(conns))
    return len(conns)


# ── LDAP filter helpers ────────────────────────────────────────────────────


def _escape_filter(value: str) -> str:
    """Minimal RFC 4515 escaping used for our search filters."""
    return (
        value
        .replace("\\", "\\5c")
        .replace("\x00", "\\00")
        .replace("(", "\\28")
        .replace(")", "\\29")
        .replace("*", "\\2a")
    )


def _find_user_dn(conn: Connection, username: str) -> str | None:
    try:
        safe_username = _escape_filter(username)
        search_filter = f"(|(uid={safe_username})(cn={safe_username})(mail={safe_username}))"
        conn.search(
            search_base=config.LDAP_BACKEND_BASE_DN,
            search_filter=search_filter,
            attributes=["uid"],
        )
        if conn.entries:
            return str(conn.entries[0].entry_dn)
    except Exception as e:
        logger.error("User search failed: %s", e)
    return None


def _safe_attr(entry, name: str) -> str:
    val = getattr(entry, name, None)
    if val is None:
        return ""
    s = str(val)
    return s if s.lower() not in {"", "none", "[]"} else ""


def _department_from_dn(dn: str) -> str:
    match = re.search(r"(?:^|,)ou=([^,]+)", dn, re.IGNORECASE)
    return match.group(1).replace("\\,", ",") if match else ""


def _user_dn(cn: str, department: str) -> str:
    return f"cn={cn},ou={department},{config.LDAP_BACKEND_BASE_DN}"


def _ensure_ou(conn: Connection, department: str) -> tuple[bool, str]:
    ou_dn = f"ou={department},{config.LDAP_BACKEND_BASE_DN}"
    conn.search(config.LDAP_BACKEND_BASE_DN, f"(ou={_escape_filter(department)})", attributes=["ou"])
    if conn.entries:
        return True, "Department exists"
    ok = conn.add(
        ou_dn,
        object_class=["top", "organizationalUnit"],
        attributes={"ou": department},
    )
    result = conn.result or {}
    if ok or result.get("description") == "entryAlreadyExists":
        return True, "Department created"
    return False, result.get("message") or result.get("description") or "Failed to create department"


def list_departments() -> list[str]:
    """List department OUs directly from the LDAP directory."""
    try:
        with admin_connection() as conn:
            if conn is None:
                return []

            conn.search(
                search_base=config.LDAP_BACKEND_BASE_DN,
                search_filter="(objectClass=organizationalUnit)",
                attributes=["ou"],
            )
            departments = {
                _safe_attr(entry, "ou").strip()
                for entry in conn.entries
                if _safe_attr(entry, "ou").strip()
            }
            return sorted(departments, key=str.lower)
    except Exception as e:
        logger.error("list_departments failed: %s", e)
        return []


def add_department(name: str) -> tuple[bool, str, list[str]]:
    """Create a department OU in LDAP and return the refreshed department list."""
    department = (name or "").strip()
    if not department:
        return False, "Department name is required", []

    try:
        with admin_connection() as conn:
            if conn is None:
                return False, "Failed to bind as LDAP admin", []

            ok, message = _ensure_ou(conn, department)
            return ok, message, list_departments()
    except Exception as e:
        logger.error("add_department failed for %s: %s", department, e)
        return False, f"Failed to create department: {e}", []


# ── Admin operations (pool-aware) ──────────────────────────────────────────


def get_user_attributes(username: str) -> dict:
    """Fetch user LDAP attributes using a pooled admin connection.

    Returns a dict with keys: display_name, department, ou, title, mail, dn.
    Returns an empty dict when admin credentials are not configured, the user
    is not found, or any LDAP error occurs — callers treat this as
    best-effort. On error the connection is discarded rather than pooled so
    a half-broken socket cannot poison subsequent requests.
    """
    safe_username = _escape_filter(username)

    try:
        with admin_connection() as conn:
            if conn is None:
                return {}

            conn.search(
                search_base=config.LDAP_BACKEND_BASE_DN,
                search_filter=f"(|(uid={safe_username})(cn={safe_username})(mail={safe_username}))",
                attributes=[
                    "uid", "cn", "displayName", "givenName", "sn", "mail",
                    "ou", "title", "employeeType", "o",
                ],
            )

            if not conn.entries:
                return {}

            entry = conn.entries[0]
            given = _safe_attr(entry, "givenName")
            sn = _safe_attr(entry, "sn")
            display_name = (
                _safe_attr(entry, "displayName")
                or (f"{given} {sn}".strip() if given or sn else "")
                or _safe_attr(entry, "cn")
                or username
            )
            return {
                "uid": _safe_attr(entry, "uid"),
                "display_name": display_name,
                "department": (
                    _safe_attr(entry, "ou")
                    or _safe_attr(entry, "o")
                    or _department_from_dn(str(entry.entry_dn))
                ),
                "ou": _safe_attr(entry, "ou"),
                "title": _safe_attr(entry, "title") or _safe_attr(entry, "employeeType"),
                "mail": _safe_attr(entry, "mail"),
                "dn": str(entry.entry_dn),
                "disabled": _safe_attr(entry, "employeeType").lower() == "disabled",
            }
    except Exception as e:
        logger.error("get_user_attributes failed for %s: %s", username, e)
        return {}


def reset_user_password(username: str, new_password: str) -> tuple[bool, str]:
    """Reset a user's LDAP password using a pooled admin connection."""
    try:
        with admin_connection() as conn:
            if conn is None:
                return False, "Failed to bind as LDAP admin"

            user_dn = _find_user_dn(conn, username)
            if not user_dn:
                return False, "User not found in LDAP"

            ok = conn.modify(
                user_dn, {"userPassword": [(MODIFY_REPLACE, [new_password])]}
            )
            result = conn.result or {}
            if ok:
                return True, "LDAP password updated"
            return (
                False,
                result.get("message")
                or result.get("description")
                or "LDAP update failed",
            )
    except Exception as e:
        logger.error("reset_user_password failed for %s: %s", username, e)
        return False, f"LDAP update failed: {e}"


def list_users() -> list[dict]:
    """List LDAP users with admin-visible profile fields."""
    try:
        with admin_connection() as conn:
            if conn is None:
                return []

            conn.search(
                search_base=config.LDAP_BACKEND_BASE_DN,
                search_filter="(objectClass=inetOrgPerson)",
                attributes=["uid", "cn", "givenName", "sn", "mail", "ou", "title", "employeeType", "o"],
            )
            users = []
            for entry in conn.entries:
                employee_type = _safe_attr(entry, "employeeType")
                department = _safe_attr(entry, "ou") or _safe_attr(entry, "o") or _department_from_dn(str(entry.entry_dn))
                users.append(
                    {
                        "uid": _safe_attr(entry, "uid"),
                        "cn": _safe_attr(entry, "cn"),
                        "given_name": _safe_attr(entry, "givenName"),
                        "surname": _safe_attr(entry, "sn"),
                        "mail": _safe_attr(entry, "mail"),
                        "department": department,
                        "title": _safe_attr(entry, "title"),
                        "dn": str(entry.entry_dn),
                        "disabled": employee_type.lower() == "disabled",
                    }
                )
            return sorted(users, key=lambda item: item.get("uid", "").lower())
    except Exception as e:
        logger.error("list_users failed: %s", e)
        return []


def add_user(
    *,
    uid: str,
    cn: str,
    given_name: str,
    surname: str,
    mail: str,
    department: str,
    title: str,
    password: str,
) -> tuple[bool, str, dict]:
    """Create an LDAP inetOrgPerson under the requested department OU."""
    uid = uid.strip()
    cn = cn.strip()
    department = department.strip()
    if not uid or not cn or not surname or not department or not password:
        return False, "uid, cn, surname, department and password are required", {}

    try:
        with admin_connection() as conn:
            if conn is None:
                return False, "Failed to bind as LDAP admin", {}

            ou_ok, ou_message = _ensure_ou(conn, department)
            if not ou_ok:
                return False, ou_message, {}

            dn = _user_dn(cn, department)
            attrs = {
                "cn": cn,
                "sn": surname.strip(),
                "uid": uid,
                "userPassword": password,
            }
            if given_name.strip():
                attrs["givenName"] = given_name.strip()
            if mail.strip():
                attrs["mail"] = mail.strip()
            if title.strip():
                attrs["title"] = title.strip()

            ok = conn.add(
                dn,
                object_class=["top", "person", "organizationalPerson", "inetOrgPerson"],
                attributes=attrs,
            )
            result = conn.result or {}
            if ok:
                return True, "LDAP user created", get_user_attributes(uid)
            return False, result.get("message") or result.get("description") or "LDAP user create failed", {}
    except Exception as e:
        logger.error("add_user failed for %s: %s", uid, e)
        return False, f"LDAP user create failed: {e}", {}


def update_user(
    *,
    username: str,
    cn: str = "",
    given_name: str = "",
    surname: str = "",
    mail: str = "",
    department: str = "",
    title: str = "",
) -> tuple[bool, str, dict]:
    """Update editable LDAP profile fields and move the user if department changes."""
    try:
        with admin_connection() as conn:
            if conn is None:
                return False, "Failed to bind as LDAP admin", {}

            user_dn = _find_user_dn(conn, username)
            if not user_dn:
                return False, "User not found in LDAP", {}

            current_profile = get_user_attributes(username)
            current_cn_match = re.match(r"cn=([^,]+)", user_dn, re.IGNORECASE)
            current_cn = current_cn_match.group(1) if current_cn_match else current_profile.get("display_name", "")
            current_department = _department_from_dn(user_dn)
            new_cn = (cn or current_cn).strip()
            new_department = (department or current_department).strip()
            current_dn = user_dn

            if new_cn != current_cn or new_department != current_department:
                if new_department != current_department:
                    ou_ok, ou_message = _ensure_ou(conn, new_department)
                    if not ou_ok:
                        return False, ou_message, {}

                ok = conn.modify_dn(
                    user_dn,
                    f"cn={new_cn}",
                    new_superior=f"ou={new_department},{config.LDAP_BACKEND_BASE_DN}",
                )
                if not ok:
                    result = conn.result or {}
                    return False, result.get("message") or result.get("description") or "LDAP rename/move failed", {}
                current_dn = _user_dn(new_cn, new_department)

            changes = {}
            for attr, value in (
                ("givenName", given_name),
                ("sn", surname),
                ("mail", mail),
                ("title", title),
            ):
                clean = (value or "").strip()
                if clean:
                    changes[attr] = [(MODIFY_REPLACE, [clean])]

            if changes:
                ok = conn.modify(current_dn, changes)
                if not ok:
                    result = conn.result or {}
                    return False, result.get("message") or result.get("description") or "LDAP update failed", {}

            uid = current_profile.get("uid") or username
            return True, "LDAP user updated", get_user_attributes(uid or current_dn)
    except Exception as e:
        logger.error("update_user failed for %s: %s", username, e)
        return False, f"LDAP user update failed: {e}", {}


def set_user_disabled(username: str, disabled: bool) -> tuple[bool, str]:
    """Toggle proxy login by setting employeeType=disabled on the LDAP entry."""
    try:
        with admin_connection() as conn:
            if conn is None:
                return False, "Failed to bind as LDAP admin"

            user_dn = _find_user_dn(conn, username)
            if not user_dn:
                return False, "User not found in LDAP"

            value = "disabled" if disabled else "active"
            ok = conn.modify(user_dn, {"employeeType": [(MODIFY_REPLACE, [value])]})
            result = conn.result or {}
            if ok:
                return True, "LDAP login disabled" if disabled else "LDAP login enabled"
            return False, result.get("message") or result.get("description") or "LDAP disable update failed"
    except Exception as e:
        logger.error("set_user_disabled failed for %s: %s", username, e)
        return False, f"LDAP disable update failed: {e}"


# ── Async wrappers ─────────────────────────────────────────────────────────
#
# The underlying ``ldap3`` library is synchronous. The wrappers below schedule
# the blocking work on the default thread executor so that FastAPI route
# handlers and the proxy's asyncio loop do not stall on socket I/O.


async def averify_backend_credentials(dn: str, password: str) -> bool:
    return await asyncio.to_thread(verify_backend_credentials, dn, password)


async def aget_user_attributes(username: str) -> dict:
    return await asyncio.to_thread(get_user_attributes, username)


async def alist_users() -> list[dict]:
    return await asyncio.to_thread(list_users)


async def alist_departments() -> list[str]:
    return await asyncio.to_thread(list_departments)


async def aadd_department(name: str) -> tuple[bool, str, list[str]]:
    return await asyncio.to_thread(add_department, name)


async def areset_user_password(
    username: str, new_password: str
) -> tuple[bool, str]:
    return await asyncio.to_thread(reset_user_password, username, new_password)


async def aadd_user(**kwargs) -> tuple[bool, str, dict]:
    return await asyncio.to_thread(add_user, **kwargs)


async def aupdate_user(**kwargs) -> tuple[bool, str, dict]:
    return await asyncio.to_thread(update_user, **kwargs)


async def aset_user_disabled(username: str, disabled: bool) -> tuple[bool, str]:
    return await asyncio.to_thread(set_user_disabled, username, disabled)
