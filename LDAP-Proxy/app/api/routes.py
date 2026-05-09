from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from app.api.admin_auth import ensure_admin
from app.config import config
from app.modules import (
    auth_pipeline,
    device_tracker,
    events,
    lockout,
    mfa,
    risk_engine,
    roundcube_accounts,
    session,
    trusted_ip,
)
from app.modules.ldap_backend import (
    aadd_user,
    aadd_department,
    aget_user_attributes,
    alist_departments,
    alist_users,
    areset_user_password,
    aset_user_disabled,
    aupdate_user,
)
from app.proxy import state as proxy_state

router = APIRouter()

APP_VERSION = "1.0.0"


def _request_ip(request: Request) -> str:
    return request.client.host if request.client and request.client.host else ""


def _results_summary(results: dict) -> str:
    if not results:
        return ""
    parts = []
    for target, outcome in results.items():
        status = "ok" if outcome.get("ok") else "failed"
        message = (outcome.get("message") or "").strip()
        parts.append(f"{target}:{status}{f' ({message})' if message else ''}")
    return " | ".join(parts)


def _log_admin_auth(
    request: Request,
    action: str,
    *,
    username: str = "",
    result: str = "ALLOW",
    message: str = "",
    details: dict | None = None,
) -> None:
    payload = {"event": action.lower(), "actor": "admin"}
    if message:
        payload["message"] = message
    if details:
        payload.update(details)

    source_ip = _request_ip(request)
    auth_pipeline.log_auth(
        username=username,
        source_ip=source_ip,
        action=action.upper(),
        result=result,
        details=payload,
    )
    events.log_event(
        event_type="admin",
        action=action.lower(),
        username=username,
        source_ip=source_ip,
        context=payload,
        severity="warning" if result == "DENY" else "info",
    )


# ── Admin auth ──
async def require_admin_request(request: Request, authorization: str | None = Header(None)):
    ensure_admin(request, authorization)


# ── Unauthenticated liveness/readiness ──
@router.get("/healthz", tags=["system"])
def liveness():
    """Unauthenticated liveness probe — safe for container/LB health checks.

    Returns 200 as long as the admin API is up. For readiness (i.e. the LDAP
    listener is actually serving), use ``/api/readyz``.
    """
    return {"status": "ok"}


@router.get("/readyz", tags=["system"])
def readiness():
    """Readiness probe: 200 only when the LDAP proxy listener is serving."""
    snap = proxy_state.snapshot()
    if not snap["listening"]:
        raise HTTPException(
            status_code=503,
            detail={
                "status": "not_ready",
                "listening": False,
                "last_listen_error": snap["last_listen_error"],
            },
        )
    return {"status": "ready", "listener": snap}


@router.get("/version", tags=["system"])
def version():
    return {"version": APP_VERSION, "env": config.APP_ENV}


@router.get("/metrics", tags=["system"], include_in_schema=False)
def metrics() -> PlainTextResponse:
    """Prometheus exposition.

    Intentionally unauthenticated so a scraper can pull metrics without an
    admin token. The endpoint is bound to the admin-API port — keep it
    behind the same network policy as the rest of /api/.
    """
    # Imported lazily to avoid a circular import at module load.
    from app.modules.metrics import CONTENT_TYPE, render

    return PlainTextResponse(content=render(), media_type=CONTENT_TYPE)


@router.get("/health", dependencies=[Depends(require_admin_request)])
def health_check():
    return {
        "success": True,
        "data": {
            "status": "ok",
            "version": APP_VERSION,
            "env": config.APP_ENV,
            "adminPort": config.ADMIN_PORT,
            "proxyPort": config.PROXY_LISTEN_PORT,
            "backend": config.LDAP_BACKEND_URL,
            "listener": proxy_state.snapshot(),
        },
    }


# ── Trusted IPs ──
class TrustedIpCreate(BaseModel):
    username: str | None = None
    ip_cidr: str
    label: str | None = ""
    expires_at: str | None = None

@router.get("/trusted-ips", dependencies=[Depends(require_admin_request)])
def get_trusted_ips(username: str | None = None):
    return {"success": True, "data": trusted_ip.get_list(username)}

@router.post("/trusted-ips", dependencies=[Depends(require_admin_request)])
def add_trusted_ip(data: TrustedIpCreate, request: Request):
    try:
        result = trusted_ip.add(data.ip_cidr, data.label, data.expires_at, data.username or "*")
        _log_admin_auth(
            request,
            "ADMIN_TRUSTED_IP_ADD",
            username=data.username or "*",
            message=f"Admin added trusted IP {result['ip_cidr']}",
            details={"ip_cidr": result["ip_cidr"], "label": result.get("label") or ""},
        )
        return {"success": True, "message": f"Added {result['ip_cidr']}", "data": result}
    except ValueError as e:
        _log_admin_auth(
            request,
            "ADMIN_TRUSTED_IP_ADD",
            username=data.username or "*",
            result="DENY",
            message=str(e),
            details={"ip_cidr": data.ip_cidr, "label": data.label or ""},
        )
        raise HTTPException(status_code=400, detail=str(e)) from e

@router.delete("/trusted-ips/{id}", dependencies=[Depends(require_admin_request)])
def delete_trusted_ip(id: int, request: Request):
    trusted_ip.remove(id)
    _log_admin_auth(
        request,
        "ADMIN_TRUSTED_IP_REMOVE",
        message=f"Admin removed trusted IP entry #{id}",
        details={"trusted_ip_id": id},
    )
    return {"success": True, "message": "Removed"}

@router.get("/trusted-ips/check/{ip}", dependencies=[Depends(require_admin_request)])
def check_trusted_ip(ip: str, username: str | None = None):
    return {"success": True, "data": trusted_ip.check_ip(ip, username)}

@router.get("/trusted-ips/stats", dependencies=[Depends(require_admin_request)])
def get_trusted_ip_stats():
    return {"success": True, "data": trusted_ip.get_stats()}


# ── MFA ──
class MFAEnroll(BaseModel):
    username: str

class MFAVerify(BaseModel):
    username: str
    token: str
    source_ip: str | None = None
    browser_fingerprint: str | None = None

class UserEmailSet(BaseModel):
    username: str
    email: str

class LockoutUnlock(BaseModel):
    username: str

class PasswordResetRequest(BaseModel):
    username: str
    new_password: str
    target: str = "ldap"


class UserCreateRequest(BaseModel):
    uid: str
    cn: str
    given_name: str | None = ""
    surname: str
    mail: str | None = ""
    department: str
    title: str | None = ""
    password: str
    create_ldap: bool = True
    create_roundcube: bool = False


class DepartmentCreateRequest(BaseModel):
    name: str


class UserUpdateRequest(BaseModel):
    username: str
    cn: str | None = ""
    given_name: str | None = ""
    surname: str | None = ""
    mail: str | None = ""
    department: str | None = ""
    title: str | None = ""


class UserDisableRequest(BaseModel):
    username: str
    disabled: bool = True
    target: str = "ldap"


class AuthLogIngest(BaseModel):
    username: str | None = ""
    source_ip: str | None = ""
    action: str
    result: str
    details: dict | None = None


@router.post("/mfa/enroll", dependencies=[Depends(require_admin_request)])
def enroll_mfa(data: MFAEnroll, request: Request):
    # Admins can enroll any user. Users enroll themselves via the web portal.
    try:
        result = mfa.enroll(data.username)
        _log_admin_auth(
            request,
            "ADMIN_MFA_ENROLL",
            username=data.username,
            message="Admin started MFA enrollment",
        )
        return {"success": True, "data": result}
    except Exception as e:
        _log_admin_auth(
            request,
            "ADMIN_MFA_ENROLL",
            username=data.username,
            result="DENY",
            message=str(e),
        )
        raise HTTPException(status_code=400, detail=str(e)) from e

@router.post("/mfa/verify", dependencies=[Depends(require_admin_request)])
def verify_mfa(data: MFAVerify, request: Request):
    request_ip = request.client.host if request.client else None

    result = mfa.verify(data.username, data.token)
    if result["valid"]:
        ip = request_ip or data.source_ip or "127.0.0.1"
        session_key = data.browser_fingerprint or f"ip:{ip}"
        # Mark the session as MFA-verified
        existing_session = session.find_valid(data.username, ip, session_key)
        if existing_session:
            session.mark_mfa_verified(existing_session["id"])
        else:
            session.create(data.username, ip, True, session_key=session_key)

        # Mark this browser as trusted so future logins from it get a lower risk score
        fingerprint = data.browser_fingerprint or f"ip:{ip}"
        device_tracker.mark_trusted(
            data.username,
            fingerprint,
            ip,
            user_agent=request.headers.get("user-agent", ""),
            accept_language=request.headers.get("accept-language", ""),
        )

    _log_admin_auth(
        request,
        "ADMIN_MFA_VERIFY",
        username=data.username,
        result="ALLOW" if result["valid"] else "DENY",
        message="Admin verified MFA token" if result["valid"] else "Admin MFA verification failed",
        details={"token_valid": result["valid"]},
    )
    return {"success": result["valid"], "data": result}

@router.get("/mfa/enrollments", dependencies=[Depends(require_admin_request)])
def get_enrollments():
    return {"success": True, "data": mfa.list_enrollments()}

@router.delete("/mfa/enrollments/{username}", dependencies=[Depends(require_admin_request)])
def delete_enrollment(username: str, request: Request):
    mfa.remove_enrollment(username)
    _log_admin_auth(
        request,
        "ADMIN_MFA_ENROLLMENT_REMOVE",
        username=username,
        message="Admin removed MFA enrollment",
    )
    return {"success": True, "message": "Enrollment removed"}

@router.get("/mfa/status/{username}", dependencies=[Depends(require_admin_request)])
def get_mfa_status(username: str):
    return {"success": True, "data": mfa.is_enrolled(username)}


# ── User email (for MFA change notifications) ──
@router.post("/user/email", dependencies=[Depends(require_admin_request)])
def set_user_email(data: UserEmailSet, request: Request):
    mfa.set_user_email(data.username, data.email)
    _log_admin_auth(
        request,
        "ADMIN_USER_EMAIL_SET",
        username=data.username,
        message="Admin saved user email",
        details={"email": data.email},
    )
    return {"success": True, "message": "Email saved"}

@router.get("/user/email/{username}", dependencies=[Depends(require_admin_request)])
def get_user_email(username: str):
    email = mfa.get_user_email(username)
    return {"success": True, "data": {"username": username, "email": email}}


# ── Known browsers ──
class BrowserTrust(BaseModel):
    username: str
    browser_fingerprint: str
    source_ip: str | None = ""
    user_agent: str | None = ""
    accept_language: str | None = ""
    browser_token: str | None = ""

@router.post("/browsers/trust", dependencies=[Depends(require_admin_request)])
def trust_browser(data: BrowserTrust, request: Request):
    # Called by the web portal after a user successfully completes MFA.
    device_tracker.mark_trusted(
        data.username,
        data.browser_fingerprint,
        data.source_ip or "",
        user_agent=data.user_agent or "",
        accept_language=data.accept_language or "",
        browser_token=data.browser_token or "",
    )
    device_tracker.record_browser(
        data.username,
        data.browser_fingerprint,
        data.source_ip or "",
        user_agent=data.user_agent or "",
        accept_language=data.accept_language or "",
    )
    _log_admin_auth(
        request,
        "ADMIN_BROWSER_TRUST",
        username=data.username,
        message="Admin marked browser as trusted",
        details={"browser_fingerprint": data.browser_fingerprint, "source_ip": data.source_ip or ""},
    )
    return {"success": True, "message": "Browser marked as trusted"}

@router.get("/browsers/check/{username}/{fingerprint}", dependencies=[Depends(require_admin_request)])
def check_browser(username: str, fingerprint: str):
    known = device_tracker.is_trusted(username, fingerprint)
    return {"success": True, "data": {"known": known}}

@router.get("/browsers", dependencies=[Depends(require_admin_request)])
def get_browsers(username: str | None = None, limit: int = 100):
    return {"success": True, "data": device_tracker.get_devices(username, limit)}

@router.delete("/browsers/{id}", dependencies=[Depends(require_admin_request)])
def delete_browser(id: int, request: Request):
    device_tracker.revoke_trust(id)
    _log_admin_auth(
        request,
        "ADMIN_BROWSER_REVOKE",
        message=f"Admin revoked trusted browser #{id}",
        details={"device_id": id},
    )
    return {"success": True, "message": "Browser trust revoked"}


# ── Sessions ──
@router.get("/sessions", dependencies=[Depends(require_admin_request)])
def get_sessions():
    return {"success": True, "data": session.list_active()}

@router.delete("/sessions/{id}", dependencies=[Depends(require_admin_request)])
def delete_session(id: str, request: Request):
    session.revoke(id)
    _log_admin_auth(
        request,
        "ADMIN_SESSION_REVOKE",
        message=f"Admin revoked session {id}",
        details={"session_id": id},
    )
    return {"success": True, "message": "Session revoked"}


# ── Risk Engine ──
class RiskPolicyUpdate(BaseModel):
    threshold_low: int
    threshold_high: int

@router.get("/risk/logs", dependencies=[Depends(require_admin_request)])
def get_risk_logs(limit: int = 100):
    return {"success": True, "data": risk_engine.get_logs(limit)}

@router.get("/risk/policies", dependencies=[Depends(require_admin_request)])
def get_risk_policies():
    return {"success": True, "data": risk_engine.get_policies()}

@router.put("/risk/policies", dependencies=[Depends(require_admin_request)])
def update_risk_policies(data: RiskPolicyUpdate, request: Request):
    if not (0 <= data.threshold_low < data.threshold_high <= 100):
        _log_admin_auth(
            request,
            "ADMIN_RISK_POLICY_UPDATE",
            result="DENY",
            message="Invalid risk policy thresholds",
            details={"threshold_low": data.threshold_low, "threshold_high": data.threshold_high},
        )
        raise HTTPException(
            status_code=400,
            detail="threshold_low must be less than threshold_high, both in [0, 100]"
        )
    risk_engine.update_policies(data.threshold_low, data.threshold_high)
    _log_admin_auth(
        request,
        "ADMIN_RISK_POLICY_UPDATE",
        message="Admin updated risk policies",
        details={"threshold_low": data.threshold_low, "threshold_high": data.threshold_high},
    )
    return {"success": True, "message": "Policies updated"}


# ── Auth Logs ──
@router.get("/auth/logs", dependencies=[Depends(require_admin_request)])
def get_auth_logs(limit: int = 100):
    return {"success": True, "data": auth_pipeline.get_auth_logs(limit)}


@router.post("/auth/logs/ingest", dependencies=[Depends(require_admin_request)])
def ingest_auth_log(data: AuthLogIngest):
    username = (data.username or "").strip()
    source_ip = (data.source_ip or "").strip()
    action = (data.action or "").strip()
    result = (data.result or "").strip().upper()

    if not action:
        raise HTTPException(status_code=400, detail="action is required")
    if result not in {"ALLOW", "DENY", "MFA_REQUIRED", "MFA_ENROLLMENT_REQUIRED"}:
        raise HTTPException(status_code=400, detail="result must be a valid auth outcome")

    auth_pipeline.log_auth(
        username=username,
        source_ip=source_ip,
        action=action,
        result=result,
        details=data.details or {},
    )
    return {"success": True}


# ── Account lockouts ──
@router.get("/lockouts", dependencies=[Depends(require_admin_request)])
def get_lockouts():
    return {"success": True, "data": lockout.list_locked()}

@router.post("/lockouts/unlock", dependencies=[Depends(require_admin_request)])
def unlock_lockout(data: LockoutUnlock, request: Request):
    lockout.unlock(data.username)
    # If the mailbox was disabled by an auth lockout, re-enable it now.
    if config.MAIL_DISABLE_ON_LOCKOUT:
        try:
            import asyncio

            profile = asyncio.run(aget_user_attributes(data.username))
        except Exception:
            profile = {}
        mailbox = (profile.get("mail") or data.username) if isinstance(profile, dict) else data.username
        roundcube_accounts.disable_account_for_reason(mailbox, False, reason="lockout")
    _log_admin_auth(
        request,
        "ADMIN_LOCKOUT_UNLOCK",
        username=data.username,
        message="Admin unlocked user",
    )
    return {"success": True, "message": "User unlocked"}


# ── User LDAP profile ──
@router.get("/users", dependencies=[Depends(require_admin_request)])
async def list_directory_users():
    return {"success": True, "data": await alist_users()}


@router.get("/departments", dependencies=[Depends(require_admin_request)])
async def list_departments():
    departments = await alist_departments()
    return {"success": True, "data": departments}


@router.post("/departments", dependencies=[Depends(require_admin_request)])
async def create_department(data: DepartmentCreateRequest, request: Request):
    ok, message, departments = await aadd_department(data.name)
    _log_admin_auth(
        request,
        "ADMIN_DEPARTMENT_CREATE",
        result="ALLOW" if ok else "DENY",
        message=message,
        details={"department": data.name},
    )
    return {"success": ok, "message": message, "data": departments}


@router.get("/users/{username}/profile", dependencies=[Depends(require_admin_request)])
async def get_user_profile(username: str):
    """Return LDAP directory attributes (department, title, mail, etc.) for a user.

    Uses the pooled admin connection on a worker thread. Returns an empty
    data dict when admin credentials are not configured or the user is not
    found — callers should treat this as best-effort.
    """
    attrs = await aget_user_attributes(username)
    mail_status = roundcube_accounts.account_status(attrs.get("mail") or username) if attrs else {}
    lock_state = lockout.check(username)
    return {"success": True, "data": {**attrs, "lockout": lock_state, "roundcube": mail_status}}


@router.post("/users", dependencies=[Depends(require_admin_request)])
async def create_user(data: UserCreateRequest, request: Request):
    results = {}
    ldap_attrs = {}

    if data.create_ldap:
        ok, message, ldap_attrs = await aadd_user(
            uid=data.uid,
            cn=data.cn,
            given_name=data.given_name or "",
            surname=data.surname,
            mail=data.mail or "",
            department=data.department,
            title=data.title or "",
            password=data.password,
        )
        results["ldap"] = {"ok": ok, "message": message}

    if data.create_roundcube:
        ok, message = roundcube_accounts.upsert_account(data.mail or data.uid, data.password)
        results["roundcube"] = {"ok": ok, "message": message}

    success = all(item["ok"] for item in results.values()) if results else False
    _log_admin_auth(
        request,
        "ADMIN_USER_CREATE",
        username=data.uid,
        result="ALLOW" if success else "DENY",
        message=_results_summary(results) or "Admin attempted user creation",
        details={
            "department": data.department,
            "mail": data.mail or "",
            "create_ldap": data.create_ldap,
            "create_roundcube": data.create_roundcube,
        },
    )
    return {"success": success, "data": {"results": results, "user": ldap_attrs}}


@router.put("/users/{username}", dependencies=[Depends(require_admin_request)])
async def update_user(username: str, data: UserUpdateRequest, request: Request):
    ok, message, attrs = await aupdate_user(
        username=username,
        cn=data.cn or "",
        given_name=data.given_name or "",
        surname=data.surname or "",
        mail=data.mail or "",
        department=data.department or "",
        title=data.title or "",
    )
    _log_admin_auth(
        request,
        "ADMIN_USER_UPDATE",
        username=username,
        result="ALLOW" if ok else "DENY",
        message=message,
        details={
            "cn": data.cn or "",
            "given_name": data.given_name or "",
            "surname": data.surname or "",
            "mail": data.mail or "",
            "department": data.department or "",
            "title": data.title or "",
        },
    )
    return {"success": ok, "data": {"ldap": {"ok": ok, "message": message}, "user": attrs}}


@router.post("/users/disable", dependencies=[Depends(require_admin_request)])
async def disable_user(data: UserDisableRequest, request: Request):
    target = data.target.lower()
    results = {}
    if target in {"ldap", "both"}:
        ok, message = await aset_user_disabled(data.username, data.disabled)
        results["ldap"] = {"ok": ok, "message": message}
    if target in {"roundcube", "both"}:
        profile = await aget_user_attributes(data.username)
        ok, message = roundcube_accounts.disable_account(profile.get("mail") or data.username, data.disabled)
        results["roundcube"] = {"ok": ok, "message": message}
    success = all(item["ok"] for item in results.values()) if results else False
    revoked = session.revoke_all_user_sessions(data.username) if success and data.disabled else {}
    trust_revoked = device_tracker.revoke_all_trust(data.username) if success and data.disabled else 0
    client_sessions_revoked = lockout.revoke_client_web_sessions(data.username) if success and data.disabled else 0
    _log_admin_auth(
        request,
        "ADMIN_USER_DISABLE" if data.disabled else "ADMIN_USER_ENABLE",
        username=data.username,
        result="ALLOW" if success else "DENY",
        message=_results_summary(results) or ("Admin disabled user" if data.disabled else "Admin enabled user"),
        details={
            "target": target,
            **revoked,
            "trusted_browsers_revoked": trust_revoked,
            "client_sessions_revoked": client_sessions_revoked,
        },
    )
    extra = {
        "sessions": revoked,
        "trusted_browsers_revoked": trust_revoked,
        "client_sessions_revoked": client_sessions_revoked,
    } if (revoked or trust_revoked or client_sessions_revoked) else {}
    return {"success": success, "data": {**results, **extra} if extra else results}


@router.post("/users/{username}/mfa-reset", dependencies=[Depends(require_admin_request)])
def reset_user_mfa(username: str, request: Request):
    mfa.remove_enrollment(username)
    revoked = session.revoke_all_user_sessions(username)
    trust_revoked = device_tracker.revoke_all_trust(username)
    _log_admin_auth(
        request,
        "ADMIN_MFA_RESET",
        username=username,
        message="Admin reset MFA enrollment",
        details={**revoked, "trusted_browsers_revoked": trust_revoked},
    )
    return {"success": True, "message": "MFA enrollment reset", "data": {"sessions": revoked, "trusted_browsers_revoked": trust_revoked}}


# ── Password reset ──
@router.post("/users/reset-password", dependencies=[Depends(require_admin_request)])
async def reset_password(data: PasswordResetRequest, request: Request):
    target = data.target.lower()
    results = {}

    if target in {"ldap", "both"}:
        ok, message = await areset_user_password(data.username, data.new_password)
        results["ldap"] = {"ok": ok, "message": message}

    if target in {"roundcube", "both"}:
        profile = await aget_user_attributes(data.username)
        ok, message = roundcube_accounts.reset_password(
            profile.get("mail") or data.username,
            data.new_password,
        )
        results["roundcube"] = {"ok": ok, "message": message}

    success = all(item["ok"] for item in results.values()) if results else False
    revoked = session.revoke_all_user_sessions(data.username) if success else {}
    trust_revoked = device_tracker.revoke_all_trust(data.username) if success else 0
    _log_admin_auth(
        request,
        "ADMIN_PASSWORD_RESET",
        username=data.username,
        result="ALLOW" if success else "DENY",
        message=_results_summary(results) or "Admin attempted password reset",
        details={"target": target, **revoked, "trusted_browsers_revoked": trust_revoked},
    )
    extra = {"sessions": revoked, "trusted_browsers_revoked": trust_revoked} if (revoked or trust_revoked) else {}
    return {"success": success, "data": {**results, **extra} if extra else results}


# ── Stats ──
@router.get("/stats", dependencies=[Depends(require_admin_request)])
def get_stats():
    active_sessions = len(session.list_active())
    recent_auth = auth_pipeline.get_recent_auth_summary(limit=50)
    trusted_ips_count = len(trusted_ip.get_list())
    mfa_enrollments = len(mfa.list_enrollments())
    known_browsers = len(device_tracker.get_devices())

    return {
        "success": True,
        "data": {
            "activeSessions": active_sessions,
            "trustedIps": trusted_ips_count,
            "mfaEnrollments": mfa_enrollments,
            "knownBrowsers": known_browsers,
            "recentAuth": recent_auth,
        },
    }


# ── Chart Data ──
@router.get("/stats/charts", dependencies=[Depends(require_admin_request)])
def get_chart_data():
    return {
        "success": True,
        "data": {
            "authTimeline": auth_pipeline.get_timeline_stats(days=7),
            "authResults": auth_pipeline.get_auth_results_summary(),
            "riskDistribution": events.get_risk_distribution(),
            "topUsers": auth_pipeline.get_top_users(limit=10),
        },
    }
