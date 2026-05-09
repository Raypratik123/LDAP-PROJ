"""LDAP proxy server (in front of a backend LDAP directory).

Flow for an incoming bind:
    1. Rate-limit the source IP.
    2. Decode the LDAP bind request (pass-through for non-bind packets).
    3. Check account lockout for the target user.
    4. Strip optional inline TOTP (last 6 digits of the password).
    5. Run the auth pipeline (risk, trusted IP, session, MFA).
    6. On ALLOW, verify credentials against the backend LDAP.
    7. On success, splice the two TCP streams bidirectionally.
"""

import asyncio
import logging
import re
import ssl

import pyasn1_modules.rfc2251 as ldap_asn1
from pyasn1.codec.ber import decoder, encoder
from pyasn1.error import PyAsn1Error

from app.config import config
from app.modules import auth_pipeline, events, lockout, mfa, rate_limiter, roundcube_accounts, session, device_tracker
from app.modules.ldap_backend import aget_user_attributes, averify_backend_credentials
from app.proxy import state as proxy_state

logger = logging.getLogger("app.proxy")


def _build_ssl_context() -> ssl.SSLContext | None:
    """Build the SSLContext for the LDAPS listener, or None when TLS is disabled."""
    if not config.PROXY_TLS_ENABLED:
        return None
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:!aNULL:!MD5:!RC4")
    ctx.load_cert_chain(certfile=config.PROXY_TLS_CERT, keyfile=config.PROXY_TLS_KEY)
    return ctx


def _extract_totp_from_password(password: str, username: str) -> tuple[str, str | None]:
    """Split inline TOTP from a password for MFA-enrolled users.

    Returns (real_password, totp_token_or_None).
    """
    if len(password) <= 6:
        return password, None

    enrollment = mfa.is_enrolled(username)
    if not enrollment.get("enrolled") or not enrollment.get("verified"):
        return password, None

    suffix = password[-6:]
    if suffix.isdigit():
        real_password = password[:-6]
        if real_password:
            return real_password, suffix

    return password, None


async def handle_client(reader, writer):
    client_addr = writer.get_extra_info("peername")
    source_ip = client_addr[0] if client_addr else "127.0.0.1"

    proxy_state.bump_active(+1)
    try:
        # ── Rate limit ──
        limit_state = rate_limiter.record_attempt(source_ip)
        if not limit_state["allowed"]:
            reason = limit_state["reason"]
            logger.warning("RATE LIMITED ip=%s: %s", source_ip, reason)
            events.log_event(
                event_type="rate_limit",
                action="bind_blocked",
                source_ip=source_ip,
                context=limit_state,
                severity="warning",
            )
            await send_bind_response(writer, 1, 53, reason)
            return

        data = await reader.read(8192)
        if not data:
            return

        try:
            ldap_msg, _rest = decoder.decode(data, asn1Spec=ldap_asn1.LDAPMessage())
        except PyAsn1Error as exc:
            logger.warning("Failed to decode initial packet from %s: %s", source_ip, exc)
            return

        msg_id = int(ldap_msg.getComponentByName("messageID"))
        protocol_op = ldap_msg.getComponentByName("protocolOp")

        if protocol_op.getName() != "bindRequest":
            # Pass-through for StartTLS and other early packets.
            logger.info(
                "Non-bind first packet from %s: %s -> pass-through",
                source_ip, protocol_op.getName(),
            )
            try:
                be_reader, be_writer = await asyncio.open_connection(
                    config.LDAP_BACKEND_HOST,
                    config.LDAP_BACKEND_PORT,
                )
            except Exception as exc:
                logger.error("Could not connect to backend LDAP: %s", exc)
                await send_bind_response(writer, msg_id, 52, "Backend unavailable")
                return

            be_writer.write(data)
            await be_writer.drain()

            await asyncio.gather(
                proxy_stream(reader, be_writer),
                proxy_stream(be_reader, writer),
            )
            return

        bind_req = protocol_op.getComponentByName("bindRequest")
        name = str(bind_req.getComponentByName("name"))
        auth = bind_req.getComponentByName("authentication")

        password = ""
        if auth.getName() == "simple":
            password = str(auth.getComponent())

        logger.info('BIND request: dn="%s" from=%s', name, source_ip)

        # Reject anonymous binds (empty DN) before they hit the auth pipeline.
        # Some LDAP clients probe with an anonymous bind first; running it
        # through risk/session creation pollutes the session table with
        # empty-username rows and the backend bind would fail anyway.
        if not name.strip():
            logger.info("BIND rejected: anonymous (empty DN) from %s", source_ip)
            await send_bind_response(writer, msg_id, 49, "Anonymous binds are not allowed")
            return

        match = re.match(r"^(?:cn|uid)=([^,]+)", name, re.IGNORECASE)
        login_identifier = match.group(1) if match else name
        directory_attrs = await aget_user_attributes(login_identifier)
        username = (
            directory_attrs.get("uid")
            or login_identifier
        )
        backend_dn = directory_attrs.get("dn") or name
        mailbox = directory_attrs.get("mail") or username

        if directory_attrs.get("disabled"):
            logger.warning("BIND DISABLED for %s", username)
            auth_pipeline.log_auth(
                username, source_ip, "BIND", "DENY", {"reason": "User disabled"}
            )
            events.log_event(
                event_type="login",
                action="bind_deny",
                username=username,
                source_ip=source_ip,
                context={"reason": "User disabled"},
                severity="warning",
            )
            await send_bind_response(writer, msg_id, 49, "User disabled")
            return

        # ── Account lockout ──
        lock_state = lockout.check(username)
        if not lock_state.get("allowed", True):
            reason = lock_state.get("reason", "Account locked")
            if config.MAIL_DISABLE_ON_LOCKOUT:
                try:
                    await asyncio.to_thread(
                        roundcube_accounts.disable_account_for_reason,
                        mailbox,
                        True,
                        reason="lockout",
                    )
                except Exception:
                    pass
            logger.warning("BIND LOCKED for %s: %s", username, reason)
            auth_pipeline.log_auth(
                username, source_ip, "BIND", "DENY",
                {"reason": reason, "lockout": True},
            )
            events.log_event(
                event_type="login",
                action="bind_blocked",
                username=username,
                source_ip=source_ip,
                context={"reason": reason},
                severity="warning",
            )
            await send_bind_response(writer, msg_id, 49, reason)
            return
        elif config.MAIL_DISABLE_ON_LOCKOUT:
            # If a previous lockout disabled the mailbox, re-enable once the
            # lockout window passes (best-effort).
            try:
                status = await asyncio.to_thread(roundcube_accounts.account_status, mailbox)
                if status.get("disabled_by_lockout"):
                    await asyncio.to_thread(
                        roundcube_accounts.disable_account_for_reason,
                        mailbox,
                        False,
                        reason="lockout",
                    )
            except Exception:
                pass

        # ── Inline TOTP detection ──
        real_password, totp_token = _extract_totp_from_password(password, username)

        # ── Auth pipeline ──
        result = auth_pipeline.evaluate(username, source_ip, totp_token=totp_token)

        if result["decision"] == "DENY":
            lock_reason = result["reason"]
            if result.get("failure_type") == "mfa":
                lock_event = lockout.record_failure(username)
                if lock_event.get("locked"):
                    lock_reason = lock_event.get("reason", lock_reason)
                    if config.MAIL_DISABLE_ON_LOCKOUT:
                        try:
                            await asyncio.to_thread(
                                roundcube_accounts.disable_account_for_reason,
                                mailbox,
                                True,
                                reason="lockout",
                            )
                            await asyncio.to_thread(roundcube_accounts.kick_user, mailbox)
                        except Exception:
                            pass
                    try:
                        session.revoke_all_user_sessions(username)
                    except Exception:
                        pass
                    try:
                        device_tracker.revoke_all_trust(username)
                    except Exception:
                        pass
                    try:
                        await asyncio.to_thread(lockout.revoke_client_web_sessions, username)
                    except Exception:
                        pass
            logger.warning("BIND DENIED for %s: %s", username, lock_reason)
            events.log_event(
                event_type="login",
                action="bind_deny",
                username=username,
                source_ip=source_ip,
                context={"reason": lock_reason},
                severity="warning",
            )
            await send_bind_response(writer, msg_id, 50, lock_reason)
            return

        if result["decision"] in ("MFA_REQUIRED", "MFA_ENROLLMENT_REQUIRED"):
            logger.info("BIND PENDING MFA for %s: %s", username, result["reason"])
            events.log_event(
                event_type="mfa",
                action="bind_mfa_required",
                username=username,
                source_ip=source_ip,
                context=result,
                severity="info",
            )
            await send_bind_response(writer, msg_id, 8, result["reason"])
            return

        # ── Verify credentials against backend LDAP (off-loop, ldap3 is sync) ──
        bind_ok = await averify_backend_credentials(backend_dn, real_password)
        proxy_state.record_bind(success=bind_ok)

        if not bind_ok:
            lock_event = lockout.record_failure(username)
            reason = "Invalid credentials"
            if lock_event.get("locked"):
                reason = lock_event.get("reason", reason)
                if config.MAIL_DISABLE_ON_LOCKOUT:
                    try:
                        await asyncio.to_thread(
                            roundcube_accounts.disable_account_for_reason,
                            mailbox,
                            True,
                            reason="lockout",
                        )
                        await asyncio.to_thread(roundcube_accounts.kick_user, mailbox)
                    except Exception:
                        pass
                try:
                    session.revoke_all_user_sessions(username)
                except Exception:
                    pass
                try:
                    device_tracker.revoke_all_trust(username)
                except Exception:
                    pass
                try:
                    await asyncio.to_thread(lockout.revoke_client_web_sessions, username)
                except Exception:
                    pass
            logger.warning("BIND FAILED for %s: invalid credentials", username)
            auth_pipeline.log_auth(
                username, source_ip, "BIND", "DENY", {"reason": reason}
            )
            events.log_event(
                event_type="login",
                action="bind_invalid_credentials",
                username=username,
                source_ip=source_ip,
                context={"reason": reason},
                severity="warning",
            )
            await send_bind_response(writer, msg_id, 49, reason)
            return

        # ── Forward the (possibly rebuilt) bind request to backend ──
        forward_data = (
            _rebuild_bind_packet(ldap_msg, bind_req, backend_dn, real_password)
            if totp_token
            else data
        )

        lockout.record_success(username)

        try:
            be_reader, be_writer = await asyncio.open_connection(
                config.LDAP_BACKEND_HOST,
                config.LDAP_BACKEND_PORT,
            )
        except Exception as exc:
            logger.error("Could not connect to backend LDAP: %s", exc)
            await send_bind_response(writer, msg_id, 52, "Backend unavailable")
            return

        be_writer.write(forward_data)
        await be_writer.drain()

        mfa_method = " (MFA inline)" if result.get("mfa_inline") else ""
        logger.info("BIND SUCCESS for %s (verified + proxied)%s", username, mfa_method)
        events.log_event(
            event_type="login",
            action="bind_allow",
            username=username,
            source_ip=source_ip,
            context={
                "reason": result.get("reason", "Allowed"),
                "mfa_inline": result.get("mfa_inline", False),
            },
            severity="info",
        )

        await asyncio.gather(
            proxy_stream(reader, be_writer),
            proxy_stream(be_reader, writer),
        )

    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.exception("Error handling client %s: %s", source_ip, exc)
        events.log_event(
            event_type="system",
            action="proxy_error",
            source_ip=source_ip,
            context={"error": str(exc)},
            severity="error",
        )
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        proxy_state.bump_active(-1)


def _rebuild_bind_packet(original_msg, bind_req, dn: str, real_password: str) -> bytes:
    """Rebuild an LDAP Bind Request with the real password (TOTP stripped)."""
    msg_id = int(original_msg.getComponentByName("messageID"))
    version = int(bind_req.getComponentByName("version"))

    new_msg = ldap_asn1.LDAPMessage()
    new_msg.setComponentByName("messageID", msg_id)

    new_bind = ldap_asn1.BindRequest()
    new_bind.setComponentByName("version", version)
    new_bind.setComponentByName("name", dn)

    auth_choice = ldap_asn1.AuthenticationChoice()
    auth_choice.setComponentByName("simple", real_password)
    new_bind.setComponentByName("authentication", auth_choice)

    proto_op = ldap_asn1.LDAPMessage.componentType[1].getType().clone()
    proto_op.setComponentByName("bindRequest", new_bind)
    new_msg.setComponentByName("protocolOp", proto_op)

    return encoder.encode(new_msg)


async def send_bind_response(writer, msg_id, result_code_int, diagnostic_message):
    resp = ldap_asn1.LDAPMessage()
    resp.setComponentByName("messageID", msg_id)

    bind_resp = ldap_asn1.BindResponse()
    bind_resp.setComponentByName("resultCode", result_code_int)
    bind_resp.setComponentByName("matchedDN", "")
    bind_resp.setComponentByName("errorMessage", diagnostic_message)

    protocol_op_inst = ldap_asn1.LDAPMessage.componentType[1].getType().clone()
    protocol_op_inst.setComponentByName("bindResponse", bind_resp)

    resp.setComponentByName("protocolOp", protocol_op_inst)

    out_data = encoder.encode(resp)
    writer.write(out_data)
    await writer.drain()


async def proxy_stream(stream_reader, stream_writer):
    try:
        while True:
            data = await stream_reader.read(8192)
            if not data:
                break
            stream_writer.write(data)
            await stream_writer.drain()
    except Exception:
        pass
    finally:
        try:
            stream_writer.close()
        except Exception:
            pass


async def start_proxy_server():
    """Start the LDAP proxy listener. Cancelled cleanly on shutdown."""
    try:
        ssl_ctx = _build_ssl_context()
        server = await asyncio.start_server(
            handle_client,
            config.PROXY_LISTEN_HOST,
            config.PROXY_LISTEN_PORT,
            ssl=ssl_ctx,
        )
    except Exception as exc:
        proxy_state.mark_stopped(error=str(exc))
        logger.exception("Failed to start LDAP proxy listener: %s", exc)
        raise

    proxy_state.mark_listening(config.PROXY_LISTEN_HOST, config.PROXY_LISTEN_PORT)
    scheme = "ldaps" if ssl_ctx else "ldap"
    logger.info(
        "LDAP Proxy listening on %s://%s:%d -> backend %s",
        scheme,
        config.PROXY_LISTEN_HOST,
        config.PROXY_LISTEN_PORT,
        config.LDAP_BACKEND_URL,
    )

    try:
        async with server:
            await server.serve_forever()
    except asyncio.CancelledError:
        logger.info("LDAP Proxy shutting down...")
        server.close()
        try:
            await server.wait_closed()
        except Exception:
            pass
        proxy_state.mark_stopped(error=None)
        raise
