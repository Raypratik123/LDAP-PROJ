"""Outbound email helpers for the LDAP-CLIENT.

Historically this module ``print()``-ed OTP codes to stdout so that local
development wouldn't need a working SMTP server. ``print`` to stdout is
a confidentiality leak in any environment that captures it (uvicorn,
journald, container/CI logs), so we now route everything through the
structured logger ``ldap_client.mailer``. The dev short-circuit for the
bundled test accounts is kept because the test suite — and developers
running locally — depend on it, but it is hard-gated to ``APP_ENV !=
production`` and never logs the OTP at INFO or above.
"""

from __future__ import annotations

import logging
import os
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import aiosmtplib

from app.config import (
    APP_ENV,
    SMTP_FROM,
    SMTP_HOST,
    SMTP_PASSWORD,
    SMTP_PORT,
    SMTP_STARTTLS,
    SMTP_USER,
)

logger = logging.getLogger("ldap_client.mailer")

# Comma separated list of usernames whose OTP is logged (DEBUG level) in
# non-production instead of being sent through SMTP. Production never
# echoes regardless of this setting.
TEST_USERS: tuple[str, ...] = tuple(
    u.strip().lower()
    for u in (os.getenv("DEBUG_OTP_TEST_USERS", "testuser,demo,admin").split(","))
    if u.strip()
)


def _is_production() -> bool:
    return APP_ENV in {"production", "prod"}


async def send_otp_email(to_addr: str, otp_code: str, username: str) -> bool:
    """Send an OTP email via SMTP.

    Returns ``True`` when the message was handed off to SMTP (or to the
    test-account short-circuit in non-production), ``False`` on
    transport failure. In production the test-account short-circuit is
    disabled and SMTP is the only path. The OTP itself is only logged at
    DEBUG level so it does not surface in default-INFO log streams.
    """

    uname_lc = (username or "").strip().lower()

    if uname_lc in TEST_USERS and not _is_production():
        # Dev-only short circuit: the test accounts can't actually
        # receive mail in a typical local environment, so the OTP is
        # written to a DEBUG-level structured log line. This is *not* a
        # bypass of MFA — the broker still requires the user to type the
        # code into the OTP form.
        logger.debug(
            "test_otp_echo username=%s otp_code=%s",
            username,
            otp_code,
            extra={
                "event": "test_otp_echo",
                "username": username,
                "to": to_addr,
            },
        )
        return True

    html_body = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <style>
            body {{ font-family: Arial, sans-serif; background: #1a1a1a; color: #fff; padding: 20px; }}
            .container {{ max-width: 600px; margin: 0 auto; background: #2d2d2d; padding: 30px; border-radius: 10px; }}
            .otp-code {{ font-size: 32px; font-weight: bold; color: #00ff88; text-align: center; padding: 20px; background: #1a1a1a; border-radius: 5px; letter-spacing: 5px; }}
            .footer {{ margin-top: 20px; font-size: 12px; color: #888; text-align: center; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h2>Your Login Verification Code</h2>
            <p>Hello {username},</p>
            <p>Use this code to complete your login:</p>
            <div class="otp-code">{otp_code}</div>
            <p>This code expires in 5 minutes.</p>
            <div class="footer">
                <p>If you didn't request this code, please ignore this email.</p>
            </div>
        </div>
    </body>
    </html>
    """

    message = MIMEMultipart("alternative")
    message["Subject"] = "Your login verification code"
    message["From"] = SMTP_FROM
    message["To"] = to_addr
    message.attach(MIMEText(html_body, "html"))

    try:
        send_kwargs: dict = {
            "hostname": SMTP_HOST,
            "port": SMTP_PORT,
            "start_tls": SMTP_STARTTLS,
        }

        if SMTP_USER and SMTP_PASSWORD:
            send_kwargs["username"] = SMTP_USER
            send_kwargs["password"] = SMTP_PASSWORD

        await aiosmtplib.send(message, **send_kwargs)
        logger.info(
            "otp_email_sent username=%s to=%s",
            username,
            to_addr,
            extra={"event": "otp_email_sent", "username": username, "to": to_addr},
        )
        return True
    except Exception as exc:
        # Never log the OTP at error level — only metadata.
        logger.error(
            "otp_email_failed username=%s to=%s error=%s",
            username,
            to_addr,
            exc,
            extra={
                "event": "otp_email_failed",
                "username": username,
                "to": to_addr,
                "error": str(exc),
            },
        )
        if not _is_production() and uname_lc in TEST_USERS:
            logger.debug(
                "test_otp_fallback username=%s otp_code=%s",
                username,
                otp_code,
                extra={"event": "test_otp_fallback", "username": username},
            )
        return False
