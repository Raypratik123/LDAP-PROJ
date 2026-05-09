"""Regression: the mailer must never print() OTP codes to stdout."""

from __future__ import annotations

import asyncio
import importlib
import logging
import sys


def _fresh_mailer(client_app_path):
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]
    return importlib.import_module("app.mailer")


def test_test_user_otp_goes_to_logger_not_stdout(monkeypatch, capsys, caplog, client_app_path):
    monkeypatch.setenv("APP_ENV", "development")
    mailer = _fresh_mailer(client_app_path)

    caplog.set_level(logging.DEBUG, logger="ldap_client.mailer")
    ok = asyncio.run(mailer.send_otp_email("demo@example.com", "424242", "demo"))
    captured = capsys.readouterr()

    assert ok is True
    assert "424242" not in captured.out
    assert "424242" not in captured.err
    assert any(
        getattr(rec, "event", None) == "test_otp_echo"
        and "424242" in rec.getMessage()
        for rec in caplog.records
    )


def test_smtp_failure_does_not_leak_otp_to_stdout(monkeypatch, capsys, caplog, client_app_path):
    monkeypatch.setenv("APP_ENV", "development")
    mailer = _fresh_mailer(client_app_path)

    async def boom(*args, **kwargs):
        raise RuntimeError("smtp dead")

    monkeypatch.setattr(mailer.aiosmtplib, "send", boom)
    caplog.set_level(logging.DEBUG, logger="ldap_client.mailer")
    ok = asyncio.run(mailer.send_otp_email("alice@example.com", "987654", "alice"))
    captured = capsys.readouterr()

    assert ok is False
    assert "987654" not in captured.out
    assert "987654" not in captured.err
    # An ERROR record must exist but it must NOT contain the OTP code.
    error_records = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert error_records, "expected an ERROR-level log line on SMTP failure"
    for rec in error_records:
        assert "987654" not in rec.getMessage()


def test_production_never_uses_test_shortcut(monkeypatch, client_app_path):
    monkeypatch.setenv("APP_ENV", "production")
    mailer = _fresh_mailer(client_app_path)

    async def boom(*args, **kwargs):
        raise RuntimeError("smtp dead")

    monkeypatch.setattr(mailer.aiosmtplib, "send", boom)
    ok = asyncio.run(mailer.send_otp_email("demo@example.com", "111111", "demo"))
    assert ok is False
