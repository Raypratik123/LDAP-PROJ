from __future__ import annotations

import asyncio
import importlib
import sys


def _reload_client_mailer(client_app_path):
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]
    return importlib.import_module("app.mailer")


def test_mailer_fails_closed_in_production(monkeypatch, client_app_path):
    monkeypatch.setenv("APP_ENV", "production")
    mailer = _reload_client_mailer(client_app_path)

    async def boom(*args, **kwargs):
        raise RuntimeError("smtp down")

    monkeypatch.setattr(mailer.aiosmtplib, "send", boom)
    ok = asyncio.run(mailer.send_otp_email("alice@example.com", "123456", "alice"))
    assert ok is False


def test_test_users_only_bypass_email_in_development(monkeypatch, client_app_path):
    monkeypatch.setenv("APP_ENV", "development")
    mailer = _reload_client_mailer(client_app_path)
    ok = asyncio.run(mailer.send_otp_email("demo@example.com", "123456", "demo"))
    assert ok is True
