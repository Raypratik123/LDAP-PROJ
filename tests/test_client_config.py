"""Tests for the LDAP-CLIENT configuration validator.

These cover the prefix-based insecure-default detection that was the original
P0 ask: every common ``CHANGE_ME_*`` style placeholder must be rejected and,
in production, must abort startup.
"""

from __future__ import annotations

import importlib
import sys

import pytest


def _reload_client_config(client_app_path):
    """Re-import ``app.config`` from the CLIENT, picking up monkeypatched env."""
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]
    return importlib.import_module("app.config")


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("", True),
        ("   ", True),
        ("secret", True),
        ("password", True),
        ("admin", True),
        ("change-me", True),
        ("change-me-please", True),
        ("CHANGE_ME_SOMETHING", True),
        ("changeme", True),
        ("Your-Secret-Here", True),
        ("placeholder-value", True),
        ("replace-me-now", True),
        ("an-actual-strong-passphrase-9F3kLmAQ7zX", False),
        ("totally-random-token-djkqwd9837", False),
    ],
)
def test_is_insecure_detection(client_app_path, value, expected):
    cfg = _reload_client_config(client_app_path)
    assert cfg._is_insecure(value) is expected


def test_validate_warns_in_dev_for_placeholder(monkeypatch, client_app_path, caplog):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("APP_SECRET_KEY", "change-me-please")
    monkeypatch.setenv("PROXY_ADMIN_SECRET", "change-me-please")
    monkeypatch.setenv("SMTP_PASSWORD", "")
    cfg = _reload_client_config(client_app_path)

    with caplog.at_level("WARNING"):
        cfg.validate()  # should not raise in dev
    warnings = "\n".join(r.message for r in caplog.records)
    assert "APP_SECRET_KEY" in warnings
    assert "PROXY_ADMIN_SECRET" in warnings


def test_validate_fails_in_prod_for_placeholder(monkeypatch, client_app_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("APP_SECRET_KEY", "CHANGE_ME_LONG_RANDOM_SECRET")
    monkeypatch.setenv("PROXY_ADMIN_SECRET", "real-strong-secret-9F3kLmAQ7zX")
    monkeypatch.setenv("SMTP_PASSWORD", "real-strong-password-9F3kLmAQ7zX")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    cfg = _reload_client_config(client_app_path)
    with pytest.raises(RuntimeError) as excinfo:
        cfg.validate()
    assert "APP_SECRET_KEY" in str(excinfo.value)


def test_validate_passes_in_prod_with_strong_secrets(monkeypatch, client_app_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("APP_SECRET_KEY", "real-strong-secret-9F3kLmAQ7zX")
    monkeypatch.setenv("PROXY_ADMIN_SECRET", "real-strong-secret-9F3kLmAQ7zXX")
    monkeypatch.setenv("SMTP_PASSWORD", "real-strong-password-9F3kLmAQ7zX")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    cfg = _reload_client_config(client_app_path)
    cfg.validate()  # must not raise


def test_admin_unlock_secret_placeholder_rejected_in_prod(monkeypatch, client_app_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("APP_SECRET_KEY", "real-strong-secret-9F3kLmAQ7zX")
    monkeypatch.setenv("PROXY_ADMIN_SECRET", "real-strong-secret-9F3kLmAQ7zXX")
    monkeypatch.setenv("SMTP_PASSWORD", "real-strong-password-9F3kLmAQ7zX")
    monkeypatch.setenv("ADMIN_UNLOCK_SECRET", "change-me-client-unlock-secret")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    cfg = _reload_client_config(client_app_path)
    with pytest.raises(RuntimeError) as excinfo:
        cfg.validate()
    assert "ADMIN_UNLOCK_SECRET" in str(excinfo.value)


def test_cookie_secure_required_in_prod(monkeypatch, client_app_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("APP_SECRET_KEY", "real-strong-secret-9F3kLmAQ7zX")
    monkeypatch.setenv("PROXY_ADMIN_SECRET", "real-strong-secret-9F3kLmAQ7zXX")
    monkeypatch.setenv("SMTP_PASSWORD", "real-strong-password-9F3kLmAQ7zX")
    monkeypatch.setenv("COOKIE_SECURE", "false")
    cfg = _reload_client_config(client_app_path)
    with pytest.raises(RuntimeError) as excinfo:
        cfg.validate()
    assert "COOKIE_SECURE" in str(excinfo.value)
