"""Tests for the LDAP-Proxy configuration validator."""

from __future__ import annotations

import importlib
import sys

import pytest


def _reload_proxy_config(proxy_app_path):
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]
    return importlib.import_module("app.config")


def test_pool_size_must_be_positive(monkeypatch, proxy_app_path):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("LDAP_BACKEND_ADMIN_POOL_SIZE", "0")
    cfg_mod = _reload_proxy_config(proxy_app_path)
    with pytest.raises(RuntimeError) as excinfo:
        cfg_mod.config.validate()
    assert "LDAP_BACKEND_ADMIN_POOL_SIZE" in str(excinfo.value)


def test_pool_idle_must_be_positive(monkeypatch, proxy_app_path):
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("LDAP_BACKEND_ADMIN_POOL_IDLE_SECONDS", "0")
    cfg_mod = _reload_proxy_config(proxy_app_path)
    with pytest.raises(RuntimeError):
        cfg_mod.config.validate()


def test_admin_secret_placeholder_rejected_in_prod(monkeypatch, proxy_app_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ADMIN_SECRET", "change-me-please")
    monkeypatch.setenv("LDAP_BACKEND_ADMIN_PASSWORD", "real-strong-pw")
    monkeypatch.setenv("MFA_SECRET_ENCRYPTION_KEY", "")
    cfg_mod = _reload_proxy_config(proxy_app_path)
    with pytest.raises(RuntimeError) as excinfo:
        cfg_mod.config.validate()
    assert "ADMIN_SECRET" in str(excinfo.value)


def test_ldap_admin_password_placeholder_rejected_in_prod(monkeypatch, proxy_app_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ADMIN_SECRET", "real-strong-admin-secret-9F3kLmAQ7zX")
    monkeypatch.setenv("LDAP_BACKEND_ADMIN_PASSWORD", "CHANGE_ME_LDAP_ADMIN")
    cfg_mod = _reload_proxy_config(proxy_app_path)
    with pytest.raises(RuntimeError) as excinfo:
        cfg_mod.config.validate()
    assert "LDAP_BACKEND_ADMIN_PASSWORD" in str(excinfo.value)


def test_proxy_tls_required_in_prod(monkeypatch, proxy_app_path):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ADMIN_SECRET", "real-strong-admin-secret-9F3kLmAQ7zX")
    monkeypatch.setenv("LDAP_BACKEND_ADMIN_PASSWORD", "real-strong-pw")
    monkeypatch.setenv("MFA_SECRET_ENCRYPTION_KEY", "nPUVLlajvKUeN0Qe4Bfh4bFhkrj23x8s3bsM9tT2QqI=")
    monkeypatch.setenv("PROXY_TLS_ENABLED", "false")
    cfg_mod = _reload_proxy_config(proxy_app_path)
    with pytest.raises(RuntimeError) as excinfo:
        cfg_mod.config.validate()
    assert "PROXY_TLS_ENABLED" in str(excinfo.value)
