"""Shared pytest fixtures for the LDAP project tests.

The two services share the package name ``app``, so each test fixture forces
a clean ``app`` namespace and points ``sys.path`` at exactly one service
before importing.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
PROXY_ROOT = REPO_ROOT / "LDAP-Proxy"
CLIENT_ROOT = REPO_ROOT / "LDAP-CLIENT"


def _purge_app_modules() -> None:
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]


def _activate_service(root: Path) -> Path:
    _purge_app_modules()
    other = PROXY_ROOT if root == CLIENT_ROOT else CLIENT_ROOT
    sys.path[:] = [p for p in sys.path if p not in (str(other), str(root))]
    sys.path.insert(0, str(root))
    return root


@pytest.fixture(autouse=True)
def _isolate_env(monkeypatch, tmp_path):
    """Force a development environment + temp DB paths for every test.

    Tests should not pick up the developer's real ``.env`` and should never
    write to the real on-disk SQLite databases.
    """
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "broker.db"))
    monkeypatch.setenv("CLIENT_DB_PATH", str(tmp_path / "client.db"))
    monkeypatch.setenv("ADMIN_SECRET", "test-admin-secret-LONG-RANDOM-XXXXXX")
    monkeypatch.setenv("APP_SECRET_KEY", "test-app-secret-LONG-RANDOM-XXXXXX")
    monkeypatch.setenv("PROXY_ADMIN_SECRET", "test-admin-secret-LONG-RANDOM-XXXXXX")
    monkeypatch.setenv("LDAP_BACKEND_ADMIN_PASSWORD", "test-admin-pw-not-a-placeholder")
    monkeypatch.setenv("MFA_SECRET_ENCRYPTION_KEY", "")
    yield
    # Tear down so the next test starts from a fresh ``app`` namespace.
    _purge_app_modules()


@pytest.fixture
def proxy_app_path():
    return _activate_service(PROXY_ROOT)


@pytest.fixture
def client_app_path():
    return _activate_service(CLIENT_ROOT)
