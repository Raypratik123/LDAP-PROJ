"""Tests for the LDAP admin connection pool.

Uses a fake ``Connection`` so the tests exercise the pool semantics without
talking to a real directory server.
"""

from __future__ import annotations

import importlib
import time

import pytest


class FakeConn:
    _next_id = 1

    def __init__(self):
        self.id = FakeConn._next_id
        FakeConn._next_id += 1
        self.bound = True
        self.unbound = False

    def unbind(self):
        self.unbound = True
        self.bound = False


@pytest.fixture
def backend(monkeypatch, proxy_app_path, tmp_path):
    monkeypatch.setenv("LDAP_BACKEND_ADMIN_PASSWORD", "testpw-not-a-placeholder")
    monkeypatch.setenv("LDAP_BACKEND_ADMIN_POOL_SIZE", "2")
    monkeypatch.setenv("LDAP_BACKEND_ADMIN_POOL_IDLE_SECONDS", "1")
    monkeypatch.setenv("DB_PATH", str(tmp_path / "broker.db"))

    backend = importlib.import_module("app.modules.ldap_backend")

    opened: list[FakeConn] = []

    def fake_open():
        c = FakeConn()
        opened.append(c)
        return c

    monkeypatch.setattr(backend, "_open_admin_connection", fake_open)

    yield backend, opened

    backend.close_all_admin_connections()


def test_pool_reuses_connection_on_clean_exit(backend):
    mod, opened = backend
    with mod.admin_connection() as conn1:
        assert conn1 is opened[0]
    with mod.admin_connection() as conn2:
        assert conn2 is opened[0]
    assert len(opened) == 1


def test_pool_discards_connection_on_exception(backend):
    mod, opened = backend
    with pytest.raises(RuntimeError):
        with mod.admin_connection() as conn1:
            assert conn1 is opened[0]
            raise RuntimeError("boom")
    assert opened[0].unbound is True
    with mod.admin_connection() as conn2:
        assert conn2 is opened[1]


def test_pool_evicts_idle_connection(backend, monkeypatch):
    mod, opened = backend
    with mod.admin_connection():
        pass
    last_used = mod._ADMIN_LAST_USED
    for k in list(last_used.keys()):
        last_used[k] = time.time() - 999

    with mod.admin_connection() as conn:
        assert conn is opened[1]
    assert opened[0].unbound is True


def test_pool_evicts_unbound_connection(backend):
    mod, opened = backend
    with mod.admin_connection():
        pass
    opened[0].bound = False

    with mod.admin_connection() as conn:
        assert conn is opened[1]


def test_close_all_unbinds_pool(backend):
    mod, opened = backend
    with mod.admin_connection():
        pass
    assert mod.close_all_admin_connections() == 1
    assert opened[0].unbound is True


def test_admin_connection_yields_none_when_no_password(backend, monkeypatch):
    mod, _ = backend
    monkeypatch.setattr(mod, "_open_admin_connection", lambda: None)
    mod.close_all_admin_connections()
    with mod.admin_connection() as conn:
        assert conn is None
