from __future__ import annotations

import importlib
import sys


def _reload_proxy_session(proxy_app_path):
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]
    db = importlib.import_module("app.db.database")
    db.init_db()
    return importlib.import_module("app.modules.session")


def test_ip_only_sessions_are_not_reused(proxy_app_path):
    session = _reload_proxy_session(proxy_app_path)
    created = session.create("alice", "10.0.0.5", True, session_key="ip:10.0.0.5")
    assert created["id"]
    assert session.find_valid("alice", "10.0.0.5", "ip:10.0.0.5") is None


def test_browser_bound_sessions_are_reused(proxy_app_path):
    session = _reload_proxy_session(proxy_app_path)
    created = session.create("alice", "10.0.0.5", True, session_key="browser:abc123")
    reused = session.find_valid("alice", "10.0.0.5", "browser:abc123")
    assert reused is not None
    assert reused["id"] == created["id"]
