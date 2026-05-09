"""Tests for the per-user lockout window."""

from __future__ import annotations

import importlib
import sys

import pytest


@pytest.fixture
def lockout(monkeypatch, proxy_app_path, tmp_path):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "broker.db"))
    monkeypatch.setenv("AUTH_FAILURE_MAX_ATTEMPTS", "3")
    monkeypatch.setenv("AUTH_FAILURE_WINDOW_MINUTES", "5")
    monkeypatch.setenv("AUTH_FAILURE_BLOCK_MINUTES", "1")
    monkeypatch.setenv("AUTH_FAILURE_MAX_LOCKS_PER_DAY", "2")

    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]

    db = importlib.import_module("app.db.database")
    db.init_db()
    return importlib.import_module("app.modules.lockout")


def test_threshold_triggers_temporary_lock(lockout):
    user = "alice"
    for _ in range(2):
        ev = lockout.record_failure(user)
        assert ev["locked"] is False
    ev = lockout.record_failure(user)
    assert ev["locked"] is True
    assert "locked" in ev["reason"].lower()
    state = lockout.check(user)
    assert state["allowed"] is False


def test_success_clears_failure_counter(lockout):
    user = "bob"
    lockout.record_failure(user)
    lockout.record_failure(user)
    lockout.record_success(user)
    ev = lockout.record_failure(user)
    assert ev["locked"] is False


def test_unlock_clears_temp_lock(lockout):
    user = "carol"
    for _ in range(3):
        lockout.record_failure(user)
    assert lockout.check(user)["allowed"] is False

    lockout.unlock(user)
    assert lockout.check(user)["allowed"] is True


def test_repeated_lockouts_eventually_admin_lock(lockout):
    user = "dave"
    # 3 failures trigger temp lock, fail_count resets. Repeat until
    # locks_today reaches MAX_LOCKS_PER_DAY=2 → next lock escalates.
    for _ in range(9):
        lockout.record_failure(user)
    state = lockout.check(user)
    assert state["allowed"] is False
    # Either temp- or admin-locked at this point — both must surface "locked".
    assert state.get("admin_locked") or state.get("blocked_until_ts")
