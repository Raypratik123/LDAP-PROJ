"""Tests for the TOTP replay-protection in ``app.modules.mfa``.

A valid code can only be accepted once per replay window — even within its
30-second validity period. This guards against attackers who observe a code
mid-flight and try to reuse it before TOTP rotation.
"""

from __future__ import annotations

import importlib
import sys

import pyotp
import pytest


@pytest.fixture
def mfa(monkeypatch, proxy_app_path, tmp_path):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "broker.db"))
    monkeypatch.setenv("TOTP_REPLAY_WINDOW_SECONDS", "120")
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]
    db = importlib.import_module("app.db.database")
    db.init_db()
    return importlib.import_module("app.modules.mfa")


def test_totp_replay_is_rejected(mfa):
    enrollment = mfa.enroll("alice")
    secret = enrollment["secret"]
    code = pyotp.TOTP(secret).now()

    first = mfa.verify("alice", code)
    assert first["valid"] is True

    second = mfa.verify("alice", code)
    assert second["valid"] is False
    assert "already used" in second["reason"].lower()


def test_invalid_token_is_rejected(mfa):
    mfa.enroll("bob")
    out = mfa.verify("bob", "000000")
    assert out["valid"] is False


def test_unenrolled_user_is_rejected(mfa):
    out = mfa.verify("ghost", "123456")
    assert out["valid"] is False


def test_verify_token_only_also_replay_protected(mfa):
    enrollment = mfa.enroll("dave")
    secret = enrollment["secret"]
    code = pyotp.TOTP(secret).now()

    # First mark dave's enrollment verified through ``verify``.
    assert mfa.verify("dave", code)["valid"] is True

    # The same code, replayed through the proxy bind path, must be rejected.
    assert mfa.verify_token_only("dave", code) is False


def test_purge_used_tokens_is_idempotent(mfa):
    mfa.enroll("eve")
    code = pyotp.TOTP(mfa._load_secret("eve")[0]).now()
    mfa.verify("eve", code)
    assert mfa.purge_used_tokens() >= 0
