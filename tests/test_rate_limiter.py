"""Tests for the persistent per-IP rate limiter."""

from __future__ import annotations

import importlib
import sys

import pytest


@pytest.fixture
def limiter(monkeypatch, proxy_app_path, tmp_path):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "broker.db"))
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]
    db = importlib.import_module("app.db.database")
    db.init_db()
    rl = importlib.import_module("app.modules.rate_limiter")
    monkeypatch.setattr(rl, "_is_trusted_ip", lambda ip: False)
    return rl


def test_allows_under_threshold(limiter):
    ip = "10.0.0.1"
    for _ in range(3):
        ev = limiter.record_attempt(ip, scope="proxy", per_minute=10, per_hour=100)
        assert ev["allowed"] is True


def test_blocks_when_per_minute_threshold_exceeded(limiter):
    ip = "10.0.0.2"
    blocked = False
    for _ in range(8):
        ev = limiter.record_attempt(
            ip, scope="proxy", per_minute=5, per_hour=1000, cooldown_seconds=60
        )
        if not ev["allowed"]:
            blocked = True
            break
    assert blocked is True


def test_unblock_clears_block(limiter):
    ip = "10.0.0.3"
    for _ in range(8):
        limiter.record_attempt(
            ip, scope="proxy", per_minute=2, per_hour=1000, cooldown_seconds=60
        )
    assert limiter.is_blocked(ip, scope="proxy") is True
    assert limiter.unblock_ip(ip, scope="proxy") is True
    assert limiter.is_blocked(ip, scope="proxy") is False


def test_trusted_ip_is_exempt(limiter, monkeypatch):
    monkeypatch.setattr(limiter, "_is_trusted_ip", lambda ip: True)
    ip = "10.0.0.4"
    for _ in range(20):
        ev = limiter.record_attempt(ip, scope="proxy", per_minute=2, per_hour=2)
        assert ev["allowed"] is True
