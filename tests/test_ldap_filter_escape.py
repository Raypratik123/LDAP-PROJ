"""Tests for the LDAP filter escape helper.

These guard against LDAP-injection in user-supplied search filter values.
"""

from __future__ import annotations

import importlib
import sys

import pytest


@pytest.fixture
def escape_filter(proxy_app_path):
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]
    backend = importlib.import_module("app.modules.ldap_backend")
    return backend._escape_filter


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("alice", "alice"),
        ("a*b", "a\\2ab"),
        ("(uid=*)", "\\28uid=\\2a\\29"),
        ("user(", "user\\28"),
        (r"back\slash", r"back\5cslash"),
        ("nul\x00byte", "nul\\00byte"),
        ("normal.user", "normal.user"),
    ],
)
def test_escape_filter_handles_special_chars(escape_filter, raw, expected):
    assert escape_filter(raw) == expected


def test_filter_escape_neutralises_injection(escape_filter):
    # An attacker tries to broaden the search filter. After escaping the
    # whole string must round-trip as a literal value with no metacharacters.
    payload = "*)(uid=*"
    escaped = escape_filter(payload)
    assert "(" not in escaped
    assert ")" not in escaped
    assert "*" not in escaped
