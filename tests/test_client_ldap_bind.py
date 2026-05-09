from __future__ import annotations

import importlib
import sys
from types import SimpleNamespace


def _reload_client_ldap(client_app_path):
    for mod in list(sys.modules):
        if mod == "app" or mod.startswith("app."):
            del sys.modules[mod]
    return importlib.import_module("app.ldap_client")


def test_bind_user_looks_up_real_dn_before_binding(client_app_path, monkeypatch):
    ldap_client = _reload_client_ldap(client_app_path)

    class FakeEntry:
        entry_dn = "cn=Aasha Koirala,ou=Management,dc=local"
        displayName = None
        givenName = "Aasha"
        sn = "Koirala"
        cn = "Aasha Koirala"
        mail = "aasha.koirala@local"
        ou = "Management"
        department = None
        title = "Chief Executive Officer"
        employeeType = None
        o = None

    bind_users: list[str | None] = []

    class FakeConnection:
        def __init__(self, server, user=None, password=None, authentication=None, auto_bind=False):
            self.user = user
            self.password = password
            self.entries = []

        def bind(self):
            bind_users.append(self.user)
            return True

        def search(self, search_base, search_filter, attributes):
            self.entries = [FakeEntry()]
            return True

        def unbind(self):
            return True

    monkeypatch.setattr(ldap_client, "Server", lambda *args, **kwargs: SimpleNamespace())
    monkeypatch.setattr(ldap_client, "Connection", FakeConnection)

    ok, user_dn, display_name, attrs, err = ldap_client.bind_user_sync("aasha.koirala", "Pass@123")

    assert ok is True
    assert err == ""
    assert user_dn == "cn=Aasha Koirala,ou=Management,dc=local"
    assert display_name == "Aasha Koirala"
    assert attrs["mail"] == "aasha.koirala@local"
    assert bind_users[0] is None
    assert bind_users[1] == "cn=Aasha Koirala,ou=Management,dc=local"


def test_bind_user_falls_back_to_proxy_profile_when_anonymous_bind_denied(
    client_app_path, monkeypatch
):
    ldap_client = _reload_client_ldap(client_app_path)
    import app.proxy_admin as proxy_admin

    monkeypatch.setattr(
        proxy_admin,
        "get_user_ldap_profile_sync",
        lambda username: (
            True,
            {
                "dn": "cn=Aasha Koirala,ou=Management,dc=local",
                "display_name": "Aasha Koirala",
                "department": "Management",
                "ou": "Management",
                "title": "Chief Executive Officer",
                "mail": "aasha.koirala@local",
            },
            "",
        ),
    )

    bind_users: list[str | None] = []

    class FakeConnection:
        def __init__(self, server, user=None, password=None, authentication=None, auto_bind=False):
            self.user = user
            self.password = password
            self.entries = []

        def bind(self):
            bind_users.append(self.user)
            return self.user is not None

        def search(self, search_base, search_filter, attributes):
            raise AssertionError("search() should not be called when anonymous binds are denied")

        def unbind(self):
            return True

    monkeypatch.setattr(ldap_client, "Server", lambda *args, **kwargs: SimpleNamespace())
    monkeypatch.setattr(ldap_client, "Connection", FakeConnection)

    ok, user_dn, display_name, attrs, err = ldap_client.bind_user_sync("aasha.koirala", "Pass@123")

    assert ok is True
    assert err == ""
    assert user_dn == "cn=Aasha Koirala,ou=Management,dc=local"
    assert display_name == "Aasha Koirala"
    assert attrs["mail"] == "aasha.koirala@local"
    assert bind_users == [None, "cn=Aasha Koirala,ou=Management,dc=local"]


def test_bind_user_reports_proxy_lockout_reason(client_app_path, monkeypatch):
    ldap_client = _reload_client_ldap(client_app_path)
    import app.proxy_admin as proxy_admin

    monkeypatch.setattr(
        proxy_admin,
        "get_user_ldap_profile_sync",
        lambda username: (
            True,
            {
                "dn": "cn=Aasha Koirala,ou=Management,dc=local",
                "display_name": "Aasha Koirala",
                "disabled": False,
                "lockout": {"allowed": False, "reason": "Account locked. Contact admin to unlock."},
            },
            "",
        ),
    )

    class FakeConnection:
        def __init__(self, server, user=None, password=None, authentication=None, auto_bind=False):
            self.user = user
            self.password = password
            self.entries = []

        def bind(self):
            # Anonymous bind denied -> forces proxy-admin profile path.
            return self.user is not None

        def search(self, search_base, search_filter, attributes):
            raise AssertionError("search() should not be called when anonymous binds are denied")

        def unbind(self):
            return True

    monkeypatch.setattr(ldap_client, "Server", lambda *args, **kwargs: SimpleNamespace())
    monkeypatch.setattr(ldap_client, "Connection", FakeConnection)

    ok, user_dn, display_name, attrs, err = ldap_client.bind_user_sync("aasha.koirala", "Pass@123")

    assert ok is False
    assert user_dn is None
    assert display_name is None
    assert attrs == {}
    assert "Account locked" in err
