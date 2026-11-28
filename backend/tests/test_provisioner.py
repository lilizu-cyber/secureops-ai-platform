"""Tests for the broker write-back provisioner (app.broker.provisioner).

Simulate mode must never touch the network or DB. LDAP mode is exercised with a
fake ldap3 Connection and a stubbed DN resolver, so no directory is required.
"""

from __future__ import annotations

import pytest

from app.broker import provisioner


@pytest.fixture
def simulate_mode(monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "broker_writeback_mode", "simulate")
    return settings


@pytest.fixture
def ldap_mode(monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "broker_writeback_mode", "ldap")
    monkeypatch.setattr(settings, "ad_server", "dc01.corp.local")
    monkeypatch.setattr(settings, "ad_bind_dn", "CORP\\svc-writer")
    monkeypatch.setattr(settings, "ad_bind_password", "secret")
    monkeypatch.setattr(settings, "ad_use_ssl", True)
    monkeypatch.setattr(settings, "broker_writeback_use_ttl", False)
    return settings


class FakeConnection:
    def __init__(self, ok=True, result=None):
        self._ok = ok
        self.result = result or {"result": 0, "description": "success"}
        self.modifies: list[tuple] = []
        self.unbound = False

    def modify(self, dn, changes):
        self.modifies.append((dn, changes))
        return self._ok

    def unbind(self):
        self.unbound = True


def _patch_ldap(monkeypatch, conn):
    import ldap3
    monkeypatch.setattr(ldap3, "Server", lambda *a, **k: object())
    monkeypatch.setattr(ldap3, "Connection", lambda *a, **k: conn)


def _patch_dns(monkeypatch, group_dn="CN=Domain Admins,DC=corp,DC=local",
               user_dn="CN=a-admin,DC=corp,DC=local"):
    def fake_run_query(query, params=None):
        if "Group" in query:
            return [{"dn": group_dn}] if group_dn else []
        return [{"dn": user_dn}] if user_dn else []
    monkeypatch.setattr("app.broker.provisioner.run_query", fake_run_query)


# --- simulate mode ------------------------------------------------------------
def test_simulate_grant_is_noop(simulate_mode):
    res = provisioner.grant("a-admin", "Domain Admins", 60)
    assert res.ok and res.mode == "simulate" and res.attempted is False


def test_simulate_revoke_is_noop(simulate_mode):
    res = provisioner.revoke("a-admin", "Domain Admins")
    assert res.ok and res.mode == "simulate" and res.attempted is False


# --- ldap mode: guard rails ---------------------------------------------------
def test_ldap_grant_skips_when_not_configured(monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "broker_writeback_mode", "ldap")
    monkeypatch.setattr(settings, "ad_server", "")
    monkeypatch.setattr(settings, "ad_bind_dn", "")
    res = provisioner.grant("a-admin", "Domain Admins", 60)
    assert res.ok is False and res.attempted is False
    assert "not configured" in res.detail


def test_ldap_grant_skips_when_dn_unresolved(ldap_mode, monkeypatch):
    _patch_dns(monkeypatch, group_dn=None)
    res = provisioner.grant("a-admin", "Domain Admins", 60)
    assert res.ok is False and res.attempted is False
    assert "resolve DNs" in res.detail


# --- ldap mode: real modify ---------------------------------------------------
def test_ldap_grant_adds_member(ldap_mode, monkeypatch):
    import ldap3
    _patch_dns(monkeypatch)
    conn = FakeConnection(ok=True)
    _patch_ldap(monkeypatch, conn)

    res = provisioner.grant("a-admin", "Domain Admins", 60)
    assert res.ok and res.mode == "ldap" and res.attempted
    dn, changes = conn.modifies[0]
    assert dn == "CN=Domain Admins,DC=corp,DC=local"
    op, values = changes["member"][0]
    assert op == ldap3.MODIFY_ADD
    assert values == ["CN=a-admin,DC=corp,DC=local"]
    assert conn.unbound


def test_ldap_grant_uses_expiring_link_when_enabled(ldap_mode, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "broker_writeback_use_ttl", True)
    _patch_dns(monkeypatch)
    conn = FakeConnection(ok=True)
    _patch_ldap(monkeypatch, conn)

    res = provisioner.grant("a-admin", "Domain Admins", 30)
    assert res.ok
    _, changes = conn.modifies[0]
    _, values = changes["member"][0]
    # <TTL=seconds>,<DN>  — 30 min -> 1800 s
    assert values == ["<TTL=1800>,CN=a-admin,DC=corp,DC=local"]


def test_ldap_revoke_removes_member(ldap_mode, monkeypatch):
    import ldap3
    _patch_dns(monkeypatch)
    conn = FakeConnection(ok=True)
    _patch_ldap(monkeypatch, conn)

    res = provisioner.revoke("a-admin", "Domain Admins")
    assert res.ok and res.attempted
    _, changes = conn.modifies[0]
    op, _ = changes["member"][0]
    assert op == ldap3.MODIFY_DELETE


def test_ldap_grant_already_member_is_idempotent(ldap_mode, monkeypatch):
    _patch_dns(monkeypatch)
    # result code 68 = entryAlreadyExists -> treated as success no-op.
    conn = FakeConnection(ok=False, result={"result": 68, "description": "exists"})
    _patch_ldap(monkeypatch, conn)

    res = provisioner.grant("a-admin", "Domain Admins", 60)
    assert res.ok and "no-op" in res.detail


def test_ldap_revoke_not_member_is_idempotent(ldap_mode, monkeypatch):
    _patch_dns(monkeypatch)
    # result code 53 = unwillingToPerform (not a member) -> success no-op.
    conn = FakeConnection(ok=False, result={"result": 53, "description": "not member"})
    _patch_ldap(monkeypatch, conn)

    res = provisioner.revoke("a-admin", "Domain Admins")
    assert res.ok and "no-op" in res.detail


def test_ldap_grant_reports_failure(ldap_mode, monkeypatch):
    _patch_dns(monkeypatch)
    conn = FakeConnection(ok=False, result={"result": 50, "description": "insufficient access"})
    _patch_ldap(monkeypatch, conn)

    res = provisioner.grant("a-admin", "Domain Admins", 60)
    assert res.ok is False and res.attempted
    assert "insufficient access" in res.detail
