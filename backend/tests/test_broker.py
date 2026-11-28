"""Orchestration tests for the JIT broker state machine (app.broker.broker).

The store (Neo4j) and policy decision point are replaced with in-memory fakes so
these tests exercise pure orchestration: decision routing, audit emission, the
approve/deny/revoke guards, and the expiry sweep — no database required.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.broker import broker
from app.broker.models import (
    AccessRequest,
    Decision,
    PolicyDecision,
    RequestStatus,
)


class FakeStore:
    """Minimal in-memory stand-in for app.broker.store."""

    def __init__(self):
        self.requests: dict[str, AccessRequest] = {}
        self.audits: list[tuple] = []
        self._seq = 0

    def create_request(self, requester, group, justification, ttl, decision, status):
        self._seq += 1
        rid = f"req-{self._seq}"
        req = AccessRequest(
            id=rid, requester=requester, group=group, justification=justification,
            requested_ttl_minutes=ttl, status=status, decision=decision.decision,
            decision_reasons=decision.reasons,
            requester_risk_band=decision.requester_risk_band,
            requester_risk_score=decision.requester_risk_score,
            target_privileged=decision.target_privileged,
            created_at=datetime.now(timezone.utc),
        )
        self.requests[rid] = req
        return req

    def add_audit(self, rid, action, actor, detail):
        self.audits.append((rid, action, actor, detail))

    def get_request(self, rid):
        return self.requests.get(rid)

    def activate_grant(self, rid, requester, group, ttl, approver):
        req = self.requests[rid].model_copy(update={
            "status": RequestStatus.active, "approver": approver,
            "granted_at": datetime.now(timezone.utc),
            "expires_at": datetime.now(timezone.utc) + timedelta(minutes=ttl),
        })
        self.requests[rid] = req
        return req

    def close_request(self, rid, status, approver=None):
        cur = self.requests[rid]
        req = cur.model_copy(update={
            "status": status, "approver": approver or cur.approver,
            "closed_at": datetime.now(timezone.utc),
        })
        self.requests[rid] = req
        return req

    def expire_due_grants(self):
        now = datetime.now(timezone.utc)
        expired = []
        for rid, req in list(self.requests.items()):
            if req.status == RequestStatus.active and req.expires_at and req.expires_at <= now:
                self.requests[rid] = req.model_copy(update={"status": RequestStatus.expired})
                expired.append(rid)
        return expired

    def actions_for(self, rid):
        return [a[1] for a in self.audits if a[0] == rid]


@pytest.fixture
def fake(monkeypatch):
    store = FakeStore()
    for name in ("create_request", "add_audit", "get_request", "activate_grant",
                 "close_request", "expire_due_grants"):
        monkeypatch.setattr(f"app.broker.broker.store.{name}", getattr(store, name))
    # Every group looks managed+privileged unless a test overrides _group_meta.
    monkeypatch.setattr("app.broker.broker._group_meta",
                        lambda g: {"name": g, "privileged": True})
    return store


def _decision(kind: Decision, ttl=60, priv=True, band="LOW", score=0):
    return PolicyDecision(
        decision=kind, reasons=[f"{kind.value} reason"], allowed_ttl_minutes=ttl,
        requester_risk_band=band, requester_risk_score=score, target_privileged=priv,
    )


def _patch_decision(monkeypatch, decision):
    monkeypatch.setattr("app.broker.broker.policy.evaluate",
                        lambda *a, **k: decision)


# --- submit_request routing ---------------------------------------------------
def test_submit_deny_marks_denied_and_audits(fake, monkeypatch):
    _patch_decision(monkeypatch, _decision(Decision.deny))
    req = broker.submit_request("a", "Domain Admins", "why", 60)
    assert req.status == RequestStatus.denied
    actions = fake.actions_for(req.id)
    assert "requested" in actions and "decided" in actions and "denied" in actions
    assert "granted" not in actions


def test_submit_auto_approve_activates_grant(fake, monkeypatch):
    _patch_decision(monkeypatch, _decision(Decision.auto_approve, ttl=30, priv=False))
    req = broker.submit_request("a", "Helpdesk", "why", 30)
    assert req.status == RequestStatus.active
    assert req.expires_at is not None
    assert "granted" in fake.actions_for(req.id)


def test_submit_needs_approval_stays_pending(fake, monkeypatch):
    _patch_decision(monkeypatch, _decision(Decision.needs_approval))
    req = broker.submit_request("a", "Domain Admins", "why", 60)
    assert req.status == RequestStatus.pending
    actions = fake.actions_for(req.id)
    assert "granted" not in actions
    assert "approved" not in actions


def test_submit_unknown_group_raises(fake, monkeypatch):
    monkeypatch.setattr("app.broker.broker._group_meta", lambda g: None)
    with pytest.raises(broker.BrokerError):
        broker.submit_request("a", "Nope", "why", 60)


def test_submit_unmanaged_group_raises(fake, monkeypatch, broker_settings):
    # Non-privileged group with default managed set (privileged-only) -> not requestable.
    monkeypatch.setattr("app.broker.broker._group_meta",
                        lambda g: {"name": g, "privileged": False})
    monkeypatch.setattr(broker_settings, "broker_managed_groups", "")
    with pytest.raises(broker.BrokerError):
        broker.submit_request("a", "All-Staff", "why", 60)


# --- decide_request -----------------------------------------------------------
def test_approve_pending_activates(fake, monkeypatch, broker_settings):
    _patch_decision(monkeypatch, _decision(Decision.needs_approval, priv=True))
    req = broker.submit_request("a", "Domain Admins", "why", 120)
    approved = broker.decide_request(req.id, "boss", True, "ok")
    assert approved.status == RequestStatus.active
    assert approved.approver == "boss"
    actions = fake.actions_for(req.id)
    assert "approved" in actions and "granted" in actions


def test_approve_caps_ttl_for_tier0(fake, monkeypatch, broker_settings):
    monkeypatch.setattr(broker_settings, "broker_tier0_max_ttl_minutes", 60)
    _patch_decision(monkeypatch, _decision(Decision.needs_approval, priv=True))
    req = broker.submit_request("a", "Domain Admins", "why", 240)
    approved = broker.decide_request(req.id, "boss", True)
    # Grant window should be ~60 min, not the requested 240.
    delta = (approved.expires_at - approved.granted_at).total_seconds() / 60
    assert round(delta) == 60


def test_deny_pending_closes_denied(fake, monkeypatch):
    _patch_decision(monkeypatch, _decision(Decision.needs_approval))
    req = broker.submit_request("a", "Domain Admins", "why", 60)
    denied = broker.decide_request(req.id, "boss", False, "nope")
    assert denied.status == RequestStatus.denied
    assert "denied" in fake.actions_for(req.id)


def test_decide_non_pending_raises(fake, monkeypatch):
    _patch_decision(monkeypatch, _decision(Decision.auto_approve, priv=False))
    req = broker.submit_request("a", "Helpdesk", "why", 30)  # active
    with pytest.raises(broker.BrokerError):
        broker.decide_request(req.id, "boss", True)


def test_decide_unknown_request_raises(fake):
    with pytest.raises(broker.BrokerError):
        broker.decide_request("req-does-not-exist", "boss", True)


# --- revoke -------------------------------------------------------------------
def test_revoke_active_grant(fake, monkeypatch):
    _patch_decision(monkeypatch, _decision(Decision.auto_approve, priv=False))
    req = broker.submit_request("a", "Helpdesk", "why", 30)
    revoked = broker.revoke_request(req.id, "boss", "cleanup")
    assert revoked.status == RequestStatus.revoked
    assert "revoked" in fake.actions_for(req.id)


def test_revoke_non_active_raises(fake, monkeypatch):
    _patch_decision(monkeypatch, _decision(Decision.needs_approval))
    req = broker.submit_request("a", "Domain Admins", "why", 60)  # pending
    with pytest.raises(broker.BrokerError):
        broker.revoke_request(req.id, "boss")


def test_revoke_unknown_request_raises(fake):
    with pytest.raises(broker.BrokerError):
        broker.revoke_request("req-does-not-exist", "boss")


# --- expiry sweep -------------------------------------------------------------
def test_expiry_sweep_expires_due_and_audits(fake, monkeypatch):
    _patch_decision(monkeypatch, _decision(Decision.auto_approve, ttl=30, priv=False))
    req = broker.submit_request("a", "Helpdesk", "why", 30)
    # Force the grant into the past.
    fake.requests[req.id] = fake.requests[req.id].model_copy(
        update={"expires_at": datetime.now(timezone.utc) - timedelta(minutes=1)}
    )
    expired = broker.run_expiry_sweep()
    assert req.id in expired
    assert fake.get_request(req.id).status == RequestStatus.expired
    assert "expired" in fake.actions_for(req.id)


def test_expiry_sweep_noop_when_nothing_due(fake):
    assert broker.run_expiry_sweep() == []


# --- catalog + group metadata (run_query mocked) ------------------------------
_GROUP_ROWS = [
    {"name": "Domain Admins", "privileged": True, "description": "T0", "member_count": 2},
    {"name": "PHI-Admins", "privileged": True, "description": None, "member_count": 1},
    {"name": "All-Staff", "privileged": False, "description": None, "member_count": 50},
]


def test_build_catalog_default_includes_only_privileged(monkeypatch, broker_settings):
    monkeypatch.setattr(broker_settings, "broker_managed_groups", "")
    monkeypatch.setattr("app.broker.broker.run_query", lambda *a, **k: list(_GROUP_ROWS))
    names = {c.group for c in broker.build_catalog()}
    assert names == {"Domain Admins", "PHI-Admins"}


def test_build_catalog_respects_managed_set(monkeypatch, broker_settings):
    # An explicit managed set can include a non-privileged group.
    monkeypatch.setattr(broker_settings, "broker_managed_groups", "All-Staff")
    monkeypatch.setattr("app.broker.broker.run_query", lambda *a, **k: list(_GROUP_ROWS))
    cat = {c.group: c for c in broker.build_catalog()}
    assert set(cat) == {"All-Staff"}
    assert cat["All-Staff"].tier == "standard"


def test_catalog_ttl_reflects_tier(monkeypatch, broker_settings):
    monkeypatch.setattr(broker_settings, "broker_managed_groups", "")
    monkeypatch.setattr(broker_settings, "broker_tier0_max_ttl_minutes", 45)
    monkeypatch.setattr("app.broker.broker.run_query", lambda *a, **k: list(_GROUP_ROWS))
    cat = {c.group: c for c in broker.build_catalog()}
    assert cat["Domain Admins"].max_ttl_minutes == 45


def test_group_meta_none_when_absent(monkeypatch):
    monkeypatch.setattr("app.broker.broker.run_query", lambda *a, **k: [])
    assert broker._group_meta("Nope") is None


def test_group_meta_returns_row(monkeypatch):
    monkeypatch.setattr("app.broker.broker.run_query", lambda *a, **k: [_GROUP_ROWS[0]])
    assert broker._group_meta("Domain Admins")["privileged"] is True
