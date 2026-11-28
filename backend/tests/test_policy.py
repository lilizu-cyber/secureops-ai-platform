"""Unit tests for the JIT broker policy engine (app.broker.policy).

The policy engine is the deny-by-default decision point. These tests pin its
settings and the requester context, then assert the decision, TTL caps, and
reason strings for each rule and their precedence.
"""

from __future__ import annotations

import pytest

from app.broker import policy
from app.broker.models import Decision
from tests.conftest import make_user


# --- Rule 1: break-glass (RULE-01) -------------------------------------------
def test_break_glass_is_always_denied(broker_settings, patch_requester):
    # Even a perfectly healthy user is denied if the account is break-glass.
    patch_requester(make_user(sAMAccountName="break-glass-01"), band="LOW")
    d = policy.evaluate("break-glass-01", "Domain Admins", 30, target_privileged=True)
    assert d.decision == Decision.deny
    assert any("RULE-01" in r for r in d.reasons)
    assert d.allowed_ttl_minutes == 0


def test_break_glass_short_circuits_before_graph_lookup(broker_settings, monkeypatch):
    # Break-glass is checked before fetch_user_context, so a missing user is irrelevant.
    def _boom(_):
        raise AssertionError("fetch_user_context must not be called for break-glass")

    monkeypatch.setattr("app.broker.policy.fetch_user_context", _boom)
    d = policy.evaluate("break-glass-02", "PHI-Admins", 60, target_privileged=True)
    assert d.decision == Decision.deny


# --- Rule 2: change freeze ----------------------------------------------------
def test_change_freeze_denies_everything(broker_settings, patch_requester, monkeypatch):
    monkeypatch.setattr(broker_settings, "broker_change_freeze", True)
    patch_requester(make_user(), band="LOW")
    d = policy.evaluate("a-admin", "Helpdesk", 30, target_privileged=False)
    assert d.decision == Decision.deny
    assert any("freeze" in r.lower() for r in d.reasons)


# --- Requester existence ------------------------------------------------------
def test_unknown_requester_denied(broker_settings, patch_requester):
    patch_requester(None)
    d = policy.evaluate("ghost", "Helpdesk", 30, target_privileged=False)
    assert d.decision == Decision.deny
    assert any("not found" in r.lower() for r in d.reasons)


# --- Rule 3: disabled account -------------------------------------------------
def test_disabled_account_denied(broker_settings, patch_requester):
    patch_requester(make_user(enabled=False), band="LOW")
    d = policy.evaluate("a-admin", "Helpdesk", 30, target_privileged=False)
    assert d.decision == Decision.deny
    assert any("disabled" in r.lower() for r in d.reasons)


# --- Rule 4: MFA --------------------------------------------------------------
def test_no_mfa_denied_when_required(broker_settings, patch_requester):
    patch_requester(make_user(mfa_registered=False), band="LOW")
    d = policy.evaluate("a-admin", "Helpdesk", 30, target_privileged=False)
    assert d.decision == Decision.deny
    assert any("mfa" in r.lower() for r in d.reasons)


def test_no_mfa_allowed_when_not_required(broker_settings, patch_requester, monkeypatch):
    monkeypatch.setattr(broker_settings, "broker_require_mfa", False)
    patch_requester(make_user(mfa_registered=False), band="LOW")
    d = policy.evaluate("a-admin", "Helpdesk", 30, target_privileged=False)
    assert d.decision == Decision.auto_approve


def test_unknown_mfa_warns_but_allows(broker_settings, patch_requester):
    patch_requester(make_user(mfa_registered=None), band="LOW")
    d = policy.evaluate("a-admin", "Helpdesk", 30, target_privileged=False)
    assert d.decision == Decision.auto_approve
    assert any("mfa status unknown" in r.lower() for r in d.reasons)


# --- TTL caps -----------------------------------------------------------------
def test_tier0_ttl_capped(broker_settings, patch_requester):
    patch_requester(make_user(), band="LOW")
    d = policy.evaluate("a-admin", "Domain Admins", 600, target_privileged=True)
    assert d.allowed_ttl_minutes == 60  # tier0 cap
    assert any("capped" in r.lower() for r in d.reasons)


def test_standard_ttl_capped(broker_settings, patch_requester):
    patch_requester(make_user(), band="LOW")
    d = policy.evaluate("a-admin", "Helpdesk", 999, target_privileged=False)
    assert d.allowed_ttl_minutes == 480  # standard cap


def test_ttl_under_cap_is_unchanged(broker_settings, patch_requester):
    patch_requester(make_user(), band="LOW")
    d = policy.evaluate("a-admin", "Helpdesk", 45, target_privileged=False)
    assert d.allowed_ttl_minutes == 45
    assert not any("capped" in r.lower() for r in d.reasons)


# --- Approval routing ---------------------------------------------------------
def test_low_risk_non_tier0_auto_approves(broker_settings, patch_requester):
    patch_requester(make_user(), band="LOW", score=5)
    d = policy.evaluate("a-admin", "Helpdesk", 30, target_privileged=False)
    assert d.decision == Decision.auto_approve


def test_tier0_always_needs_approval(broker_settings, patch_requester):
    # Even a LOW-risk requester needs a human for a Tier 0 target.
    patch_requester(make_user(), band="LOW", score=0)
    d = policy.evaluate("a-admin", "Domain Admins", 30, target_privileged=True)
    assert d.decision == Decision.needs_approval
    assert any("tier 0" in r.lower() for r in d.reasons)


def test_high_risk_non_tier0_needs_approval(broker_settings, patch_requester):
    patch_requester(make_user(), band="HIGH", score=70)
    d = policy.evaluate("a-admin", "Helpdesk", 30, target_privileged=False)
    assert d.decision == Decision.needs_approval
    assert any("exceeds auto-approve" in r.lower() for r in d.reasons)


def test_band_equal_to_ceiling_auto_approves(broker_settings, patch_requester):
    # MEDIUM == ceiling MEDIUM -> at-or-below -> auto approve.
    patch_requester(make_user(), band="MEDIUM", score=40)
    d = policy.evaluate("a-admin", "Helpdesk", 30, target_privileged=False)
    assert d.decision == Decision.auto_approve


@pytest.mark.parametrize(
    "ceiling,band,expected",
    [
        ("LOW", "LOW", Decision.auto_approve),
        ("LOW", "MEDIUM", Decision.needs_approval),
        ("HIGH", "HIGH", Decision.auto_approve),
        ("HIGH", "CRITICAL", Decision.needs_approval),
        ("CRITICAL", "CRITICAL", Decision.auto_approve),
    ],
)
def test_ceiling_matrix(broker_settings, patch_requester, monkeypatch, ceiling, band, expected):
    monkeypatch.setattr(broker_settings, "broker_auto_approve_max_band", ceiling)
    patch_requester(make_user(), band=band, score=50)
    d = policy.evaluate("a-admin", "Helpdesk", 30, target_privileged=False)
    assert d.decision == expected


# --- Precedence ---------------------------------------------------------------
def test_deny_reasons_accumulate(broker_settings, patch_requester, monkeypatch):
    # Freeze + disabled + no MFA all fire; result is deny with multiple reasons.
    monkeypatch.setattr(broker_settings, "broker_change_freeze", True)
    patch_requester(make_user(enabled=False, mfa_registered=False), band="LOW")
    d = policy.evaluate("a-admin", "Helpdesk", 30, target_privileged=False)
    assert d.decision == Decision.deny
    assert d.allowed_ttl_minutes == 0
    assert len(d.reasons) >= 2


def test_decision_carries_risk_band_and_score(broker_settings, patch_requester):
    patch_requester(make_user(), band="MEDIUM", score=42)
    d = policy.evaluate("a-admin", "Helpdesk", 30, target_privileged=False)
    assert d.requester_risk_band == "MEDIUM"
    assert d.requester_risk_score == 42
    assert d.target_privileged is False
