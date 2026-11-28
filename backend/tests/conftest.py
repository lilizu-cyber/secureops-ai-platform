"""Shared fixtures for the broker policy tests.

The policy engine reads two external things: broker settings and the requester's
graph/rubric context. These fixtures pin both to known values with monkeypatch so
tests are deterministic and need no Neo4j.
"""

from __future__ import annotations

import pytest


@pytest.fixture
def broker_settings(monkeypatch):
    """Reset all BROKER_* settings to a known baseline for each test."""
    from app.config import settings

    monkeypatch.setattr(settings, "broker_break_glass_accounts",
                        "break-glass-01,break-glass-02")
    monkeypatch.setattr(settings, "broker_change_freeze", False)
    monkeypatch.setattr(settings, "broker_require_mfa", True)
    monkeypatch.setattr(settings, "broker_max_ttl_minutes", 480)
    monkeypatch.setattr(settings, "broker_tier0_max_ttl_minutes", 60)
    monkeypatch.setattr(settings, "broker_auto_approve_max_band", "MEDIUM")
    return settings


@pytest.fixture
def patch_requester(monkeypatch):
    """Return a helper that stubs fetch_user_context + score_identity in policy.

    Usage:  patch_requester(user_dict_or_None, band="LOW", score=10)
    """

    def _apply(user: dict | None, band: str = "LOW", score: int = 0):
        monkeypatch.setattr("app.broker.policy.fetch_user_context", lambda r: user)
        monkeypatch.setattr(
            "app.broker.policy.score_identity",
            lambda u: {
                "rubric_risk_band": band,
                "rubric_risk_score": score,
                "risk_factors": [],
            },
        )

    return _apply


def make_user(**overrides) -> dict:
    """A minimal requester context in the shape fetch_user_context returns."""
    user = {
        "sAMAccountName": "a-admin",
        "enabled": True,
        "mfa_registered": True,
        "is_service": False,
        "effective_groups": [],
        "effective_privileged_groups": [],
        "direct_groups": [],
    }
    user.update(overrides)
    return user
