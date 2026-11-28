"""Tier 1 crown-jewel classification in the collector."""

from __future__ import annotations

from app.collectors.ad_ldap import _infer_computer_tier, _normalize_group


def test_tier1_group_flagged_when_not_privileged():
    g = _normalize_group(
        "CN=Trading-Approvers,DC=corp,DC=local",
        {"sAMAccountName": "Trading-Approvers", "adminCount": 0},
        privileged_names={"Domain Admins"},
        tier1_names={"Trading-Approvers", "SWIFT-Operators"},
    )
    assert g["tier1"] is True
    assert g["privileged"] is False


def test_privileged_group_not_marked_tier1():
    g = _normalize_group(
        "CN=PHI-Admins,DC=corp,DC=local",
        {"sAMAccountName": "PHI-Admins", "adminCount": 1},
        privileged_names={"PHI-Admins"},
        tier1_names={"Trading-Approvers"},
    )
    assert g["privileged"] is True
    assert g["tier1"] is False


def test_infer_computer_tier_dc_vs_swift():
    assert _infer_computer_tier("DC01$", "dc01.corp.local", tier1_patterns={"SWIFT"}) == 0
    assert _infer_computer_tier("SWIFT-GW01$", "swift-gw01.corp.local", tier1_patterns={"SWIFT"}) == 1
    assert _infer_computer_tier("WS01$", "ws01.corp.local", tier1_patterns={"SWIFT"}) is None
