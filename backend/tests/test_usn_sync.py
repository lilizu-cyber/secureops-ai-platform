"""Unit tests for USN delta filter helpers."""

from __future__ import annotations

from app.collectors.usn_sync import delta_filter


def test_delta_filter_wraps_base_filter():
    result = delta_filter("(objectClass=user)", 12345)
    assert result == "(&(objectClass=user)(uSNChanged>=12345))"


def test_delta_filter_strips_outer_parens():
    result = delta_filter("(&(objectCategory=person)(objectClass=user))", 99)
    assert "uSNChanged>=99" in result
    assert result.startswith("(&")
