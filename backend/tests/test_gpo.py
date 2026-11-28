"""Unit tests for GPO gPLink parsing."""

from __future__ import annotations

from app.collectors import ad_gpo


def test_parse_gplink_single_enforced():
    raw = (
        "[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},"
        "cn=policies,cn=system,DC=corp,DC=local;2]"
    )
    links = ad_gpo.parse_gplink(raw)
    assert len(links) == 1
    assert links[0]["enforced"] is True
    assert links[0]["disabled"] is False
    assert links[0]["gpo_guid"] == "31b2f340-016d-11d2-945f-00c04fb984f9"


def test_parse_gplink_multiple_with_disabled():
    raw = (
        "[LDAP://cn={AAAA},cn=policies,cn=system,DC=corp,DC=local;0]"
        "[LDAP://cn={BBBB},cn=policies,cn=system,DC=corp,DC=local;1]"
    )
    links = ad_gpo.parse_gplink(raw)
    assert len(links) == 2
    assert links[0]["disabled"] is False
    assert links[1]["disabled"] is True


def test_dn_under_container():
    obj = "CN=trader1,OU=Finance,OU=Corp,DC=corp,DC=local"
    ou = "OU=Finance,OU=Corp,DC=corp,DC=local"
    assert ad_gpo.dn_under_container(obj, ou) is True
    assert ad_gpo.dn_under_container(obj, "OU=Clinical,DC=corp,DC=local") is False
