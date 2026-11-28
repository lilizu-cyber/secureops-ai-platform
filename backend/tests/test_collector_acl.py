"""Collector-level ACL edge derivation (app.collectors.ad_ldap.normalize_entries).

Uses the offline demo's synthetic raw entries — the same fixtures the end-to-end
demo loads — to assert that nTSecurityDescriptor blobs become the expected attack
edges, including the DCSync derivation (GetChanges + GetChangesAll -> DCSync).
"""

from __future__ import annotations

from app.collectors.ad_ldap import normalize_entries
from app.collectors.offline_demo import PRIVILEGED, build_raw_entries


def _edges():
    raw_users, raw_groups, raw_computers = build_raw_entries()
    snap = normalize_entries(
        raw_users, raw_groups, raw_computers,
        privileged_names=PRIVILEGED, base_dn="DC=corp,DC=local",
    )
    # Resolve DN -> sAMAccountName for readable assertions.
    key = {}
    for obj in (*snap.users, *snap.groups, *snap.computers):
        key[obj["dn"]] = obj["sAMAccountName"]
    return {
        (key.get(e["source_dn"]), e["right"], key.get(e["target_dn"]))
        for e in snap.acl_edges
    }


def test_force_change_password_edge_present():
    assert ("Helpdesk", "ForceChangePassword", "a-jvance") in _edges()


def test_write_dacl_cross_silo_edge_present():
    assert ("t-trader", "WriteDacl", "PHI-Admins") in _edges()


def test_dcsync_is_derived_from_both_replication_rights():
    edges = _edges()
    assert ("Helpdesk", "DCSync", "DC01$") in edges
    # The raw replication rights must NOT leak as standalone edges.
    rights = {right for _, right, _ in edges}
    assert "GetChanges" not in rights
    assert "GetChangesAll" not in rights


def test_no_self_referential_edges():
    raw_users, raw_groups, raw_computers = build_raw_entries()
    snap = normalize_entries(
        raw_users, raw_groups, raw_computers,
        privileged_names=PRIVILEGED, base_dn="DC=corp,DC=local",
    )
    assert all(e["source_dn"] != e["target_dn"] for e in snap.acl_edges)
