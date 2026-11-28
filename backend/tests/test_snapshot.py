"""Unit tests for snapshot drift logic (no Neo4j required)."""

from __future__ import annotations

from app.models import SnapshotMembership
from app.services.snapshot import compare_memberships, membership_key


def test_compare_memberships_added_and_removed():
    previous = [
        SnapshotMembership(user="a", group="G1", privileged=False),
        SnapshotMembership(user="b", group="G2", privileged=True),
    ]
    current = [
        SnapshotMembership(user="a", group="G1", privileged=False),
        SnapshotMembership(user="c", group="G3", privileged=True),
    ]
    added, removed = compare_memberships(previous, current)
    assert len(added) == 1
    assert added[0].user == "c"
    assert len(removed) == 1
    assert removed[0].user == "b"


def test_membership_key_stable():
    m = SnapshotMembership(user="t-trader", group="PHI-Admins", privileged=True)
    assert membership_key(m) == ("t-trader", "PHI-Admins")
