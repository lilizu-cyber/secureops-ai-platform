"""Seed two graph snapshots to demo timeline drift (Wave 2).

Usage (from backend/, Neo4j running):

  python -m app.seed.seed_timeline

Creates:
  snap-1 — baseline offline demo graph
  snap-2 — after adding t-trader -> PHI-Admins (standing privileged drift)
"""

from __future__ import annotations

import sys

from app.collectors import loader
from app.collectors.ad_ldap import normalize_entries
from app.collectors.offline_demo import (
    PRIVILEGED,
    TIER1_GROUPS,
    TIER1_HOST_PATTERNS,
    build_gpo_fixtures,
    build_raw_entries,
)
from app.db.neo4j_client import close_driver, run_query, verify_connectivity
from app.services import snapshot as snapshot_service


def _load_offline_graph() -> None:
    raw_users, raw_groups, raw_computers = build_raw_entries()
    raw_ous, raw_gpos = build_gpo_fixtures()
    snapshot = normalize_entries(
        raw_users, raw_groups, raw_computers,
        privileged_names=PRIVILEGED, base_dn="DC=corp,DC=local",
        tier1_names=TIER1_GROUPS,
        tier1_host_patterns=TIER1_HOST_PATTERNS,
        raw_ous=raw_ous,
        raw_gpos=raw_gpos,
    )
    loader.load_snapshot(
        snapshot,
        replace=True,
        capture_snapshot=False,
        snapshot_source="offline_demo",
    )


def main() -> int:
    if not verify_connectivity():
        print("Neo4j is not reachable. Start infra first.", file=sys.stderr)
        return 1

    run_query("MATCH (s:GraphSnapshot) DETACH DELETE s")

    print("Loading baseline offline demo graph ...")
    _load_offline_graph()
    baseline = snapshot_service.capture(source="offline_demo", label="baseline")
    print(f"  captured {baseline.id} ({baseline.membership_count} memberships)")

    print("Applying drift: t-trader -> PHI-Admins (direct standing membership) ...")
    run_query(
        """
        MATCH (u:User {name: 't-trader'}), (g:Group {name: 'PHI-Admins'})
        MERGE (u)-[:MEMBER_OF]->(g)
        """
    )
    after = snapshot_service.capture(source="offline_demo", label="after-drift")
    print(f"  captured {after.id} ({after.membership_count} memberships)")

    drift = snapshot_service.drift_between(from_id=baseline.id, to_id=after.id)
    if drift:
        print(f"\nDrift {baseline.id} -> {after.id}:")
        print(f"  privileged added:   {len(drift.privileged_added)}")
        for m in drift.privileged_added:
            print(f"    + {m.user} -> {m.group}")
        print(f"  privileged removed: {len(drift.privileged_removed)}")
        print(f"  total added:        {len(drift.added)}")
        print(f"  total removed:      {len(drift.removed)}")

    close_driver()
    print("\nDone. Query GET /timeline/drift or open the Reports tab.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
