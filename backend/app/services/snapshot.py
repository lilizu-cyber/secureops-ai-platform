"""Graph membership snapshots and drift detection (Wave 2).

Each capture records direct User->Group memberships from the live identity graph.
Snapshots are stored as Neo4j nodes so drift survives graph reloads when captured
before replace, and for demo timelines seeded explicitly.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from app.db.neo4j_client import run_query
from app.models import (
    DriftReport,
    GraphSnapshot,
    MembershipDriftEvent,
    PrincipalTimeline,
    PrincipalTimelineEntry,
    SnapshotDetail,
    SnapshotMembership,
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _membership_rows() -> list[dict]:
    return run_query(
        """
        MATCH (u:User)-[m:MEMBER_OF]->(g:Group)
        RETURN u.name AS user, g.name AS group,
               coalesce(g.privileged, false) AS privileged,
               coalesce(m.jit, false) AS jit
        ORDER BY user, group
        """
    )


def _rows_to_memberships(rows: list[dict]) -> list[SnapshotMembership]:
    return [
        SnapshotMembership(
            user=r["user"],
            group=r["group"],
            privileged=bool(r.get("privileged")),
            jit=bool(r.get("jit")),
        )
        for r in rows
        if r.get("user") and r.get("group")
    ]


def membership_key(m: SnapshotMembership | dict) -> tuple[str, str]:
    if isinstance(m, SnapshotMembership):
        return (m.user, m.group)
    return (m["user"], m["group"])


def compare_memberships(
    previous: list[SnapshotMembership],
    current: list[SnapshotMembership],
) -> tuple[list[SnapshotMembership], list[SnapshotMembership]]:
    """Return (added, removed) membership lists."""
    prev_keys = {membership_key(m): m for m in previous}
    curr_keys = {membership_key(m): m for m in current}
    added = [curr_keys[k] for k in sorted(curr_keys.keys() - prev_keys.keys())]
    removed = [prev_keys[k] for k in sorted(prev_keys.keys() - curr_keys.keys())]
    return added, removed


def _next_snapshot_id() -> str:
    rows = run_query("MATCH (s:GraphSnapshot) RETURN count(s) AS c")
    n = int((rows[0]["c"] if rows else 0) or 0) + 1
    return f"snap-{n:04d}"


def _as_datetime(value) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if hasattr(value, "to_native"):
        native = value.to_native()
        if isinstance(native, datetime):
            return native if native.tzinfo else native.replace(tzinfo=timezone.utc)
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    return _utcnow()


def _snapshot_from_row(row: dict) -> GraphSnapshot:
    return GraphSnapshot(
        id=row["id"],
        collected_at=_as_datetime(row["collected_at"]),
        source=row.get("source") or "unknown",
        label=row.get("label"),
        membership_count=int(row.get("membership_count") or 0),
        privileged_membership_count=int(row.get("privileged_membership_count") or 0),
    )


def capture(source: str = "graph", label: str | None = None) -> GraphSnapshot:
    """Persist a point-in-time membership snapshot from the current graph."""
    memberships = _rows_to_memberships(_membership_rows())
    snap_id = _next_snapshot_id()
    collected_at = _utcnow()
    priv_count = sum(1 for m in memberships if m.privileged)
    payload = json.dumps([m.model_dump() for m in memberships])

    run_query(
        """
        CREATE (s:GraphSnapshot {
            id: $id,
            collected_at: datetime($collected_at),
            source: $source,
            label: $label,
            membership_count: $membership_count,
            privileged_membership_count: $privileged_count,
            memberships_json: $payload
        })
        """,
        {
            "id": snap_id,
            "collected_at": collected_at.isoformat(),
            "source": source,
            "label": label,
            "membership_count": len(memberships),
            "privileged_count": priv_count,
            "payload": payload,
        },
    )
    return GraphSnapshot(
        id=snap_id,
        collected_at=collected_at,
        source=source,
        label=label,
        membership_count=len(memberships),
        privileged_membership_count=priv_count,
    )


def list_snapshots(limit: int = 50) -> list[GraphSnapshot]:
    rows = run_query(
        """
        MATCH (s:GraphSnapshot)
        RETURN s.id AS id, s.collected_at AS collected_at, s.source AS source,
               s.label AS label, s.membership_count AS membership_count,
               s.privileged_membership_count AS privileged_membership_count
        ORDER BY s.collected_at DESC
        LIMIT $limit
        """,
        {"limit": limit},
    )
    return [_snapshot_from_row(r) for r in rows]


def get_snapshot(snapshot_id: str) -> SnapshotDetail | None:
    rows = run_query(
        """
        MATCH (s:GraphSnapshot {id: $id})
        RETURN s.id AS id, s.collected_at AS collected_at, s.source AS source,
               s.label AS label, s.membership_count AS membership_count,
               s.privileged_membership_count AS privileged_membership_count,
               s.memberships_json AS memberships_json
        """,
        {"id": snapshot_id},
    )
    if not rows:
        return None
    row = rows[0]
    raw = json.loads(row.get("memberships_json") or "[]")
    memberships = [SnapshotMembership(**m) for m in raw]
    base = _snapshot_from_row(row)
    return SnapshotDetail(**base.model_dump(), memberships=memberships)


def _load_memberships(snapshot_id: str) -> list[SnapshotMembership]:
    detail = get_snapshot(snapshot_id)
    return detail.memberships if detail else []


def drift_between(
    from_id: str | None = None,
    to_id: str | None = None,
) -> DriftReport | None:
    """Compare two snapshots. Defaults to the two most recent."""
    snapshots = list_snapshots(limit=2)
    if len(snapshots) < 2 and not (from_id and to_id):
        return None

    if from_id and to_id:
        from_snap = get_snapshot(from_id)
        to_snap = get_snapshot(to_id)
        if not from_snap or not to_snap:
            return None
        from_meta = GraphSnapshot(**from_snap.model_dump())
        to_meta = GraphSnapshot(**to_snap.model_dump())
        previous = from_snap.memberships
        current = to_snap.memberships
    else:
        to_meta = snapshots[0]
        from_meta = snapshots[1]
        previous = _load_memberships(from_meta.id)
        current = _load_memberships(to_meta.id)

    added, removed = compare_memberships(previous, current)
    priv_added = [m for m in added if m.privileged]
    priv_removed = [m for m in removed if m.privileged]

    events: list[MembershipDriftEvent] = []
    for m in added:
        events.append(
            MembershipDriftEvent(
                user=m.user,
                group=m.group,
                privileged=m.privileged,
                change="added",
                from_snapshot_id=from_meta.id,
                to_snapshot_id=to_meta.id,
            )
        )
    for m in removed:
        events.append(
            MembershipDriftEvent(
                user=m.user,
                group=m.group,
                privileged=m.privileged,
                change="removed",
                from_snapshot_id=from_meta.id,
                to_snapshot_id=to_meta.id,
            )
        )
    events.sort(key=lambda e: (not e.privileged, e.user, e.group))

    return DriftReport(
        from_snapshot=from_meta,
        to_snapshot=to_meta,
        added=added,
        removed=removed,
        privileged_added=priv_added,
        privileged_removed=priv_removed,
        events=events,
    )


def principal_timeline(principal: str, limit: int = 20) -> PrincipalTimeline:
    rows = run_query(
        """
        MATCH (s:GraphSnapshot)
        RETURN s.id AS id, s.collected_at AS collected_at, s.memberships_json AS memberships_json
        ORDER BY s.collected_at ASC
        LIMIT $limit
        """,
        {"limit": limit},
    )
    entries: list[PrincipalTimelineEntry] = []
    for row in rows:
        raw = json.loads(row.get("memberships_json") or "[]")
        groups = sorted({m["group"] for m in raw if m.get("user") == principal})
        if not groups:
            continue
        priv_groups = sorted(
            {m["group"] for m in raw if m.get("user") == principal and m.get("privileged")}
        )
        entries.append(
            PrincipalTimelineEntry(
                snapshot_id=row["id"],
                collected_at=_as_datetime(row["collected_at"]),
                groups=groups,
                privileged_groups=priv_groups,
            )
        )
    return PrincipalTimeline(principal=principal, entries=entries)
