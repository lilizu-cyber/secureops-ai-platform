"""Exportable evidence reports (Wave 2 — read-only)."""

from __future__ import annotations

from datetime import datetime, timezone

from app.config import settings
from app.models import (
    AttackPathsReport,
    FullEvidenceReport,
    InventoryReport,
    RiskPostureEntry,
    RiskPostureReport,
    SnapshotMembership,
)
from app.services import graph as graph_service
from app.services import snapshot as snapshot_service
from app.services.risk import compute_risk


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def risk_posture_report() -> RiskPostureReport:
    principals = graph_service.list_principals()
    entries: list[RiskPostureEntry] = []
    by_band: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for p in principals:
        risk = compute_risk(p["name"])
        band = risk.risk_band
        by_band[band] = by_band.get(band, 0) + 1
        entries.append(
            RiskPostureEntry(
                principal=p["name"],
                display_name=p.get("display_name"),
                enabled=bool(p.get("enabled", True)),
                score=risk.score,
                risk_band=band,
                factors=risk.factors,
                priv_groups=int(p.get("priv_groups") or 0),
            )
        )

    entries.sort(key=lambda e: (-e.score, e.principal))
    return RiskPostureReport(
        generated_at=_utcnow(),
        total_principals=len(entries),
        by_band=by_band,
        entries=entries,
    )


def attack_paths_report(limit: int = 200) -> AttackPathsReport:
    paths = graph_service.attack_paths(limit=limit)
    return AttackPathsReport(
        generated_at=_utcnow(),
        path_count=len(paths),
        paths=paths,
    )


def inventory_report() -> InventoryReport:
    counts = run_counts()
    memberships = _current_memberships()
    privileged = [m for m in memberships if m.privileged]
    standing = sorted(
        {
            m.user
            for m in privileged
            if not m.jit
        }
    )
    return InventoryReport(
        generated_at=_utcnow(),
        user_count=counts["users"],
        group_count=counts["groups"],
        computer_count=counts["computers"],
        privileged_memberships=privileged,
        standing_privileged_accounts=standing,
    )


def full_evidence_report() -> FullEvidenceReport:
    drift = snapshot_service.drift_between()
    return FullEvidenceReport(
        generated_at=_utcnow(),
        mvp_mode=settings.mvp_mode,
        risk_posture=risk_posture_report(),
        attack_paths=attack_paths_report(),
        inventory=inventory_report(),
        drift=drift,
    )


def run_counts() -> dict[str, int]:
    from app.db.neo4j_client import run_query

    rows = run_query(
        """
        OPTIONAL MATCH (u:User) WITH count(u) AS users
        OPTIONAL MATCH (g:Group) WITH users, count(g) AS groups
        OPTIONAL MATCH (c:Computer) WITH users, groups, count(c) AS computers
        RETURN users, groups, computers
        """
    )
    row = rows[0] if rows else {}
    return {
        "users": int(row.get("users") or 0),
        "groups": int(row.get("groups") or 0),
        "computers": int(row.get("computers") or 0),
    }


def _current_memberships() -> list[SnapshotMembership]:
    from app.db.neo4j_client import run_query

    rows = run_query(
        """
        MATCH (u:User)-[m:MEMBER_OF]->(g:Group)
        RETURN u.name AS user, g.name AS group,
               coalesce(g.privileged, false) AS privileged,
               coalesce(m.jit, false) AS jit
        ORDER BY user, group
        """
    )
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


def render_text_summary(report: FullEvidenceReport) -> str:
    """Plain-text evidence pack suitable for export or print-to-PDF."""
    lines = [
        "SecureOps AI — AD Authorization Evidence Report",
        f"Generated: {report.generated_at.isoformat()}",
        f"MVP mode: {report.mvp_mode}",
        "",
        "=== Risk posture ===",
        f"Principals: {report.risk_posture.total_principals}",
        f"By band: {report.risk_posture.by_band}",
        "",
        "Top risk accounts:",
    ]
    for e in report.risk_posture.entries[:15]:
        lines.append(
            f"  {e.principal:20} {e.score:>3} {e.risk_band:8} priv_groups={e.priv_groups}"
        )

    lines.extend(
        [
            "",
            "=== Attack paths (ACL takeover) ===",
            f"Count: {report.attack_paths.path_count}",
        ]
    )
    for p in report.attack_paths.paths[:20]:
        chain = p.steps[0].source if p.steps else p.source
        for s in p.steps:
            chain += f" -[{s.type}]-> {s.target}"
        lines.append(f"  {chain}")

    inv = report.inventory
    lines.extend(
        [
            "",
            "=== Inventory ===",
            f"Users: {inv.user_count}  Groups: {inv.group_count}  Computers: {inv.computer_count}",
            f"Standing privileged accounts: {', '.join(inv.standing_privileged_accounts) or '(none)'}",
        ]
    )

    if report.drift:
        d = report.drift
        lines.extend(
            [
                "",
                "=== Drift ===",
                f"From: {d.from_snapshot.id} ({d.from_snapshot.collected_at})",
                f"To:   {d.to_snapshot.id} ({d.to_snapshot.collected_at})",
                f"Privileged added: {len(d.privileged_added)}",
                f"Privileged removed: {len(d.privileged_removed)}",
            ]
        )
        for ev in d.events:
            if ev.privileged:
                lines.append(f"  {ev.change.upper():7} {ev.user} -> {ev.group}")

    lines.append("")
    lines.append("Read-only report — no AD changes performed.")
    return "\n".join(lines)
