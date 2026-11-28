"""Access certification (Wave 4+ — deferred) — the "Certify" plane.

Generates review campaigns from the identity graph: every DIRECT membership of a
privileged group becomes a review item, enriched with evidence (rubric risk band,
enabled state, last-logon, and whether the membership is standing or a broker JIT
grant) and a deterministic recommendation. A reviewer certifies or revokes each
item; revoking a standing membership removes the direct edge. Completed campaigns
map to DORA / NIS2 / ISO 27001 / SOC 2 / HIPAA / PCI DSS access-review controls
for evidence export.

Deterministic and grounded on the graph — no LLM required — so it doubles as
audit evidence rather than narrative.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from app.config import settings
from app.db.neo4j_client import run_query
from app.models import CertCampaign, CertItem, ComplianceControl
from app.services.rubric import fetch_user_context, score_identity

_INACTIVE_DAYS = 90


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _managed_filter(privileged: bool, group: str) -> bool:
    managed = settings.broker_managed_group_set
    return group in managed if managed else privileged


def _recommend(enabled: bool, standing: bool, last_logon_days: int | None,
               band: str) -> tuple[str, str]:
    """Deterministic keep/review/revoke recommendation + reason."""
    if not enabled:
        return "REVOKE", "Disabled account still holds privileged membership."
    if not standing:
        return "KEEP", "Time-boxed JIT grant — expires automatically, no standing risk."
    if last_logon_days is not None and last_logon_days > _INACTIVE_DAYS:
        return "REVOKE", f"Inactive {last_logon_days}d (> {_INACTIVE_DAYS}d) but still privileged."
    if band in ("CRITICAL", "HIGH"):
        return "REVIEW", f"Standing privileged access on a {band}-risk identity — confirm need."
    return "REVIEW", "Standing privileged access — confirm business justification."


def _collect_memberships() -> list[dict]:
    rows = run_query(
        """
        MATCH (u:User)-[m:MEMBER_OF]->(g:Group)
        RETURN u.name AS principal,
               coalesce(u.enabled, true) AS enabled,
               u.last_logon_days AS last_logon_days,
               g.name AS group,
               coalesce(g.privileged, false) AS privileged,
               coalesce(m.jit, false) AS jit
        ORDER BY g.name, u.name
        """
    )
    return [r for r in rows if _managed_filter(bool(r["privileged"]), r["group"])]


def create_campaign(name: str) -> CertCampaign:
    memberships = _collect_memberships()
    campaign_id = f"cert-{uuid.uuid4().hex[:8]}"
    created = _now()

    run_query(
        """
        CREATE (c:CertCampaign {
            id: $id, name: $name, scope: $scope, status: 'open',
            created_at: $created, total_items: $total, decided_items: 0, revoked_items: 0
        })
        """,
        {
            "id": campaign_id,
            "name": name,
            "scope": "Privileged group memberships",
            "created": created.isoformat(),
            "total": len(memberships),
        },
    )

    # Score each distinct principal once.
    score_cache: dict[str, dict] = {}
    item_rows = []
    for mem in memberships:
        principal = mem["principal"]
        if principal not in score_cache:
            user = fetch_user_context(principal)
            score_cache[principal] = score_identity(user) if user else {
                "rubric_risk_band": "UNKNOWN", "rubric_risk_score": 0}
        rubric = score_cache[principal]
        enabled = bool(mem["enabled"])
        standing = not bool(mem["jit"])
        lld = mem["last_logon_days"]
        lld = int(lld) if lld is not None else None
        rec, reason = _recommend(enabled, standing, lld, rubric["rubric_risk_band"])
        item_rows.append({
            "id": f"ci-{uuid.uuid4().hex[:8]}",
            "campaign_id": campaign_id,
            "principal": principal,
            "group": mem["group"],
            "tier": "Tier 0" if bool(mem["privileged"]) else "standard",
            "risk_band": rubric["rubric_risk_band"],
            "risk_score": int(rubric["rubric_risk_score"]),
            "standing": standing,
            "enabled": enabled,
            "last_logon_days": lld,
            "recommendation": rec,
            "reason": reason,
        })

    if item_rows:
        run_query(
            """
            MATCH (c:CertCampaign {id: $cid})
            UNWIND $rows AS r
            CREATE (i:CertItem {
                id: r.id, campaign_id: r.campaign_id, principal: r.principal,
                group: r.group, tier: r.tier, risk_band: r.risk_band,
                risk_score: r.risk_score, standing: r.standing, enabled: r.enabled,
                last_logon_days: r.last_logon_days, recommendation: r.recommendation,
                reason: r.reason
            })
            MERGE (c)-[:HAS_ITEM]->(i)
            """,
            {"cid": campaign_id, "rows": item_rows},
        )

    return get_campaign(campaign_id)


def _row_to_campaign(c: dict) -> CertCampaign:
    return CertCampaign(
        id=c["id"], name=c["name"], scope=c.get("scope", ""),
        status=c.get("status", "open"),
        created_at=_parse(c.get("created_at")) or _now(),
        total_items=int(c.get("total_items", 0)),
        decided_items=int(c.get("decided_items", 0)),
        revoked_items=int(c.get("revoked_items", 0)),
    )


def _row_to_item(i: dict) -> CertItem:
    return CertItem(
        id=i["id"], campaign_id=i["campaign_id"], principal=i["principal"],
        group=i["group"], tier=i.get("tier", "standard"),
        risk_band=i.get("risk_band", "UNKNOWN"), risk_score=int(i.get("risk_score", 0)),
        standing=bool(i.get("standing", True)), enabled=bool(i.get("enabled", True)),
        last_logon_days=i.get("last_logon_days"),
        recommendation=i.get("recommendation", "REVIEW"), reason=i.get("reason", ""),
        decision=i.get("decision"), reviewer=i.get("reviewer"), note=i.get("note"),
        decided_at=_parse(i.get("decided_at")),
    )


def list_campaigns() -> list[CertCampaign]:
    rows = run_query(
        "MATCH (c:CertCampaign) RETURN properties(c) AS c ORDER BY c.created_at DESC"
    )
    return [_row_to_campaign(r["c"]) for r in rows]


def get_campaign(campaign_id: str) -> CertCampaign | None:
    rows = run_query(
        "MATCH (c:CertCampaign {id: $id}) RETURN properties(c) AS c", {"id": campaign_id}
    )
    return _row_to_campaign(rows[0]["c"]) if rows else None


def list_items(campaign_id: str) -> list[CertItem]:
    rows = run_query(
        """
        MATCH (c:CertCampaign {id: $id})-[:HAS_ITEM]->(i:CertItem)
        RETURN properties(i) AS i
        ORDER BY i.recommendation, i.group, i.principal
        """,
        {"id": campaign_id},
    )
    return [_row_to_item(r["i"]) for r in rows]


def decide_item(campaign_id: str, item_id: str, reviewer: str, approve: bool,
                note: str | None = None) -> CertItem | None:
    rows = run_query(
        "MATCH (i:CertItem {id: $id, campaign_id: $cid}) RETURN properties(i) AS i",
        {"id": item_id, "cid": campaign_id},
    )
    if not rows:
        return None
    item = _row_to_item(rows[0]["i"])
    decision = "certified" if approve else "revoked"

    run_query(
        """
        MATCH (i:CertItem {id: $id})
        SET i.decision = $decision, i.reviewer = $reviewer, i.note = $note,
            i.decided_at = $at
        """,
        {"id": item_id, "decision": decision, "reviewer": reviewer,
         "note": note, "at": _now().isoformat()},
    )

    # Revoking a STANDING membership removes the direct edge (JIT grants expire on
    # their own via the broker, so we leave those to the TTL).
    if not approve and item.standing:
        run_query(
            """
            MATCH (:User {name: $u})-[m:MEMBER_OF]->(:Group {name: $g})
            WHERE coalesce(m.jit, false) = false
            DELETE m
            """,
            {"u": item.principal, "g": item.group},
        )

    _refresh_counts(campaign_id)
    return next((i for i in list_items(campaign_id) if i.id == item_id), None)


def _refresh_counts(campaign_id: str) -> None:
    run_query(
        """
        MATCH (c:CertCampaign {id: $id})-[:HAS_ITEM]->(i:CertItem)
        WITH c,
             count(i) AS total,
             count(CASE WHEN i.decision IS NOT NULL THEN 1 END) AS decided,
             count(CASE WHEN i.decision = 'revoked' THEN 1 END) AS revoked
        SET c.total_items = total, c.decided_items = decided, c.revoked_items = revoked,
            c.status = CASE WHEN decided = total THEN 'complete' ELSE 'open' END
        """,
        {"id": campaign_id},
    )


# --- Compliance evidence ------------------------------------------------------
# Access-review controls across the frameworks finance/healthcare orgs care about.
_CONTROLS = [
    ("DORA", "Art. 9", "ICT access rights management & periodic review"),
    ("NIS2", "Art. 21(2)(i)", "Access control & privileged account governance"),
    ("ISO 27001", "A.5.18", "Review of access rights"),
    ("ISO 27001", "A.8.2", "Privileged access rights"),
    ("SOC 2", "CC6.1/CC6.3", "Logical access provisioning & periodic review"),
    ("HIPAA", "§164.308(a)(4)", "Information access management (PHI systems)"),
    ("PCI DSS", "Req. 7", "Restrict access by business need-to-know"),
]


def compliance_evidence(campaign_id: str) -> list[ComplianceControl]:
    campaign = get_campaign(campaign_id)
    if campaign is None:
        return []
    complete = campaign.status == "complete"
    pending = campaign.total_items - campaign.decided_items

    if complete:
        status = "satisfied"
        detail = (
            f"Campaign '{campaign.name}' complete: {campaign.decided_items}/"
            f"{campaign.total_items} privileged memberships reviewed, "
            f"{campaign.revoked_items} revoked. Evidence retained with reviewer + timestamp."
        )
    elif campaign.decided_items > 0:
        status = "in_progress"
        detail = (
            f"Review in progress: {campaign.decided_items}/{campaign.total_items} "
            f"reviewed, {pending} pending."
        )
    else:
        status = "attention"
        detail = f"No reviews recorded yet for {campaign.total_items} privileged memberships."

    return [
        ComplianceControl(framework=fw, control=ctrl, title=title,
                          status=status, detail=detail)
        for fw, ctrl, title in _CONTROLS
    ]
