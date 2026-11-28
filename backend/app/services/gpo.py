"""GPO exposure analysis from the identity graph (Wave 2)."""

from __future__ import annotations

from app.collectors import ad_gpo
from app.db.neo4j_client import run_query
from app.models import GpoExposure, GpoLinkSummary


def list_gpo_links() -> list[GpoLinkSummary]:
    rows = run_query(
        """
        MATCH (ou:OrganizationalUnit)-[l:LINKED_TO]->(g:GPO)
        RETURN ou.dn AS container_dn, ou.name AS container_name,
               g.dn AS gpo_dn, g.display_name AS gpo_name, g.guid AS gpo_guid,
               l.enforced AS enforced, l.disabled AS disabled
        ORDER BY container_name, gpo_name
        """
    )
    return [
        GpoLinkSummary(
            container_dn=r["container_dn"],
            container_name=r.get("container_name") or r["container_dn"],
            gpo_dn=r["gpo_dn"],
            gpo_name=r.get("gpo_name") or r["gpo_dn"],
            gpo_guid=r.get("gpo_guid"),
            enforced=bool(r.get("enforced")),
            disabled=bool(r.get("disabled")),
        )
        for r in rows
    ]


def gpo_exposure() -> list[GpoExposure]:
    links = list_gpo_links()
    if not links:
        return []

    principals = run_query(
        """
        MATCH (n)
        WHERE (n:User OR n:Computer) AND n.dn IS NOT NULL
        RETURN n.dn AS dn, labels(n)[0] AS kind, coalesce(n.name, n.dn) AS name
        """
    )

    exposures: list[GpoExposure] = []
    for link in links:
        affected_users = []
        affected_computers = []
        for p in principals:
            if not ad_gpo.dn_under_container(p["dn"], link.container_dn):
                continue
            if p["kind"] == "User":
                affected_users.append(p["name"])
            elif p["kind"] == "Computer":
                affected_computers.append(p["name"])

        exposures.append(
            GpoExposure(
                container_dn=link.container_dn,
                container_name=link.container_name,
                gpo_name=link.gpo_name,
                gpo_guid=link.gpo_guid,
                enforced=link.enforced,
                disabled=link.disabled,
                user_count=len(affected_users),
                computer_count=len(affected_computers),
                sample_users=sorted(affected_users)[:8],
                sample_computers=sorted(affected_computers)[:8],
            )
        )

    exposures.sort(key=lambda e: (-(e.user_count + e.computer_count), e.container_name))
    return exposures
