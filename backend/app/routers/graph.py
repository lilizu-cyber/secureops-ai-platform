"""Identity graph endpoints: principals, risk scores, blast radius."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.models import AttackPath, BlastRadius, RiskScore
from app.services import graph as graph_service
from app.services.risk import compute_risk

router = APIRouter(prefix="/graph", tags=["graph"])


@router.get("/principals")
def principals() -> list[dict]:
    return graph_service.list_principals()


@router.get("/attack-paths", response_model=list[AttackPath])
def attack_paths(
    principal: str | None = Query(
        None, description="Limit to paths starting from this user (sAMAccountName)"
    ),
    max_depth: int = Query(8, ge=1, le=12),
    limit: int = Query(100, ge=1, le=500),
) -> list[AttackPath]:
    """Privilege-escalation paths to Tier 0/1 crown jewels via ACL takeover edges."""
    return graph_service.attack_paths(principal, max_depth=max_depth, limit=limit)


@router.get("/principals/{name}/risk", response_model=RiskScore)
def principal_risk(name: str) -> RiskScore:
    return compute_risk(name)


@router.get("/principals/{name}/blast-radius", response_model=BlastRadius)
def principal_blast_radius(name: str) -> BlastRadius:
    br = graph_service.blast_radius(name)
    if br.reachable_count == 0 and not br.nodes:
        raise HTTPException(status_code=404, detail="Principal not found or has no reach")
    return br
