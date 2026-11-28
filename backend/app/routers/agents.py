"""AI agent endpoints.

Restructuring agent (Wave 1 — MVP): turns the identity graph into a structured
IAM governance proposal grounded by a deterministic rules engine and narrated by
the configured LLM.

Role mining (deferred — Wave 4) is gated by FEATURES_ROLE_MINING_ENABLED.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.agents import restructuring, role_mining
from app.config import settings

router = APIRouter(prefix="/agents", tags=["agents"])


@router.get("/restructuring/ad-export")
def ad_export() -> dict:
    """The AD-export view of the identity graph fed to the agent (with rubric scores)."""
    return restructuring.build_ad_export()


@router.get("/restructuring/findings")
def findings() -> list[dict]:
    """Deterministic least-privilege rule violations (no LLM required)."""
    return restructuring.detect_findings(restructuring.build_ad_export())


@router.get("/restructuring/proposal")
def proposal(
    use_llm: bool = Query(True, description="Use the configured LLM; false = rules-only"),
    max_tokens: int = Query(4000, ge=500, le=8000),
) -> dict:
    """Full governance proposal: LLM narrative grounded on deterministic findings."""
    return restructuring.generate_proposal(use_llm=use_llm, max_tokens=max_tokens)


@router.get("/role-mining/candidates")
def role_mining_candidates(
    min_support: int = Query(2, ge=1, le=100, description="Min users sharing a bundle"),
    min_size: int = Query(1, ge=1, le=20, description="Min entitlements per role"),
    max_roles: int = Query(40, ge=1, le=200),
) -> dict:
    """Candidate RBAC roles mined from effective group membership (deferred — Wave 4)."""
    if not settings.features_role_mining_enabled:
        raise HTTPException(
            status_code=404,
            detail=(
                "Role mining is deferred in the read-first MVP. "
                "Set FEATURES_ROLE_MINING_ENABLED=true to enable."
            ),
        )
    return role_mining.mine_candidate_roles(
        min_support=min_support, min_size=min_size, max_roles=max_roles
    )
