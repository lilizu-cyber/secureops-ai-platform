"""Identity risk scoring — IAM rubric + graph reachability context.

The numeric score uses the same Phase 1B rubric as Agent 2 (Governance).
Blast-radius metrics are graph-derived context shown alongside the score.
"""

from __future__ import annotations

from app.models import RiskScore
from app.services.graph import blast_radius
from app.services.rubric import fetch_user_context, score_identity


def compute_risk(principal: str) -> RiskScore:
    br = blast_radius(principal)
    user = fetch_user_context(principal)

    if user is None:
        return RiskScore(
            principal=principal,
            score=0,
            risk_band="LOW",
            factors=["Principal not found in identity graph"],
            blast_radius_size=0,
            sensitive_reachable=0,
        )

    rubric = score_identity(user)

    return RiskScore(
        principal=principal,
        score=rubric["rubric_risk_score"],
        risk_band=rubric["rubric_risk_band"],
        factors=rubric["risk_factors"],
        blast_radius_size=br.reachable_count,
        sensitive_reachable=br.sensitive_count,
    )
