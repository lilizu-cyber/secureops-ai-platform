"""Deny-by-default policy engine for the JIT broker.

This is the Cedar/OPA-style decision point (step 2 of the broker flow). It is a
pure function of (requester context, target group, requested TTL, config) so it's
fully unit-testable and produces an explainable list of reasons. In production the
same inputs would be handed to OPA/Cedar; here the rules are encoded directly.
"""

from __future__ import annotations

from app.broker.models import Decision, PolicyDecision
from app.config import settings
from app.services.rubric import fetch_user_context, score_identity

_BAND_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def _band_at_or_below(band: str, ceiling: str) -> bool:
    return _BAND_ORDER.get(band, 99) <= _BAND_ORDER.get(ceiling, -1)


def evaluate(requester: str, group: str, requested_ttl: int,
             target_privileged: bool) -> PolicyDecision:
    reasons: list[str] = []
    deny = False

    # --- Rule 1: break-glass accounts never use the broker (RULE-01) ---
    if requester in settings.broker_break_glass_set:
        return PolicyDecision(
            decision=Decision.deny,
            reasons=[
                "DENY · Break-glass accounts must keep standing access and never "
                "go through JIT (RULE-01). Use the vaulted break-glass procedure.",
            ],
            allowed_ttl_minutes=0,
            requester_risk_band="N/A",
            target_privileged=target_privileged,
        )

    # --- Rule 2: global change freeze ---
    if settings.broker_change_freeze:
        deny = True
        reasons.append("DENY · Change freeze is active — all grants are suspended.")

    # --- Requester context from the identity graph / rubric ---
    user = fetch_user_context(requester)
    if user is None:
        return PolicyDecision(
            decision=Decision.deny,
            reasons=["DENY · Requester not found in the identity graph."],
            allowed_ttl_minutes=0,
            target_privileged=target_privileged,
        )

    rubric = score_identity(user)
    band = rubric["rubric_risk_band"]
    score = rubric["rubric_risk_score"]

    # --- Rule 3: account must be enabled ---
    if not user.get("enabled", True):
        deny = True
        reasons.append("DENY · Requester account is disabled.")

    # --- Rule 4: MFA freshness ---
    if settings.broker_require_mfa and user.get("mfa_registered") is False:
        deny = True
        reasons.append("DENY · Requester has no MFA registered (policy requires MFA).")
    elif user.get("mfa_registered") is None:
        reasons.append("WARN · MFA status unknown (no IdP signal yet).")

    # --- TTL cap by tier ---
    cap = (
        settings.broker_tier0_max_ttl_minutes
        if target_privileged
        else settings.broker_max_ttl_minutes
    )
    allowed_ttl = min(requested_ttl, cap)
    if allowed_ttl < requested_ttl:
        reasons.append(
            f"TTL capped to {allowed_ttl} min "
            f"({'Tier 0' if target_privileged else 'standard'} maximum)."
        )

    if deny:
        return PolicyDecision(
            decision=Decision.deny,
            reasons=reasons,
            allowed_ttl_minutes=0,
            requester_risk_band=band,
            requester_risk_score=score,
            target_privileged=target_privileged,
        )

    # --- Approval routing: auto-approve only for low-risk, non-Tier 0 ---
    ceiling = settings.broker_auto_approve_max_band.upper()
    if target_privileged:
        decision = Decision.needs_approval
        reasons.append("Tier 0 target — requires human approval.")
    elif not _band_at_or_below(band, ceiling):
        decision = Decision.needs_approval
        reasons.append(
            f"Requester risk band {band} exceeds auto-approve ceiling {ceiling} — "
            "requires human approval."
        )
    else:
        decision = Decision.auto_approve
        reasons.append(
            f"Auto-approved · requester risk {band} ≤ {ceiling}, non-Tier 0 target."
        )

    return PolicyDecision(
        decision=decision,
        reasons=reasons,
        allowed_ttl_minutes=allowed_ttl,
        requester_risk_band=band,
        requester_risk_score=score,
        target_privileged=target_privileged,
    )
