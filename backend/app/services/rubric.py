"""IAM Phase 1B identity risk rubric — shared by risk scoring and Agent 2.

Both the Operations dashboard (`risk.py`) and the Governance agent
(`restructuring.py`) use this module so they speak the same scoring language.
"""

from __future__ import annotations

from app.db.neo4j_client import run_query

PRIVILEGED_ADMIN_GROUPS = frozenset({"Domain Admins", "Enterprise Admins"})


def risk_band(score: int) -> str:
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def fetch_user_context(principal: str) -> dict | None:
    """Load one user with effective groups and account attributes from the graph."""
    rows = run_query(
        """
        MATCH (u:User {name: $name})
        OPTIONAL MATCH (u)-[:MEMBER_OF]->(dg:Group)
        OPTIONAL MATCH (u)-[:MEMBER_OF*1..6]->(eg:Group)
        RETURN u.name AS name,
               coalesce(u.enabled, true) AS enabled,
               properties(u) AS props,
               collect(DISTINCT dg.name) AS direct_groups,
               collect(DISTINCT eg.name) AS effective_groups,
               collect(DISTINCT {name: eg.name, privileged: eg.privileged}) AS effective_meta
        """,
        {"name": principal},
    )
    if not rows:
        return None

    r = rows[0]
    props = r.get("props") or {}
    effective = [g for g in (r.get("effective_groups") or []) if g]
    direct = [g for g in (r.get("direct_groups") or []) if g]
    priv_groups = [
        m["name"]
        for m in (r.get("effective_meta") or [])
        if m and m.get("name") and m.get("privileged")
    ]

    return {
        "sAMAccountName": r["name"],
        "enabled": r.get("enabled", True),
        "is_service": bool(props.get("is_service")),
        "admin_count": int(props.get("admin_count", 0) or 0),
        "pwd_last_set_days": props.get("pwd_last_set_days"),
        "last_logon_days": props.get("last_logon_days"),
        "mfa_registered": props.get("mfa_registered"),
        "password_never_expires": bool(props.get("password_never_expires")),
        "interactive_login": bool(props.get("interactive_login")),
        "unconstrained_delegation": bool(props.get("unconstrained_delegation")),
        "constrained_delegation": bool(props.get("constrained_delegation")),
        "spn_count": int(props.get("spn_count", 0) or 0),
        "direct_groups": direct,
        "effective_groups": effective,
        "effective_privileged_groups": priv_groups,
    }


def score_identity(user: dict) -> dict:
    """Apply the IAM Governance Agent Phase 1B additive rubric."""
    score = 0
    factors: list[str] = []

    if any(g in PRIVILEGED_ADMIN_GROUPS for g in user.get("effective_privileged_groups", [])) or any(
        g in PRIVILEGED_ADMIN_GROUPS for g in user.get("effective_groups", [])
    ):
        score += 30
        factors.append("+30 Member of Domain Admins / Enterprise Admins")
    if user.get("admin_count") == 1:
        score += 20
        factors.append("+20 adminCount=1 (SDHolder protected)")
    if (user.get("pwd_last_set_days") or 0) > 365:
        score += 20
        factors.append("+20 Password age > 365 days")
    if user.get("enabled") and (user.get("last_logon_days") or 0) > 90:
        score += 15
        factors.append("+15 Account inactive > 90 days but enabled")
    if user.get("mfa_registered") is False:
        score += 15
        factors.append("+15 No MFA registered")
    if user.get("is_service") and user.get("interactive_login"):
        score += 10
        factors.append("+10 Interactive login enabled on service account")
    if user.get("constrained_delegation"):
        score += 10
        factors.append("+10 Kerberos constrained delegation enabled")
    if user.get("unconstrained_delegation"):
        score += 25
        factors.append("+25 Kerberos unconstrained delegation enabled")
    if user.get("spn_count", 0) > 10:
        score += 10
        factors.append("+10 SPN count > 10 (Kerberoasting exposure)")
    if user.get("password_never_expires"):
        score += 10
        factors.append("+10 Password never expires flag set")
    if not user.get("enabled") and len(user.get("direct_groups", [])) > 0:
        score += 25
        factors.append(
            f"+25 Disabled account still in {len(user['direct_groups'])} group(s)"
        )

    score = min(score, 100)
    if not factors:
        factors.append("No identity risk factors detected (LOW)")

    return {
        "rubric_risk_score": score,
        "rubric_risk_band": risk_band(score),
        "risk_factors": factors,
    }
