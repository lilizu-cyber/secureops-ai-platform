"""Agent 2 - Restructuring Recommendation Agent.

Pipeline:
  1. build_ad_export()  - turn the live identity graph into the AD-export
     structure the IAM Governance Agent prompt expects.
  2. score_account()    - apply the prompt's Phase 1B numerical risk rubric.
  3. detect_findings()  - deterministic least-privilege rule checks (Phase 2).
     These ground the LLM and double as a fully offline fallback proposal.
  4. generate_proposal() - feed the export + findings to the LLM under the
     IAM Governance system prompt; fall back to a deterministic Markdown
     proposal when no LLM is configured.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from app.agents.prompts import IAM_GOVERNANCE_SYSTEM_PROMPT
from app.db.neo4j_client import run_query
from app.services import llm
from app.services.rubric import PRIVILEGED_ADMIN_GROUPS, score_identity

_MAX_NESTING_DEPTH = 3

# Input sources the demo graph does not carry yet. Surfaced so the agent
# correctly marks dependent analysis as INFERRED / UNKNOWN per its prompt.
_DATA_GAPS = [
    "No 90-day resource usage logs (permission-usage analysis is INFERRED; risk +10).",
    "No Okta tenant export (Phase 3 group/app/policy migration is UNKNOWN).",
    "No HR feed (manager hierarchy and termination routing are FLAGGED).",
    "No SIEM auth/breach feed (breach_detected and behavioural signals UNKNOWN).",
]


# --------------------------------------------------------------------------- #
# Graph -> AD export
# --------------------------------------------------------------------------- #
def _fetch_users() -> list[dict]:
    rows = run_query(
        """
        MATCH (u:User)
        OPTIONAL MATCH (u)-[:MEMBER_OF]->(dg:Group)
        OPTIONAL MATCH (u)-[:MEMBER_OF*1..6]->(eg:Group)
        OPTIONAL MATCH (u)-[:ADMIN_OF]->(c:Computer)
        RETURN u.name AS name,
               u.display_name AS display_name,
               coalesce(u.enabled, true) AS enabled,
               properties(u) AS props,
               collect(DISTINCT dg.name) AS direct_groups,
               collect(DISTINCT eg.name) AS effective_groups,
               collect(DISTINCT {name: eg.name, privileged: eg.privileged}) AS effective_meta,
               collect(DISTINCT c.name) AS admin_of
        ORDER BY name
        """
    )
    users = []
    for r in rows:
        props = r.get("props") or {}
        effective = [g for g in (r.get("effective_groups") or []) if g]
        priv_groups = [
            m["name"] for m in (r.get("effective_meta") or [])
            if m and m.get("name") and m.get("privileged")
        ]
        users.append(
            {
                "sAMAccountName": r["name"],
                "display_name": r.get("display_name"),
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
                "department": props.get("department"),
                "title": props.get("title"),
                "direct_groups": [g for g in (r.get("direct_groups") or []) if g],
                "effective_groups": effective,
                "effective_privileged_groups": priv_groups,
                "admin_of": [c for c in (r.get("admin_of") or []) if c],
            }
        )
    return users


def _fetch_groups() -> list[dict]:
    rows = run_query(
        """
        MATCH (g:Group)
        OPTIONAL MATCH (m:User)-[:MEMBER_OF]->(g)
        OPTIONAL MATCH (g)-[:MEMBER_OF]->(parent:Group)
        OPTIONAL MATCH (child:Group)-[:MEMBER_OF]->(g)
        OPTIONAL MATCH (g)-[:HAS_ACCESS]->(a:Application)
        OPTIONAL MATCH (g)-[:GRANTS]->(p:Permission)
        OPTIONAL MATCH (g)-[:ADMIN_OF]->(c:Computer)
        RETURN g.name AS name, g.scope AS scope,
               coalesce(g.privileged, false) AS privileged,
               collect(DISTINCT m.name) AS members,
               collect(DISTINCT parent.name) AS parents,
               collect(DISTINCT child.name) AS children,
               collect(DISTINCT a.name) AS app_access,
               collect(DISTINCT p.name) AS permissions,
               collect(DISTINCT c.name) AS admin_of
        ORDER BY privileged DESC, name
        """
    )
    groups = []
    for r in rows:
        groups.append(
            {
                "name": r["name"],
                "scope": r.get("scope"),
                "privileged": r.get("privileged", False),
                "members": [m for m in (r.get("members") or []) if m],
                "parents": [p for p in (r.get("parents") or []) if p],
                "children": [c for c in (r.get("children") or []) if c],
                "app_access": [a for a in (r.get("app_access") or []) if a],
                "permissions": [p for p in (r.get("permissions") or []) if p],
                "admin_of": [c for c in (r.get("admin_of") or []) if c],
            }
        )
    return groups


def _fetch_applications() -> list[dict]:
    rows = run_query(
        """
        MATCH (a:Application)
        OPTIONAL MATCH (g:Group)-[:HAS_ACCESS]->(a)
        RETURN a.name AS name, a.sensitivity AS sensitivity,
               collect(DISTINCT g.name) AS accessible_by
        ORDER BY name
        """
    )
    return [
        {
            "name": r["name"],
            "sensitivity": r.get("sensitivity"),
            "accessible_by_groups": [g for g in (r.get("accessible_by") or []) if g],
        }
        for r in rows
    ]


def _fetch_computers() -> list[dict]:
    rows = run_query(
        """
        MATCH (c:Computer)
        OPTIONAL MATCH (x)-[:ADMIN_OF]->(c)
        RETURN c.name AS name, c.tier AS tier,
               collect(DISTINCT x.name) AS admins
        ORDER BY tier, name
        """
    )
    return [
        {
            "name": r["name"],
            "tier": r.get("tier"),
            "admins": [a for a in (r.get("admins") or []) if a],
        }
        for r in rows
    ]


def _nesting_depths(groups: list[dict]) -> tuple[dict[str, int], list[list[str]]]:
    """Return (max-depth-per-group, circular-chains) from child->parent edges."""
    parents: dict[str, list[str]] = {g["name"]: g["parents"] for g in groups}

    def depth(node: str, seen: set[str]) -> int:
        if node in seen:  # cycle guard
            return 0
        ps = parents.get(node) or []
        if not ps:
            return 0
        return 1 + max(depth(p, seen | {node}) for p in ps)

    depths = {name: depth(name, set()) for name in parents}

    cycles: list[list[str]] = []

    def find_cycle(node: str, path: list[str]) -> None:
        for p in parents.get(node, []):
            if p in path:
                cycles.append(path[path.index(p):] + [p])
            elif len(path) < 12:
                find_cycle(p, path + [p])

    for name in parents:
        find_cycle(name, [name])
    # de-dup cycles by frozenset of members
    uniq, seen_sets = [], set()
    for c in cycles:
        key = frozenset(c)
        if key not in seen_sets:
            seen_sets.add(key)
            uniq.append(c)
    return depths, uniq


def score_account(user: dict) -> dict:
    """Delegate to the shared IAM rubric (same as risk.py)."""
    return score_identity(user)


def build_ad_export() -> dict:
    users = _fetch_users()
    groups = _fetch_groups()
    apps = _fetch_applications()
    computers = _fetch_computers()

    for u in users:
        u.update(score_account(u))

    depths, cycles = _nesting_depths(groups)
    for g in groups:
        g["nesting_depth"] = depths.get(g["name"], 0)

    priv_accounts = [
        u["sAMAccountName"]
        for u in users
        if any(pg in PRIVILEGED_ADMIN_GROUPS for pg in u["effective_groups"])
    ]
    service_accounts = [u["sAMAccountName"] for u in users if u["is_service"]]

    return {
        "domain": "demo.local",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "counts": {
            "users": len(users),
            "groups": len(groups),
            "service_accounts": len(service_accounts),
            "applications": len(apps),
            "computers": len(computers),
            "privileged_accounts": len(priv_accounts),
        },
        "users": users,
        "groups": groups,
        "group_circular_memberships": cycles,
        "applications": apps,
        "computers": computers,
        "data_gaps": _DATA_GAPS,
    }


# --------------------------------------------------------------------------- #
# Deterministic least-privilege findings (Phase 2 + offline fallback)
# --------------------------------------------------------------------------- #
def detect_findings(export: dict) -> list[dict]:
    findings: list[dict] = []
    n = 0

    def add(rule, priority, subject, current, risk, proposed, owner, rollback):
        nonlocal n
        n += 1
        findings.append(
            {
                "finding_id": f"REC-{n:03d}",
                "rule": rule,
                "priority": priority,
                "subject": subject,
                "current_state": current,
                "risk": risk,
                "proposed_state": proposed,
                "owner": owner,
                "rollback": rollback,
            }
        )

    users = export["users"]
    groups = export["groups"]
    dc_names = {c["name"] for c in export["computers"] if c.get("tier") in (0, "0")}

    for u in users:
        name = u["sAMAccountName"]

        if u["unconstrained_delegation"] and name not in dc_names:
            add(
                "RULE-06", "P1", name,
                f"Service account '{name}' has Kerberos UNCONSTRAINED delegation enabled.",
                "Any service this account fronts can capture and replay TGTs of "
                "authenticating users, enabling impersonation up to Domain Admin.",
                "Remove unconstrained delegation; replace with resource-based "
                "constrained delegation scoped to required SPNs only.",
                "AD Engineering", "Re-add the delegation flag via ADUC/Set-ADUser.",
            )

        in_priv = any(pg in PRIVILEGED_ADMIN_GROUPS for pg in u["effective_groups"])
        if u["admin_count"] == 1 and not in_priv:
            add(
                "RULE-11", "P1", name,
                f"'{name}' has adminCount=1 but is not in any privileged group "
                "(orphaned adminSDHolder propagation).",
                "Stale SDHolder ACL leaves the account protected/elevated with no "
                "current business need - a quiet persistence foothold.",
                "Reset adminCount to 0 and re-enable SDHolder inheritance on the object.",
                "AD Engineering",
                "Set adminCount=1 and disable inheritance to restore prior state.",
            )

        if in_priv and u["mfa_registered"] is False:
            add(
                "RULE-03", "P1", name,
                f"Privileged account '{name}' (Domain/Enterprise Admin reachable) has "
                "no MFA registered and no documented owner/expiry on record.",
                "A phished or cracked password yields direct domain-tier access with "
                "no second factor.",
                "Enforce FIDO2/hardware MFA; record named owner, business case, and "
                "annual review date.",
                "IAM / PAM team",
                "MFA enrolment is additive; no rollback required.",
            )

        if u["is_service"] and u["interactive_login"]:
            add(
                "RULE-04", "P2", name,
                f"Service account '{name}' has interactive login enabled.",
                "Interactive logon allows credential theft from memory and human "
                "misuse of a non-human identity.",
                "Deny interactive logon via GPO ('Deny log on locally/through RDP') "
                "unless a documented, 90-day-reviewed exception exists.",
                "AD Engineering",
                "Remove the deny-logon GPO assignment to restore prior behaviour.",
            )

        if u["is_service"] and (u["password_never_expires"] or (u["pwd_last_set_days"] or 0) > 365):
            add(
                "RULE-05", "P2", name,
                f"Service account '{name}' has passwordNeverExpires set or a password "
                f"age of {u['pwd_last_set_days']} days.",
                "Long-lived static secrets are prime Kerberoasting/offline-cracking "
                "targets and violate 90-day rotation policy.",
                "Migrate to a Group Managed Service Account (gMSA) with automatic "
                "rotation; where impossible, enforce 90-day rotation.",
                "AD Engineering",
                "Recreate the standard service account from backup attributes if gMSA "
                "migration must be reverted.",
            )

        if u["spn_count"] > 10:
            add(
                "RULE-05", "P2", name,
                f"Service account '{name}' exposes {u['spn_count']} SPNs.",
                "High SPN count broadens the Kerberoasting attack surface for offline "
                "credential cracking.",
                "Consolidate/remove unused SPNs and move to gMSA with a long random key.",
                "AD Engineering",
                "Re-register the removed SPNs with setspn -S if a service breaks.",
            )

        if u["enabled"] and (u["last_logon_days"] or 0) > 90:
            add(
                "RULE-10", "P3", name,
                f"Account '{name}' is enabled but inactive for {u['last_logon_days']} days.",
                "Dormant enabled accounts are unmonitored entry points.",
                "Disable -> 30-day observation -> delete; or convert to gMSA if still needed.",
                "IAM team",
                "Re-enable the account to restore access.",
            )

    for g in groups:
        if g.get("nesting_depth", 0) > _MAX_NESTING_DEPTH:
            add(
                "RULE-07", "P3", g["name"],
                f"Group '{g['name']}' sits at nesting depth {g['nesting_depth']} (>3).",
                "Deep nesting hides effective access and makes least-privilege review "
                "error-prone.",
                "Flatten the chain so no group exceeds 3 levels of nesting.",
                "AD Engineering",
                "Re-add the removed intermediate MEMBER_OF links.",
            )
        if g["privileged"] and len(g["members"]) == 1:
            add(
                "RULE-09", "P3", g["name"],
                f"Privileged group '{g['name']}' has a single member ({g['members'][0]}).",
                "Single-member privileged groups are often shadow-admin or GPO/ACL "
                "holders that escape review.",
                "Confirm whether the group holds a GPO/ACL; document and retain, "
                "otherwise merge or remove.",
                "AD Engineering",
                "Recreate the group and membership from documented state.",
            )

    for cycle in export.get("group_circular_memberships", []):
        add(
            "RULE-08", "P2", " -> ".join(cycle),
            f"Circular group membership detected: {' -> '.join(cycle)}.",
            "Circular nesting can grant unintended transitive privilege and breaks "
            "deterministic access evaluation.",
            "Break the cycle at the least-privilege-impacting edge; document the choice.",
            "AD Engineering",
            "Re-add the removed MEMBER_OF edge to restore prior nesting.",
        )

    priority_rank = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    findings.sort(key=lambda f: priority_rank.get(f["priority"], 9))
    return findings


# --------------------------------------------------------------------------- #
# Proposal generation
# --------------------------------------------------------------------------- #
def _fallback_markdown(export: dict, findings: list[dict]) -> str:
    c = export["counts"]
    high = [u for u in export["users"] if u["rubric_risk_band"] in ("HIGH", "CRITICAL")]
    high.sort(key=lambda u: u["rubric_risk_score"], reverse=True)

    lines = [
        "# IAM Governance Proposal (deterministic fallback)",
        "",
        "_No LLM provider configured — this is the rules-engine output. Configure "
        "`NVIDIA_API_KEY`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY` for the full "
        "narrative proposal._",
        "",
        "## SECTION 0 - DATA QUALITY REPORT",
    ]
    lines += [f"- UNKNOWN: {g}" for g in export["data_gaps"]]
    lines += [
        "",
        "## SECTION 1 - EXECUTIVE SUMMARY",
        f"- Environment: {c['users']} users ({c['service_accounts']} service), "
        f"{c['groups']} groups, {c['applications']} apps, {c['computers']} computers, "
        f"{c['privileged_accounts']} privileged accounts.",
        f"- {len([f for f in findings if f['priority'] == 'P1'])} P1 (immediate) and "
        f"{len([f for f in findings if f['priority'] == 'P2'])} P2 findings detected.",
        "",
        "### Top accounts by risk (Phase 1B rubric)",
        "",
        "| Account | Score | Band | Top factor |",
        "| --- | --- | --- | --- |",
    ]
    for u in high[:10]:
        top = u["risk_factors"][0] if u["risk_factors"] else "-"
        lines.append(
            f"| {u['sAMAccountName']} | {u['rubric_risk_score']} | "
            f"{u['rubric_risk_band']} | {top} |"
        )

    lines += ["", "## SECTION 3 - PHASE 2 RESTRUCTURING PROPOSALS", ""]
    for f in findings:
        lines += [
            f"### {f['finding_id']} - {f['rule']} ({f['priority']}) - {f['subject']}",
            f"- **CURRENT STATE:** {f['current_state']}",
            f"- **RISK:** {f['risk']}",
            f"- **PROPOSED STATE:** {f['proposed_state']}",
            f"- **OWNER:** {f['owner']}",
            f"- **ROLLBACK:** {f['rollback']}",
            "",
        ]
    if not findings:
        lines.append("_No rule violations detected in the current graph._")
    return "\n".join(lines)


def generate_proposal(use_llm: bool = True, max_tokens: int = 4000) -> dict:
    export = build_ad_export()
    findings = detect_findings(export)

    engine = "fallback"
    proposal_md = _fallback_markdown(export, findings)

    if use_llm:
        user_msg = (
            "Below is the Active Directory export from the SecureOps identity graph, "
            "plus a deterministic rules-engine pre-pass (`deterministic_findings`) you "
            "should treat as CONFIRMED evidence and expand/validate.\n\n"
            "SCOPE: This export covers AD topology + account attributes only. There is "
            "no Okta tenant, usage-log, HR, or SIEM data. Produce SECTION 0-3 in full; "
            "for SECTION 4-6 (Okta / workflow / dynamic authorisation) state the design "
            "intent briefly and mark data-dependent specifics as UNKNOWN. Bias examples "
            "toward finance and healthcare (regulated) contexts.\n\n"
            f"AD_EXPORT:\n{json.dumps(export, indent=2, default=str)}\n\n"
            f"DETERMINISTIC_FINDINGS:\n{json.dumps(findings, indent=2)}"
        )
        text, engine = llm.complete(IAM_GOVERNANCE_SYSTEM_PROMPT, user_msg, max_tokens)
        if text:
            proposal_md = text

    return {
        "engine": engine,
        "generated_at": export["generated_at"],
        "counts": export["counts"],
        "findings": findings,
        "proposal_markdown": proposal_md,
    }
