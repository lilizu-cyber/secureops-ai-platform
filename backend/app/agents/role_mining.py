"""Role mining — discover candidate RBAC roles from the identity graph (deferred — Wave 4).

Two passes:

  * Bottom-up: user x entitlement matrix from effective group membership,
    closed frequent-itemset mining, per-user exceptions.

  * Top-down: HR attribute correlation for role naming (CONFIRMED/FLAGGED protocol).

Gated by FEATURES_ROLE_MINING_ENABLED. Not part of the read-first MVP.
"""

from __future__ import annotations

import re
from collections import Counter

from app.db.neo4j_client import run_query

# Groups that describe "everyone" rather than a job function — they pollute role
# bundles, so we mine without them and note them as a baseline entitlement.
_BASELINE_GROUPS = frozenset({"All-Staff", "Domain Users", "Authenticated Users"})

_TITLE_STOPWORDS = frozenset({
    "the", "of", "and", "a", "an", "to", "for", "senior", "junior", "lead",
    "staff", "new", "sr", "jr",
})


def _fetch_transactions() -> tuple[list[dict], dict[str, bool]]:
    """Return (users, group_privileged_map).

    Each user dict: name, enabled, department, title, groups (effective set).
    """
    rows = run_query(
        """
        MATCH (u:User)
        OPTIONAL MATCH (u)-[:MEMBER_OF*1..6]->(g:Group)
        RETURN u.name AS name,
               coalesce(u.enabled, true) AS enabled,
               u.department AS department,
               u.title AS title,
               collect(DISTINCT {name: g.name,
                                 privileged: coalesce(g.privileged, false)}) AS groups
        """
    )
    users: list[dict] = []
    priv: dict[str, bool] = {}
    for r in rows:
        groups = [g for g in (r.get("groups") or []) if g and g.get("name")]
        for g in groups:
            priv[g["name"]] = bool(g.get("privileged")) or priv.get(g["name"], False)
        users.append(
            {
                "name": r["name"],
                "enabled": r.get("enabled", True),
                "department": (r.get("department") or "").strip(),
                "title": (r.get("title") or "").strip(),
                "groups": frozenset(g["name"] for g in groups),
            }
        )
    return users, priv


def _closed_itemsets(transactions: list[frozenset[str]]) -> set[frozenset[str]]:
    """All closed frequent itemsets = the closure of transactions under intersection.

    For the dataset sizes here (tens–hundreds of accounts) the pairwise-
    intersection fixpoint is cheap and exact. A guard caps the working set so a
    pathological input can't blow up.
    """
    closed: set[frozenset[str]] = {t for t in transactions if t}
    frontier = list(closed)
    guard = 0
    while frontier and guard < 50_000:
        new_sets: set[frozenset[str]] = set()
        for a in frontier:
            for b in closed:
                inter = a & b
                if inter and inter not in closed:
                    new_sets.add(inter)
                    guard += 1
                    if guard >= 50_000:
                        break
            if guard >= 50_000:
                break
        closed |= new_sets
        frontier = list(new_sets)
    return closed


def _dominant(values: list[str]) -> tuple[str | None, float]:
    """Most common non-empty value and its share of the population."""
    vals = [v for v in values if v]
    if not vals:
        return None, 0.0
    value, count = Counter(vals).most_common(1)[0]
    return value, count / len(values)


def _title_keyword(titles: list[str]) -> str | None:
    tokens: list[str] = []
    for t in titles:
        for tok in re.split(r"[^A-Za-z0-9]+", t):
            tok = tok.strip()
            if len(tok) > 2 and tok.lower() not in _TITLE_STOPWORDS:
                tokens.append(tok)
    if not tokens:
        return None
    return Counter(t.lower() for t in tokens).most_common(1)[0][0].capitalize()


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", value).strip("-")


def _name_role(members: list[dict], tier: str, index: int) -> dict:
    departments = [m["department"] for m in members]
    titles = [m["title"] for m in members]
    dept, dept_conf = _dominant(departments)
    keyword = _title_keyword(titles)

    # Confidence combines HR-attribute agreement; low => needs a human owner.
    confidence = round(dept_conf, 2)
    parts = [p for p in (dept, keyword) if p]
    if parts and dept_conf >= 0.6:
        proposed = "-".join(_slug(p) for p in parts) + f"-{tier}"
        status = "CONFIRMED" if confidence >= 0.8 else "REVIEW"
    else:
        proposed = f"Role-{tier}-{index:02d}"
        status = "FLAGGED"

    return {
        "proposed_name": proposed,
        "dominant_department": dept,
        "dominant_title": keyword,
        "confidence": confidence,
        "status": status,
    }


def mine_candidate_roles(
    min_support: int = 2, min_size: int = 1, max_roles: int = 40
) -> dict:
    """Mine candidate roles from effective group membership.

    A candidate role is a closed entitlement bundle shared by >= `min_support`
    enabled users. Returns the catalog plus the matrix dimensions.
    """
    users, priv = _fetch_transactions()
    active = [u for u in users if u["enabled"]]

    # Mine on the non-baseline entitlements only.
    transactions = [u["groups"] - _BASELINE_GROUPS for u in active]
    all_entitlements = sorted({g for t in transactions for g in t})

    closed = _closed_itemsets(transactions)

    candidates: list[dict] = []
    for bundle in closed:
        if len(bundle) < min_size:
            continue
        members = [u for u in active if bundle <= u["groups"]]
        support = len(members)
        if support < min_support:
            continue
        # Drop bundles fully contained in a larger bundle with the SAME members
        # (keep the maximal, most-specific role).
        candidates.append({"bundle": bundle, "members": members, "support": support})

    # Keep maximal bundles per member-set: if two candidates cover the same users,
    # the smaller entitlement set is redundant.
    candidates.sort(key=lambda c: (len(c["bundle"]), c["support"]), reverse=True)
    kept: list[dict] = []
    seen_membersets: dict[frozenset[str], frozenset[str]] = {}
    for c in candidates:
        member_key = frozenset(m["name"] for m in c["members"])
        prev = seen_membersets.get(member_key)
        if prev is not None and c["bundle"] <= prev:
            continue  # a superset bundle for the same members already kept
        seen_membersets[member_key] = c["bundle"]
        kept.append(c)

    # Rank by coverage (users x entitlements) — the biggest cleanups first.
    kept.sort(key=lambda c: c["support"] * len(c["bundle"]), reverse=True)

    roles: list[dict] = []
    for i, c in enumerate(kept[:max_roles], start=1):
        bundle, members = c["bundle"], c["members"]
        tier = "T1" if any(priv.get(g) for g in bundle) else "T2"
        naming = _name_role(members, tier, i)

        exceptions = []
        for m in members:
            extra = sorted((m["groups"] - bundle) - _BASELINE_GROUPS)
            if extra:
                exceptions.append({"user": m["name"], "extra_entitlements": extra})

        roles.append(
            {
                "role_id": f"ROLE-{i:03d}",
                **naming,
                "tier": tier,
                "entitlements": sorted(bundle),
                "member_count": len(members),
                "members": sorted(m["name"] for m in members),
                "privileged": tier == "T1",
                "exceptions": exceptions,
                "rationale": _rationale(bundle, members, naming, exceptions),
            }
        )

    covered = {m for c in kept[:max_roles] for m in (u["name"] for u in c["members"])}
    return {
        "users": len(active),
        "entitlements": len(all_entitlements),
        "candidate_roles": len(roles),
        "coverage": round(len(covered) / len(active), 2) if active else 0.0,
        "min_support": min_support,
        "roles": roles,
    }


def _rationale(bundle, members, naming, exceptions) -> str:
    dept = naming["dominant_department"]
    conf = int(naming["confidence"] * 100)
    base = (
        f"{len(members)} users share {len(bundle)} entitlement(s): "
        f"{', '.join(sorted(bundle))}."
    )
    if naming["status"] == "FLAGGED":
        return base + " HR attributes disagree — assign a human owner before adoption."
    where = f" {conf}% share department={dept}." if dept else ""
    exc = f" {len(exceptions)} member(s) carry extra entitlements (exceptions)." if exceptions else ""
    return base + where + exc
