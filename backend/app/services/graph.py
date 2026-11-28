"""Graph queries over the identity graph (the core differentiator).

The identity graph models:
    (:User)-[:MEMBER_OF]->(:Group)-[:MEMBER_OF]->(:Group)   nested groups
    (:Group)-[:HAS_ACCESS]->(:Application)
    (:Group)-[:GRANTS]->(:Permission)
    (:User|:Group)-[:ADMIN_OF]->(:Computer)

"Blast radius" = everything a compromised principal can ultimately reach by walking
those outgoing relationships. This is what makes risk scoring and (later) restructuring
and dynamic-authorisation possible.
"""

from __future__ import annotations

from app.db.neo4j_client import run_query
from app.models import (
    AttackPath,
    AttackPathStep,
    BlastRadius,
    BlastRadiusEdge,
    BlastRadiusNode,
)

_REACH_RELS = "MEMBER_OF|HAS_ACCESS|GRANTS|ADMIN_OF"

# ACL-derived takeover edges written by the Wave 1 collector (loader.py).
_ACL_RELS = [
    "GENERIC_ALL", "GENERIC_WRITE", "WRITE_DACL", "WRITE_OWNER",
    "FORCE_CHANGE_PASSWORD", "ADD_MEMBER", "ADD_SELF_MEMBER", "CAN_DCSYNC",
]
_ACL_REL_SET = set(_ACL_RELS)

# Full traversal set used for attack paths: membership/access + ACL takeovers.
_ATTACK_RELS = "|".join(_REACH_RELS.split("|") + _ACL_RELS)


def _node_kind(labels: list[str]) -> str:
    for kind in ("User", "Group", "Application", "Computer", "Permission"):
        if kind in labels:
            return kind
    return labels[0] if labels else "Unknown"


def _is_sensitive(kind: str, props: dict) -> bool:
    if kind == "Application":
        return props.get("sensitivity") == "high"
    if kind == "Permission":
        return bool(props.get("sensitive"))
    if kind == "Computer":
        tier = props.get("tier")
        if tier in (0, "0", "tier0", 1, "1", "tier1"):
            return True
        return (props.get("name") or "").upper().find("DC") >= 0
    if kind == "Group":
        return bool(props.get("privileged")) or bool(props.get("tier1"))
    return False


def list_principals() -> list[dict]:
    rows = run_query(
        """
        MATCH (u:User)
        OPTIONAL MATCH (u)-[:MEMBER_OF*1..6]->(g:Group)
        WITH u, count(DISTINCT g) AS group_count,
             size([x IN collect(DISTINCT g) WHERE x.privileged]) AS priv_groups
        RETURN u.name AS name, u.display_name AS display_name,
               coalesce(u.enabled, true) AS enabled,
               group_count, priv_groups
        ORDER BY priv_groups DESC, group_count DESC
        """
    )
    return rows


def _exists(principal: str) -> bool:
    return bool(run_query("MATCH (u:User {name: $name}) RETURN u LIMIT 1", {"name": principal}))


def blast_radius(principal: str, max_depth: int = 6) -> BlastRadius:
    if not _exists(principal):
        return BlastRadius(
            root=principal, reachable_count=0, sensitive_count=0, nodes=[], edges=[]
        )

    # Reachable nodes — return labels + properties explicitly (record.data() would
    # otherwise flatten nodes to property dicts and drop their labels).
    node_rows = run_query(
        f"""
        MATCH (root:User {{name: $name}})
        OPTIONAL MATCH (root)-[:{_REACH_RELS}*1..{max_depth}]->(n)
        WITH n WHERE n IS NOT NULL
        RETURN DISTINCT labels(n) AS labels, properties(n) AS props
        """,
        {"name": principal},
    )

    # Edges among the reachable set (including the root).
    edge_rows = run_query(
        f"""
        MATCH (root:User {{name: $name}})
        OPTIONAL MATCH (root)-[:{_REACH_RELS}*1..{max_depth}]->(m)
        WITH root, collect(DISTINCT m) AS ms
        WITH [x IN ms WHERE x IS NOT NULL] + root AS reach
        UNWIND reach AS a
        MATCH (a)-[r:{_REACH_RELS}]->(b)
        WHERE b IN reach
        RETURN DISTINCT a.name AS source, b.name AS target, type(r) AS type
        """,
        {"name": principal},
    )

    nodes: dict[str, BlastRadiusNode] = {
        principal: BlastRadiusNode(id=principal, label=principal, kind="User", sensitive=False)
    }
    for row in node_rows:
        labels = row.get("labels") or []
        props = row.get("props") or {}
        kind = _node_kind(labels)
        node_id = props.get("name") or props.get("display_name")
        if not node_id:
            continue
        nodes[node_id] = BlastRadiusNode(
            id=node_id,
            label=props.get("display_name") or props.get("name") or node_id,
            kind=kind,
            sensitive=_is_sensitive(kind, props),
        )

    edges: dict[tuple[str, str, str], BlastRadiusEdge] = {}
    for row in edge_rows:
        s, t, rtype = row.get("source"), row.get("target"), row.get("type")
        if s and t and rtype:
            edges[(s, t, rtype)] = BlastRadiusEdge(source=s, target=t, type=rtype)

    sensitive_count = sum(1 for n in nodes.values() if n.sensitive)
    return BlastRadius(
        root=principal,
        reachable_count=max(len(nodes) - 1, 0),
        sensitive_count=sensitive_count,
        nodes=list(nodes.values()),
        edges=list(edges.values()),
    )


# --- Attack paths (Wave 1: ACL-aware privilege escalation) -------------------
# Sensitive targets: Tier 0 (domain), Tier 1 (crown-jewel apps), high-sensitivity apps.
_SENSITIVE_TARGET_WHERE = """
    (t:Group AND coalesce(t.privileged, false))
    OR (t:Group AND coalesce(t.tier1, false))
    OR (t:Computer AND (t.tier IN [0, '0', 'tier0', 1, '1', 'tier1'] OR t.name CONTAINS 'DC'))
    OR (t:Application AND t.sensitivity = 'high')
"""


def _target_tier(kind: str, props: dict) -> int | None:
    if kind == "Group":
        if props.get("privileged"):
            return 0
        if props.get("tier1"):
            return 1
    if kind == "Computer":
        tier = props.get("tier")
        if tier in (0, "0", "tier0"):
            return 0
        if tier in (1, "1", "tier1"):
            return 1
        if "DC" in (props.get("name") or "").upper():
            return 0
    if kind == "Application" and props.get("sensitivity") == "high":
        return 1
    return None


def _target_reason(kind: str, props: dict) -> str:
    tier = _target_tier(kind, props)
    if kind == "Group":
        if tier == 0:
            return "Privileged / Tier 0 group"
        if tier == 1:
            return "Tier 1 crown-jewel group"
    if kind == "Computer":
        if tier == 0:
            return "Domain controller / Tier 0 host"
        if tier == 1:
            return "Tier 1 crown-jewel server"
    if kind == "Application":
        return "High-sensitivity application"
    return "Sensitive asset"


def _rows_to_paths(rows: list[dict]) -> list[AttackPath]:
    paths: list[AttackPath] = []
    for row in rows:
        node_names: list[str] = [n for n in (row.get("node_names") or []) if n]
        rel_types: list[str] = row.get("rel_types") or []
        if len(node_names) < 2 or len(rel_types) != len(node_names) - 1:
            continue
        steps = [
            AttackPathStep(
                source=node_names[i],
                target=node_names[i + 1],
                type=rel_types[i],
                acl=rel_types[i] in _ACL_REL_SET,
            )
            for i in range(len(rel_types))
        ]
        acl_edges = sum(1 for s in steps if s.acl)
        if acl_edges == 0:
            continue  # pure membership path; blast_radius already covers it
        target_kind = _node_kind(row.get("target_labels") or [])
        rights = sorted({s.type for s in steps if s.acl})
        target_props = row.get("target_props") or {}
        paths.append(
            AttackPath(
                source=node_names[0],
                target=node_names[-1],
                target_kind=target_kind,
                target_reason=_target_reason(target_kind, target_props),
                target_tier=_target_tier(target_kind, target_props),
                length=len(steps),
                acl_edges=acl_edges,
                rights=rights,
                steps=steps,
            )
        )
    # Shortest, most ACL-heavy paths first.
    paths.sort(key=lambda p: (p.length, -p.acl_edges))
    return paths


def attack_paths(principal: str | None = None, max_depth: int = 8,
                 limit: int = 100) -> list[AttackPath]:
    """Shortest privilege-escalation paths that use at least one ACL takeover edge.

    If `principal` is given, only paths starting from that user are returned;
    otherwise paths from every user to every sensitive target are considered.
    """
    start_clause = "MATCH (u:User {name: $name})" if principal else "MATCH (u:User)"
    rows = run_query(
        f"""
        {start_clause}
        MATCH (t)
        WHERE ({_SENSITIVE_TARGET_WHERE}) AND u <> t
        MATCH p = shortestPath((u)-[:{_ATTACK_RELS}*1..{max_depth}]->(t))
        WHERE any(r IN relationships(p) WHERE type(r) IN $acl_rels)
        RETURN u.name AS source,
               [n IN nodes(p) | coalesce(n.name, n.display_name)] AS node_names,
               [r IN relationships(p) | type(r)] AS rel_types,
               labels(t) AS target_labels,
               properties(t) AS target_props
        LIMIT $limit
        """,
        {"name": principal, "acl_rels": _ACL_RELS, "limit": limit},
    )
    return _rows_to_paths(rows)
