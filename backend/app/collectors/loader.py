"""Upsert a normalized directory snapshot into the Neo4j identity graph."""

from __future__ import annotations

from app.collectors.ad_ldap import ADSnapshot
from app.db.neo4j_client import run_query

_USER_PROPS = [
    "display_name", "upn", "enabled", "admin_count", "pwd_last_set_days",
    "last_logon_days", "password_never_expires", "unconstrained_delegation",
    "constrained_delegation", "spn_count", "is_service", "mfa_registered",
    "interactive_login", "department", "title", "description", "dn",
]

_ACL_RIGHT_TO_REL = {
    "GenericAll": "GENERIC_ALL",
    "GenericWrite": "GENERIC_WRITE",
    "WriteDacl": "WRITE_DACL",
    "WriteOwner": "WRITE_OWNER",
    "ForceChangePassword": "FORCE_CHANGE_PASSWORD",
    "AddMember": "ADD_MEMBER",
    "AddSelfMember": "ADD_SELF_MEMBER",
    "DCSync": "CAN_DCSYNC",
}
_ACL_REL_TYPES = list(_ACL_RIGHT_TO_REL.values())


def _create_constraints() -> None:
    for label in ("User", "Group", "Computer", "OrganizationalUnit", "GPO"):
        run_query(
            f"CREATE CONSTRAINT {label.lower()}_dn IF NOT EXISTS "
            f"FOR (n:{label}) REQUIRE n.dn IS UNIQUE"
        )
    for label in ("User", "Group", "Computer"):
        run_query(
            f"CREATE CONSTRAINT {label.lower()}_name IF NOT EXISTS "
            f"FOR (n:{label}) REQUIRE n.name IS UNIQUE"
        )


def clear_identity_graph() -> None:
    """Remove directory-sourced nodes (leaves Alerts, snapshots, sync state intact)."""
    run_query(
        "MATCH (n) WHERE n:User OR n:Group OR n:Computer "
        "OR n:OrganizationalUnit OR n:GPO DETACH DELETE n"
    )


def _load_gpo_graph(snapshot: ADSnapshot) -> dict[str, int]:
    ou_rows = [
        {
            "dn": ou["dn"],
            "name": ou["name"],
            "block_inheritance": ou.get("block_inheritance", False),
            "gpo_options": ou.get("gpo_options", 0),
        }
        for ou in snapshot.organizational_units
    ]
    if ou_rows:
        run_query(
            "UNWIND $rows AS r MERGE (o:OrganizationalUnit {dn: r.dn}) SET o += r",
            {"rows": ou_rows},
        )

    gpo_rows = [
        {
            "dn": g["dn"],
            "name": g.get("name") or g.get("display_name"),
            "guid": g.get("guid"),
            "display_name": g.get("display_name"),
        }
        for g in snapshot.gpos
        if g.get("dn")
    ]
    if gpo_rows:
        run_query(
            "UNWIND $rows AS r MERGE (g:GPO {dn: r.dn}) SET g += r",
            {"rows": gpo_rows},
        )

    link_rows = [
        {
            "ou_dn": link["container_dn"],
            "gpo_dn": link["gpo_dn"],
            "disabled": link.get("disabled", False),
            "enforced": link.get("enforced", False),
        }
        for link in snapshot.gpo_links
    ]
    if link_rows:
        run_query(
            "MATCH (:OrganizationalUnit)-[r:LINKED_TO]->(:GPO) DELETE r"
        )
        run_query(
            """
            UNWIND $rows AS r
            MATCH (o:OrganizationalUnit {dn: r.ou_dn}), (g:GPO {dn: r.gpo_dn})
            MERGE (o)-[l:LINKED_TO]->(g)
            SET l.disabled = r.disabled, l.enforced = r.enforced
            """,
            {"rows": link_rows},
        )

    return {
        "organizational_units": len(ou_rows),
        "gpos": len(gpo_rows),
        "gpo_links": len(link_rows),
    }


def _load_acl_edges(snapshot: ADSnapshot, user_key: dict, group_key: dict) -> int:
    all_key = {
        **user_key,
        **group_key,
        **{c["dn"]: c["sAMAccountName"] for c in snapshot.computers if c.get("sAMAccountName")},
    }
    acl_by_right: dict[str, list[dict]] = {}
    for e in snapshot.acl_edges:
        rel = _ACL_RIGHT_TO_REL.get(e["right"])
        if not rel or e["source_dn"] not in all_key or e["target_dn"] not in all_key:
            continue
        acl_by_right.setdefault(rel, []).append(
            {"s": all_key[e["source_dn"]], "t": all_key[e["target_dn"]]}
        )
    acl_count = 0
    for rel, rows in acl_by_right.items():
        run_query(
            f"UNWIND $rows AS r MATCH (s {{name: r.s}}), (t {{name: r.t}}) "
            f"MERGE (s)-[:{rel}]->(t)",
            {"rows": rows},
        )
        acl_count += len(rows)
    return acl_count


def _maybe_capture(snapshot_source: str, label: str | None, capture_snapshot: bool) -> None:
    if capture_snapshot:
        from app.services import snapshot as snapshot_service

        snapshot_service.capture(source=snapshot_source, label=label)


def load_snapshot(
    snapshot: ADSnapshot,
    *,
    replace: bool = True,
    capture_snapshot: bool = True,
    snapshot_source: str = "ldap",
) -> dict[str, int]:
    """Write a snapshot into Neo4j. Returns node/edge counts loaded."""
    if snapshot.sync_mode == "delta" and not replace:
        return apply_delta(snapshot, capture_snapshot=capture_snapshot, snapshot_source=snapshot_source)

    _create_constraints()
    if replace:
        clear_identity_graph()

    user_key = {u["dn"]: u["sAMAccountName"] for u in snapshot.users if u.get("sAMAccountName")}
    group_key = {g["dn"]: g["sAMAccountName"] for g in snapshot.groups if g.get("sAMAccountName")}

    user_rows = []
    for u in snapshot.users:
        if not u.get("sAMAccountName"):
            continue
        row = {"name": u["sAMAccountName"]}
        for prop in _USER_PROPS:
            row[prop] = u.get(prop)
        user_rows.append(row)
    if user_rows:
        run_query("UNWIND $rows AS r MERGE (u:User {name: r.name}) SET u += r", {"rows": user_rows})

    group_rows = [
        {
            "name": g["sAMAccountName"],
            "privileged": g.get("privileged", False),
            "tier1": g.get("tier1", False),
            "admin_count": g.get("admin_count", 0),
            "dn": g["dn"],
            "description": g.get("description"),
        }
        for g in snapshot.groups
        if g.get("sAMAccountName")
    ]
    if group_rows:
        run_query("UNWIND $rows AS r MERGE (g:Group {name: r.name}) SET g += r", {"rows": group_rows})

    computer_rows = [
        {
            "name": c["sAMAccountName"],
            "dn": c["dn"],
            "dns_host_name": c.get("dns_host_name"),
            "operating_system": c.get("operating_system"),
            "tier": c.get("tier"),
        }
        for c in snapshot.computers
        if c.get("sAMAccountName")
    ]
    if computer_rows:
        run_query("UNWIND $rows AS r MERGE (c:Computer {name: r.name}) SET c += r", {"rows": computer_rows})

    membership_rows = [
        {"u": user_key[m["user_dn"]], "g": group_key[m["group_dn"]]}
        for m in snapshot.user_memberships
        if m["user_dn"] in user_key and m["group_dn"] in group_key
    ]
    if membership_rows:
        run_query(
            "UNWIND $rows AS r MATCH (u:User {name: r.u}), (g:Group {name: r.g}) "
            "MERGE (u)-[:MEMBER_OF]->(g)",
            {"rows": membership_rows},
        )

    nesting_rows = [
        {"c": group_key[n["child_dn"]], "p": group_key[n["parent_dn"]]}
        for n in snapshot.group_nesting
        if n["child_dn"] in group_key and n["parent_dn"] in group_key
    ]
    if nesting_rows:
        run_query(
            "UNWIND $rows AS r MATCH (c:Group {name: r.c}), (p:Group {name: r.p}) "
            "MERGE (c)-[:MEMBER_OF]->(p)",
            {"rows": nesting_rows},
        )

    acl_count = _load_acl_edges(snapshot, user_key, group_key)
    gpo_counts = _load_gpo_graph(snapshot)

    loaded = {
        "users": len(user_rows),
        "groups": len(group_rows),
        "computers": len(computer_rows),
        "memberships": len(membership_rows),
        "group_nesting": len(nesting_rows),
        "acl_edges": acl_count,
        **gpo_counts,
        "sync_mode": snapshot.sync_mode,
    }

    _maybe_capture(snapshot_source, snapshot.collected_at or None, capture_snapshot)
    return loaded


def apply_delta(
    snapshot: ADSnapshot,
    *,
    capture_snapshot: bool = True,
    snapshot_source: str = "ldap",
) -> dict[str, int]:
    """Merge a partial USN delta into the existing graph without clearing it."""
    _create_constraints()

    user_key = {u["dn"]: u["sAMAccountName"] for u in snapshot.users if u.get("sAMAccountName")}
    group_key = {g["dn"]: g["sAMAccountName"] for g in snapshot.groups if g.get("sAMAccountName")}
    computer_key = {
        c["dn"]: c["sAMAccountName"] for c in snapshot.computers if c.get("sAMAccountName")
    }

    for u in snapshot.users:
        if not u.get("sAMAccountName"):
            continue
        row = {"name": u["sAMAccountName"]}
        for prop in _USER_PROPS:
            row[prop] = u.get(prop)
        run_query("MERGE (u:User {name: $name}) SET u += $props", {"name": row["name"], "props": row})
        run_query("MATCH (u:User {name: $name})-[r:MEMBER_OF]->() DELETE r", {"name": row["name"]})

    for g in snapshot.groups:
        if not g.get("sAMAccountName"):
            continue
        props = {
            "name": g["sAMAccountName"],
            "privileged": g.get("privileged", False),
            "tier1": g.get("tier1", False),
            "admin_count": g.get("admin_count", 0),
            "dn": g["dn"],
            "description": g.get("description"),
        }
        run_query("MERGE (g:Group {name: $name}) SET g += $props", {"name": props["name"], "props": props})
        run_query(
            "MATCH (u:User)-[r:MEMBER_OF]->(g:Group {name: $name}) DELETE r",
            {"name": props["name"]},
        )
        run_query(
            "MATCH (c:Group {name: $name})-[r:MEMBER_OF]->(:Group) DELETE r",
            {"name": props["name"]},
        )

    for c in snapshot.computers:
        if not c.get("sAMAccountName"):
            continue
        props = {
            "name": c["sAMAccountName"],
            "dn": c["dn"],
            "dns_host_name": c.get("dns_host_name"),
            "operating_system": c.get("operating_system"),
            "tier": c.get("tier"),
        }
        run_query("MERGE (c:Computer {name: $name}) SET c += $props", {"name": props["name"], "props": props})

    changed_names = sorted(set(user_key.values()) | set(group_key.values()) | set(computer_key.values()))
    for name in changed_names:
        run_query(
            """
            MATCH (n {name: $name})
            OPTIONAL MATCH (n)-[o]->()
            WHERE type(o) IN $acl_rels
            DELETE o
            """,
            {"name": name, "acl_rels": _ACL_REL_TYPES},
        )
        run_query(
            """
            MATCH (n {name: $name})
            OPTIONAL MATCH ()-[i]->(n)
            WHERE type(i) IN $acl_rels
            DELETE i
            """,
            {"name": name, "acl_rels": _ACL_REL_TYPES},
        )

    membership_rows = [
        {"u": user_key[m["user_dn"]], "g": group_key[m["group_dn"]]}
        for m in snapshot.user_memberships
        if m["user_dn"] in user_key and m["group_dn"] in group_key
    ]
    if membership_rows:
        run_query(
            "UNWIND $rows AS r MATCH (u:User {name: r.u}), (g:Group {name: r.g}) "
            "MERGE (u)-[:MEMBER_OF]->(g)",
            {"rows": membership_rows},
        )

    nesting_rows = [
        {"c": group_key[n["child_dn"]], "p": group_key[n["parent_dn"]]}
        for n in snapshot.group_nesting
        if n["child_dn"] in group_key and n["parent_dn"] in group_key
    ]
    if nesting_rows:
        run_query(
            "UNWIND $rows AS r MATCH (c:Group {name: r.c}), (p:Group {name: r.p}) "
            "MERGE (c)-[:MEMBER_OF]->(p)",
            {"rows": nesting_rows},
        )

    acl_count = _load_acl_edges(snapshot, user_key, group_key)
    gpo_counts = _load_gpo_graph(snapshot) if snapshot.organizational_units or snapshot.gpos else {
        "organizational_units": 0,
        "gpos": 0,
        "gpo_links": 0,
    }

    loaded = {
        "users": len(snapshot.users),
        "groups": len(snapshot.groups),
        "computers": len(snapshot.computers),
        "memberships": len(membership_rows),
        "group_nesting": len(nesting_rows),
        "acl_edges": acl_count,
        **gpo_counts,
        "sync_mode": "delta",
        "changed_objects": len(snapshot.changed_dns),
    }

    _maybe_capture(snapshot_source, f"delta-{snapshot.collected_at}", capture_snapshot)
    return loaded
