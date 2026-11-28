"""Load the synthetic AD into Neo4j and generate demo alerts.

Run with:  python -m app.seed.seed_graph
"""

from __future__ import annotations

from app.db.neo4j_client import close_driver, run_query, verify_connectivity
from app.models import IdentityEvent
from app.seed import synthetic_ad as data
from app.services import store
from app.services.triage import triage_event

# Demo events that become triaged alerts in the dashboard feed.
DEMO_EVENTS = [
    IdentityEvent(
        source="active_directory",
        event_type="privilege_escalation",
        actor="bsmith",
        target="IT Admins",
        raw={"change": "added to group", "group": "IT Admins", "ticket": None,
             "outside_change_window": True},
    ),
    IdentityEvent(
        source="active_directory",
        event_type="dcsync",
        actor="aadmin",
        target="DC01",
        raw={"right": "DS-Replication-Get-Changes", "host": "WS-MLEE"},
    ),
    IdentityEvent(
        source="okta",
        event_type="impossible_travel",
        actor="dfin",
        target="Finance Portal",
        raw={"location_a": "Frankfurt, DE", "location_b": "Manila, PH", "minutes_apart": 22},
    ),
    IdentityEvent(
        source="active_directory",
        event_type="kerberoasting",
        actor="svc_sql",
        target="SQL01",
        raw={"spn_enumeration": True, "tgs_requests": 14},
    ),
]


def clear() -> None:
    run_query("MATCH (n) DETACH DELETE n")


def create_constraints() -> None:
    for label in ("User", "Group", "Application", "Computer", "Permission", "Alert"):
        run_query(
            f"CREATE CONSTRAINT {label.lower()}_name IF NOT EXISTS "
            f"FOR (n:{label}) REQUIRE n.name IS UNIQUE"
        )


def load_graph() -> None:
    run_query(
        "UNWIND $rows AS r MERGE (u:User {name: r.name}) "
        "SET u.display_name = r.display_name, u.enabled = r.enabled",
        {"rows": [{"name": n, "display_name": d, "enabled": e} for n, d, e in data.USERS]},
    )
    # Enrich users with account attributes (Wave 1 / restructuring inputs).
    attr_rows = [{"name": name, **attrs} for name, attrs in data.USER_ATTRS.items()]
    run_query(
        "UNWIND $rows AS r MATCH (u:User {name: r.name}) SET u += r",
        {"rows": attr_rows},
    )
    run_query(
        "UNWIND $rows AS r MERGE (g:Group {name: r.name}) "
        "SET g.scope = r.scope, g.privileged = r.privileged",
        {"rows": [{"name": n, "scope": s, "privileged": p} for n, s, p in data.GROUPS]},
    )
    run_query(
        "UNWIND $rows AS r MERGE (a:Application {name: r.name}) SET a.sensitivity = r.sensitivity",
        {"rows": [{"name": n, "sensitivity": s} for n, s in data.APPLICATIONS]},
    )
    run_query(
        "UNWIND $rows AS r MERGE (p:Permission {name: r.name}) SET p.sensitive = r.sensitive",
        {"rows": [{"name": n, "sensitive": s} for n, s in data.PERMISSIONS]},
    )
    run_query(
        "UNWIND $rows AS r MERGE (c:Computer {name: r.name}) SET c.tier = r.tier",
        {"rows": [{"name": n, "tier": t} for n, t in data.COMPUTERS]},
    )

    run_query(
        "UNWIND $rows AS r MATCH (u:User {name: r.u}), (g:Group {name: r.g}) MERGE (u)-[:MEMBER_OF]->(g)",
        {"rows": [{"u": u, "g": g} for u, g in data.USER_MEMBERSHIPS]},
    )
    run_query(
        "UNWIND $rows AS r MATCH (c:Group {name: r.c}), (p:Group {name: r.p}) MERGE (c)-[:MEMBER_OF]->(p)",
        {"rows": [{"c": c, "p": p} for c, p in data.GROUP_NESTING]},
    )
    run_query(
        "UNWIND $rows AS r MATCH (g:Group {name: r.g}), (a:Application {name: r.a}) MERGE (g)-[:HAS_ACCESS]->(a)",
        {"rows": [{"g": g, "a": a} for g, a in data.GROUP_APP_ACCESS]},
    )
    run_query(
        "UNWIND $rows AS r MATCH (g:Group {name: r.g}), (p:Permission {name: r.p}) MERGE (g)-[:GRANTS]->(p)",
        {"rows": [{"g": g, "p": p} for g, p in data.GROUP_PERMISSIONS]},
    )
    run_query(
        """
        UNWIND $rows AS r
        MATCH (p) WHERE p.name = r.p AND (p:User OR p:Group)
        MATCH (c:Computer {name: r.c})
        MERGE (p)-[:ADMIN_OF]->(c)
        """,
        {"rows": [{"p": p, "c": c} for p, c in data.ADMIN_OF]},
    )


def load_alerts() -> None:
    for event in DEMO_EVENTS:
        runbook, severity, risk_score, engine = triage_event(event)
        alert = store.create_alert_from_event(event, severity, risk_score)
        store.save_triage(alert.id, runbook, severity, engine)


def main() -> None:
    if not verify_connectivity():
        raise SystemExit(
            "Cannot reach Neo4j. Start it with `docker compose up -d` in /infra and check .env."
        )
    print("Clearing existing graph...")
    clear()
    print("Creating constraints...")
    create_constraints()
    print("Loading synthetic AD...")
    load_graph()
    print("Generating + triaging demo alerts...")
    load_alerts()

    users = run_query("MATCH (u:User) RETURN count(u) AS c")[0]["c"]
    groups = run_query("MATCH (g:Group) RETURN count(g) AS c")[0]["c"]
    alerts = run_query("MATCH (a:Alert) RETURN count(a) AS c")[0]["c"]
    print(f"Done. Users={users}, Groups={groups}, Alerts={alerts}.")
    close_driver()


if __name__ == "__main__":
    main()
