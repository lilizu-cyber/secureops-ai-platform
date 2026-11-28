"""Alert persistence in Neo4j.

Alerts are stored as (:Alert) nodes linked to their actor (:User) so the graph remains the
single source of truth. The runbook is serialised to JSON on the node when triaged.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime

from app.db.neo4j_client import run_query
from app.models import Alert, IdentityEvent, Runbook, Severity


def _row_to_alert(row: dict) -> Alert:
    a = row["a"]
    runbook = None
    if a.get("runbook_json"):
        try:
            runbook = Runbook(**json.loads(a["runbook_json"]))
        except Exception:
            runbook = None
    return Alert(
        id=a["id"],
        title=a["title"],
        event_type=a["event_type"],
        actor=a["actor"],
        severity=Severity(a.get("severity", "medium")),
        risk_score=int(a.get("risk_score", 0)),
        created_at=datetime.fromisoformat(a["created_at"]),
        triaged=bool(a.get("triaged", False)),
        runbook=runbook,
        triage_engine=a.get("triage_engine"),
    )


def create_alert_from_event(event: IdentityEvent, severity: Severity, risk_score: int) -> Alert:
    alert_id = f"alert-{uuid.uuid4().hex[:8]}"
    title = (
        f"{event.event_type.replace('_', ' ').title()}: {event.actor}"
        + (f" -> {event.target}" if event.target else "")
    )
    created = event.occurred_at.isoformat()
    run_query(
        """
        MERGE (a:Alert {id: $id})
        SET a.title = $title, a.event_type = $event_type, a.actor = $actor,
            a.target = $target, a.severity = $severity, a.risk_score = $risk_score,
            a.created_at = $created_at, a.triaged = false, a.raw_json = $raw_json
        WITH a
        OPTIONAL MATCH (u:User {name: $actor})
        FOREACH (_ IN CASE WHEN u IS NULL THEN [] ELSE [1] END |
            MERGE (u)-[:TRIGGERED]->(a))
        """,
        {
            "id": alert_id,
            "title": title,
            "event_type": event.event_type,
            "actor": event.actor,
            "target": event.target,
            "severity": severity.value,
            "risk_score": risk_score,
            "created_at": created,
            "raw_json": json.dumps(event.raw),
        },
    )
    return get_alert(alert_id)


def list_alerts() -> list[Alert]:
    rows = run_query(
        "MATCH (a:Alert) RETURN a ORDER BY a.risk_score DESC, a.created_at DESC"
    )
    return [_row_to_alert(r) for r in rows]


def get_alert(alert_id: str) -> Alert | None:
    rows = run_query("MATCH (a:Alert {id: $id}) RETURN a", {"id": alert_id})
    return _row_to_alert(rows[0]) if rows else None


def save_triage(alert_id: str, runbook: Runbook, severity: Severity, engine: str) -> Alert | None:
    run_query(
        """
        MATCH (a:Alert {id: $id})
        SET a.triaged = true, a.runbook_json = $runbook_json,
            a.severity = $severity, a.triage_engine = $engine
        """,
        {
            "id": alert_id,
            "runbook_json": runbook.model_dump_json(),
            "severity": severity.value,
            "engine": engine,
        },
    )
    return get_alert(alert_id)


def get_event_for_alert(alert_id: str) -> IdentityEvent | None:
    rows = run_query("MATCH (a:Alert {id: $id}) RETURN a", {"id": alert_id})
    if not rows:
        return None
    a = rows[0]["a"]
    raw = {}
    if a.get("raw_json"):
        try:
            raw = json.loads(a["raw_json"])
        except Exception:
            raw = {}
    return IdentityEvent(
        source="active_directory",
        event_type=a["event_type"],
        actor=a["actor"],
        target=a.get("target"),
        raw=raw,
        occurred_at=datetime.fromisoformat(a["created_at"]),
    )
