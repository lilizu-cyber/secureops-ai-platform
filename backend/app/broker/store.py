"""Neo4j persistence for the JIT broker: requests, grants, and the audit trail.

A grant is modelled as a JIT `MEMBER_OF` edge (User)-[:MEMBER_OF {jit:true, ...}]->
(Group) plus the `(:AccessRequest)` node that owns its lifecycle. This mirrors AD
expiring links: the edge carries `expires_at`, and the expiry sweep removes edges
whose TTL has elapsed. Audit events are append-only `(:AuditEvent)` nodes.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from app.broker.models import (
    AccessRequest,
    AuditEvent,
    Decision,
    PolicyDecision,
    RequestStatus,
)
from app.db.neo4j_client import run_query


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _parse(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _row_to_request(r: dict) -> AccessRequest:
    return AccessRequest(
        id=r["id"],
        requester=r["requester"],
        group=r["group"],
        justification=r.get("justification", ""),
        requested_ttl_minutes=int(r.get("requested_ttl_minutes", 0)),
        status=RequestStatus(r.get("status", "pending")),
        decision=Decision(r.get("decision", "deny")),
        decision_reasons=list(r.get("decision_reasons") or []),
        requester_risk_band=r.get("requester_risk_band", "UNKNOWN"),
        requester_risk_score=int(r.get("requester_risk_score", 0)),
        target_privileged=bool(r.get("target_privileged", False)),
        created_at=_parse(r.get("created_at")) or _now(),
        granted_at=_parse(r.get("granted_at")),
        expires_at=_parse(r.get("expires_at")),
        approver=r.get("approver"),
        closed_at=_parse(r.get("closed_at")),
    )


def create_request(
    requester: str, group: str, justification: str, requested_ttl: int,
    policy: PolicyDecision, status: RequestStatus,
) -> AccessRequest:
    request_id = f"req-{uuid.uuid4().hex[:8]}"
    run_query(
        """
        CREATE (r:AccessRequest {
            id: $id, requester: $requester, group: $group,
            justification: $justification, requested_ttl_minutes: $ttl,
            status: $status, decision: $decision, decision_reasons: $reasons,
            requester_risk_band: $band, requester_risk_score: $score,
            target_privileged: $priv, created_at: $created_at
        })
        """,
        {
            "id": request_id,
            "requester": requester,
            "group": group,
            "justification": justification,
            "ttl": requested_ttl,
            "status": status.value,
            "decision": policy.decision.value,
            "reasons": policy.reasons,
            "band": policy.requester_risk_band,
            "score": policy.requester_risk_score,
            "priv": policy.target_privileged,
            "created_at": _now().isoformat(),
        },
    )
    return get_request(request_id)


def get_request(request_id: str) -> AccessRequest | None:
    rows = run_query(
        "MATCH (r:AccessRequest {id: $id}) RETURN properties(r) AS r", {"id": request_id}
    )
    return _row_to_request(rows[0]["r"]) if rows else None


def list_requests(status: str | None = None) -> list[AccessRequest]:
    if status:
        rows = run_query(
            "MATCH (r:AccessRequest {status: $s}) RETURN properties(r) AS r "
            "ORDER BY r.created_at DESC",
            {"s": status},
        )
    else:
        rows = run_query(
            "MATCH (r:AccessRequest) RETURN properties(r) AS r ORDER BY r.created_at DESC"
        )
    return [_row_to_request(row["r"]) for row in rows]


def activate_grant(
    request_id: str, requester: str, group: str, ttl_minutes: int,
    approver: str | None,
) -> AccessRequest | None:
    """Create the time-boxed JIT membership edge and mark the request active."""
    granted = _now()
    expires = granted + timedelta(minutes=ttl_minutes)
    run_query(
        """
        MATCH (r:AccessRequest {id: $id})
        SET r.status = 'active', r.granted_at = $granted, r.expires_at = $expires,
            r.approver = $approver
        WITH r
        MATCH (u:User {name: $requester})
        MATCH (g:Group {name: $group})
        MERGE (u)-[m:MEMBER_OF {jit: true, request_id: $id}]->(g)
        SET m.granted_at = $granted, m.expires_at = $expires
        """,
        {
            "id": request_id,
            "requester": requester,
            "group": group,
            "granted": granted.isoformat(),
            "expires": expires.isoformat(),
            "approver": approver,
        },
    )
    return get_request(request_id)


def close_request(request_id: str, status: RequestStatus, approver: str | None = None
                  ) -> AccessRequest | None:
    """Deny/revoke/expire: drop any JIT edge for this request and close it out."""
    run_query(
        """
        MATCH (r:AccessRequest {id: $id})
        SET r.status = $status, r.closed_at = $closed_at,
            r.approver = coalesce($approver, r.approver)
        WITH r
        OPTIONAL MATCH ()-[m:MEMBER_OF {request_id: $id}]->()
        DELETE m
        """,
        {
            "id": request_id,
            "status": status.value,
            "closed_at": _now().isoformat(),
            "approver": approver,
        },
    )
    return get_request(request_id)


def expire_due_grants() -> list[str]:
    """Revoke JIT edges past their TTL; mark their requests expired. Returns ids."""
    now = _now().isoformat()
    rows = run_query(
        """
        MATCH (r:AccessRequest {status: 'active'})
        WHERE r.expires_at IS NOT NULL AND r.expires_at <= $now
        SET r.status = 'expired', r.closed_at = $now
        RETURN collect(r.id) AS ids
        """,
        {"now": now},
    )
    ids = list(rows[0]["ids"]) if rows and rows[0].get("ids") else []
    if ids:
        run_query(
            "MATCH ()-[m:MEMBER_OF]->() WHERE m.jit = true AND m.request_id IN $ids "
            "DELETE m",
            {"ids": ids},
        )
    return ids


# --- Audit trail ---
def add_audit(request_id: str, action: str, actor: str, detail: str) -> None:
    run_query(
        """
        MATCH (r:AccessRequest {id: $rid})
        CREATE (e:AuditEvent {
            id: $id, request_id: $rid, action: $action,
            actor: $actor, detail: $detail, at: $at
        })
        MERGE (r)-[:AUDIT]->(e)
        """,
        {
            "id": f"aud-{uuid.uuid4().hex[:8]}",
            "rid": request_id,
            "action": action,
            "actor": actor,
            "detail": detail,
            "at": _now().isoformat(),
        },
    )


def list_audit(request_id: str | None = None) -> list[AuditEvent]:
    if request_id:
        rows = run_query(
            "MATCH (e:AuditEvent {request_id: $rid}) RETURN properties(e) AS e "
            "ORDER BY e.at ASC",
            {"rid": request_id},
        )
    else:
        rows = run_query(
            "MATCH (e:AuditEvent) RETURN properties(e) AS e ORDER BY e.at DESC LIMIT 200"
        )
    out: list[AuditEvent] = []
    for row in rows:
        e = row["e"]
        out.append(
            AuditEvent(
                id=e["id"],
                request_id=e["request_id"],
                action=e["action"],
                actor=e["actor"],
                detail=e.get("detail", ""),
                at=_parse(e.get("at")) or _now(),
            )
        )
    return out
