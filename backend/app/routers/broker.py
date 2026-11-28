"""JIT access broker endpoints (Wave 4 — deferred).

Request -> policy decision -> time-boxed grant -> expiry, with a full audit trail.
The expiry sweep runs on every list so grants past TTL are revoked without a
separate scheduler in this MVP.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.broker import broker
from app.broker.models import (
    AccessRequest,
    AccessRequestCreate,
    ApprovalRequest,
    AuditEvent,
    CatalogEntry,
)

router = APIRouter(prefix="/broker", tags=["broker"])


@router.get("/catalog", response_model=list[CatalogEntry])
def catalog() -> list[CatalogEntry]:
    """Requestable privileged groups (the JIT request catalog)."""
    return broker.build_catalog()


@router.post("/requests", response_model=AccessRequest)
def create_request(body: AccessRequestCreate) -> AccessRequest:
    try:
        return broker.submit_request(
            body.requester, body.group, body.justification, body.ttl_minutes
        )
    except broker.BrokerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/requests", response_model=list[AccessRequest])
def list_requests(
    status: str | None = Query(None, description="pending|active|denied|expired|revoked"),
) -> list[AccessRequest]:
    broker.run_expiry_sweep()  # keep state honest on every poll
    from app.broker import store

    return store.list_requests(status)


@router.get("/requests/{request_id}", response_model=AccessRequest)
def get_request(request_id: str) -> AccessRequest:
    from app.broker import store

    req = store.get_request(request_id)
    if req is None:
        raise HTTPException(status_code=404, detail="Request not found")
    return req


@router.post("/requests/{request_id}/decision", response_model=AccessRequest)
def decide(request_id: str, body: ApprovalRequest) -> AccessRequest:
    try:
        return broker.decide_request(request_id, body.approver, body.approve, body.note)
    except broker.BrokerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/requests/{request_id}/revoke", response_model=AccessRequest)
def revoke(request_id: str, body: ApprovalRequest) -> AccessRequest:
    try:
        return broker.revoke_request(request_id, body.approver, body.note)
    except broker.BrokerError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/expire", response_model=list[str])
def expire() -> list[str]:
    """Force an expiry sweep; returns the request ids that were expired."""
    return broker.run_expiry_sweep()


@router.get("/audit", response_model=list[AuditEvent])
def audit(
    request_id: str | None = Query(None, description="Filter to one request"),
) -> list[AuditEvent]:
    from app.broker import store

    return store.list_audit(request_id)
