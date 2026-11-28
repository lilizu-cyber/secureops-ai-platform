"""Pydantic models for the JIT access broker."""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field


class RequestStatus(str, Enum):
    pending = "pending"        # awaiting human approval
    active = "active"          # granted, membership live
    denied = "denied"          # policy or approver rejected
    expired = "expired"        # TTL elapsed, membership revoked
    revoked = "revoked"        # manually revoked before TTL


class Decision(str, Enum):
    auto_approve = "auto_approve"   # policy allows immediate grant
    needs_approval = "needs_approval"
    deny = "deny"


class PolicyDecision(BaseModel):
    decision: Decision
    reasons: list[str]                       # human-readable rule outcomes
    allowed_ttl_minutes: int                 # TTL after policy caps applied
    requester_risk_band: str = "UNKNOWN"
    requester_risk_score: int = 0
    target_privileged: bool = False


class AccessRequestCreate(BaseModel):
    requester: str = Field(description="Admin account requesting access (sAMAccountName)")
    group: str = Field(description="Privileged group being requested")
    justification: str = Field(min_length=3, description="Why access is needed")
    ttl_minutes: int = Field(default=60, ge=1, le=1440)


class AccessRequest(BaseModel):
    id: str
    requester: str
    group: str
    justification: str
    requested_ttl_minutes: int
    status: RequestStatus
    decision: Decision
    decision_reasons: list[str]
    requester_risk_band: str
    requester_risk_score: int
    target_privileged: bool
    created_at: datetime
    # Populated once a grant is active:
    granted_at: datetime | None = None
    expires_at: datetime | None = None
    approver: str | None = None
    closed_at: datetime | None = None


class ApprovalRequest(BaseModel):
    approver: str = Field(description="Who is approving/denying")
    approve: bool
    note: str | None = None


class AuditEvent(BaseModel):
    id: str
    request_id: str
    action: str            # requested | decided | approved | denied | granted | revoked | expired
    actor: str             # who caused the event (requester, approver, or 'system')
    detail: str
    at: datetime


class CatalogEntry(BaseModel):
    group: str
    privileged: bool
    tier: str              # "Tier 0" | "standard"
    member_count: int
    max_ttl_minutes: int
    description: str | None = None
