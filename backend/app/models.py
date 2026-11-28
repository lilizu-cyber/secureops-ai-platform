"""Pydantic models shared across the API."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class IdentityEvent(BaseModel):
    """A raw identity/security event forwarded by a collector (or seeded)."""

    source: str = Field(description="Originating system, e.g. 'active_directory'")
    event_type: str = Field(description="e.g. 'privilege_escalation', 'dcsync', 'impossible_travel'")
    actor: str = Field(description="The user / principal involved (sAMAccountName)")
    target: str | None = Field(default=None, description="Affected object, if any")
    raw: dict = Field(default_factory=dict, description="Original event payload")
    occurred_at: datetime = Field(default_factory=_utcnow)


class Runbook(BaseModel):
    summary: str
    why_it_matters: str
    blast_radius_summary: str
    steps: list[str]


class Alert(BaseModel):
    id: str
    title: str
    event_type: str
    actor: str
    severity: Severity
    risk_score: int = Field(ge=0, le=100)
    created_at: datetime
    triaged: bool = False
    runbook: Runbook | None = None
    triage_engine: str | None = Field(
        default=None, description="'claude' or 'fallback'"
    )


class TriageResult(BaseModel):
    alert: Alert
    engine: str


class BlastRadiusNode(BaseModel):
    id: str
    label: str
    kind: str  # User | Group | Computer | Application | Permission
    sensitive: bool = False


class BlastRadiusEdge(BaseModel):
    source: str
    target: str
    type: str


class BlastRadius(BaseModel):
    root: str
    reachable_count: int
    sensitive_count: int
    nodes: list[BlastRadiusNode]
    edges: list[BlastRadiusEdge]


class RiskScore(BaseModel):
    principal: str
    score: int = Field(ge=0, le=100)
    risk_band: str = Field(
        default="LOW",
        description="IAM rubric band: CRITICAL / HIGH / MEDIUM / LOW",
    )
    factors: list[str]
    blast_radius_size: int
    sensitive_reachable: int


class AttackPathStep(BaseModel):
    source: str
    target: str
    type: str  # relationship type, e.g. FORCE_CHANGE_PASSWORD, MEMBER_OF, CAN_DCSYNC
    acl: bool = False  # True if this edge is an ACL-derived takeover edge


class AttackPath(BaseModel):
    source: str
    target: str
    target_kind: str
    target_reason: str  # why the target is sensitive (Tier 0 group, DC, etc.)
    target_tier: int | None = None  # 0 = identity tier, 1 = crown-jewel app/server
    length: int
    acl_edges: int  # number of ACL takeover edges on the path
    rights: list[str]  # distinct dangerous rights used along the path
    steps: list[AttackPathStep]


# --- Wave 2: timeline snapshots & drift --------------------------------------
class SnapshotMembership(BaseModel):
    user: str
    group: str
    privileged: bool = False
    jit: bool = False


class GraphSnapshot(BaseModel):
    id: str
    collected_at: datetime
    source: str
    label: str | None = None
    membership_count: int
    privileged_membership_count: int


class SnapshotDetail(GraphSnapshot):
    memberships: list[SnapshotMembership]


class MembershipDriftEvent(BaseModel):
    user: str
    group: str
    privileged: bool
    change: str  # added | removed
    from_snapshot_id: str
    to_snapshot_id: str


class DriftReport(BaseModel):
    from_snapshot: GraphSnapshot
    to_snapshot: GraphSnapshot
    added: list[SnapshotMembership]
    removed: list[SnapshotMembership]
    privileged_added: list[SnapshotMembership]
    privileged_removed: list[SnapshotMembership]
    events: list[MembershipDriftEvent]


class PrincipalTimelineEntry(BaseModel):
    snapshot_id: str
    collected_at: datetime
    groups: list[str]
    privileged_groups: list[str]


class PrincipalTimeline(BaseModel):
    principal: str
    entries: list[PrincipalTimelineEntry]


# --- Wave 2: exportable reports ----------------------------------------------
class RiskPostureEntry(BaseModel):
    principal: str
    display_name: str | None = None
    enabled: bool
    score: int
    risk_band: str
    factors: list[str]
    priv_groups: int


class RiskPostureReport(BaseModel):
    generated_at: datetime
    total_principals: int
    by_band: dict[str, int]
    entries: list[RiskPostureEntry]


class AttackPathsReport(BaseModel):
    generated_at: datetime
    path_count: int
    paths: list[AttackPath]


class InventoryReport(BaseModel):
    generated_at: datetime
    user_count: int
    group_count: int
    computer_count: int
    privileged_memberships: list[SnapshotMembership]
    standing_privileged_accounts: list[str]


class FullEvidenceReport(BaseModel):
    generated_at: datetime
    mvp_mode: str
    risk_posture: RiskPostureReport
    attack_paths: AttackPathsReport
    inventory: InventoryReport
    drift: DriftReport | None = None


# --- Wave 2: GPO link enumeration --------------------------------------------
class GpoLinkSummary(BaseModel):
    container_dn: str
    container_name: str
    gpo_dn: str
    gpo_name: str
    gpo_guid: str | None = None
    enforced: bool = False
    disabled: bool = False


class GpoExposure(BaseModel):
    container_dn: str
    container_name: str
    gpo_name: str
    gpo_guid: str | None = None
    enforced: bool = False
    disabled: bool = False
    user_count: int
    computer_count: int
    sample_users: list[str] = Field(default_factory=list)
    sample_computers: list[str] = Field(default_factory=list)


class AdSyncState(BaseModel):
    last_usn: int
    domain: str
    highest_usn: int | None = None
    updated_at: datetime | None = None


# --- Access certification (Wave 4+ — deferred) -------------------------------
class CertItem(BaseModel):
    id: str
    campaign_id: str
    principal: str
    group: str
    tier: str                      # "Tier 0" | "standard"
    risk_band: str
    risk_score: int
    standing: bool                 # True = permanent membership, False = JIT
    enabled: bool
    last_logon_days: int | None = None
    recommendation: str            # KEEP | REVIEW | REVOKE
    reason: str
    decision: str | None = None    # certified | revoked (None = pending)
    reviewer: str | None = None
    note: str | None = None
    decided_at: datetime | None = None


class CertCampaign(BaseModel):
    id: str
    name: str
    scope: str
    status: str                    # open | complete
    created_at: datetime
    total_items: int
    decided_items: int
    revoked_items: int


class ComplianceControl(BaseModel):
    framework: str                 # DORA | NIS2 | ISO 27001 | SOC 2 | HIPAA | PCI DSS
    control: str
    title: str
    status: str                    # satisfied | in_progress | attention
    detail: str


class CertDecision(BaseModel):
    reviewer: str = Field(min_length=1)
    approve: bool                  # True = certify/keep, False = revoke
    note: str | None = None


class CertCampaignCreate(BaseModel):
    name: str = Field(min_length=1)
