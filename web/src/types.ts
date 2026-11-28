export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Runbook {
  summary: string;
  why_it_matters: string;
  blast_radius_summary: string;
  steps: string[];
}

export interface Alert {
  id: string;
  title: string;
  event_type: string;
  actor: string;
  severity: Severity;
  risk_score: number;
  created_at: string;
  triaged: boolean;
  runbook: Runbook | null;
  triage_engine: string | null;
}

export interface Principal {
  name: string;
  display_name: string;
  enabled: boolean;
  group_count: number;
  priv_groups: number;
}

export interface RiskScore {
  principal: string;
  score: number;
  risk_band: string;
  factors: string[];
  blast_radius_size: number;
  sensitive_reachable: number;
}

export interface BlastRadiusNode {
  id: string;
  label: string;
  kind: string;
  sensitive: boolean;
}

export interface BlastRadiusEdge {
  source: string;
  target: string;
  type: string;
}

export interface BlastRadius {
  root: string;
  reachable_count: number;
  sensitive_count: number;
  nodes: BlastRadiusNode[];
  edges: BlastRadiusEdge[];
}

export interface Health {
  status: string;
  mvp_mode: string;
  neo4j_connected: boolean;
  triage_engine: string;
  version: string;
  features: FeatureFlags;
}

export interface FeatureFlags {
  governance_restructuring: boolean;
  role_mining: boolean;
  broker: boolean;
  certification: boolean;
}

export interface GraphSnapshot {
  id: string;
  collected_at: string;
  source: string;
  label: string | null;
  membership_count: number;
  privileged_membership_count: number;
}

export interface SnapshotMembership {
  user: string;
  group: string;
  privileged: boolean;
  jit: boolean;
}

export interface MembershipDriftEvent {
  user: string;
  group: string;
  privileged: boolean;
  change: string;
  from_snapshot_id: string;
  to_snapshot_id: string;
}

export interface DriftReport {
  from_snapshot: GraphSnapshot;
  to_snapshot: GraphSnapshot;
  added: SnapshotMembership[];
  removed: SnapshotMembership[];
  privileged_added: SnapshotMembership[];
  privileged_removed: SnapshotMembership[];
  events: MembershipDriftEvent[];
}

export interface AdSyncState {
  last_usn: number;
  domain: string;
  highest_usn: number | null;
  updated_at: string | null;
}

export interface GpoExposure {
  container_dn: string;
  container_name: string;
  gpo_name: string;
  gpo_guid: string | null;
  enforced: boolean;
  disabled: boolean;
  user_count: number;
  computer_count: number;
  sample_users: string[];
  sample_computers: string[];
}

export interface GovernanceFinding {
  finding_id: string;
  rule: string;
  priority: string;
  subject: string;
  current_state: string;
  risk: string;
  proposed_state: string;
  owner: string;
  rollback: string;
}

export interface GovernanceCounts {
  users: number;
  groups: number;
  service_accounts: number;
  applications: number;
  computers: number;
  privileged_accounts: number;
}

export interface GovernanceProposal {
  engine: string;
  generated_at: string;
  counts: GovernanceCounts;
  findings: GovernanceFinding[];
  proposal_markdown: string;
}

export interface AttackPathStep {
  source: string;
  target: string;
  type: string;
  acl: boolean;
}

export interface AttackPath {
  source: string;
  target: string;
  target_kind: string;
  target_reason: string;
  target_tier: number | null;
  length: number;
  acl_edges: number;
  rights: string[];
  steps: AttackPathStep[];
}

export interface RoleException {
  user: string;
  extra_entitlements: string[];
}

export interface CandidateRole {
  role_id: string;
  proposed_name: string;
  dominant_department: string | null;
  dominant_title: string | null;
  confidence: number;
  status: string; // CONFIRMED | REVIEW | FLAGGED
  tier: string; // T1 | T2
  entitlements: string[];
  member_count: number;
  members: string[];
  privileged: boolean;
  exceptions: RoleException[];
  rationale: string;
}

export interface RoleMiningResult {
  users: number;
  entitlements: number;
  candidate_roles: number;
  coverage: number;
  min_support: number;
  roles: CandidateRole[];
}

export interface CatalogEntry {
  group: string;
  privileged: boolean;
  tier: string;
  member_count: number;
  max_ttl_minutes: number;
  description: string | null;
}

export type RequestStatus = "pending" | "active" | "denied" | "expired" | "revoked";
export type Decision = "auto_approve" | "needs_approval" | "deny";

export interface AccessRequest {
  id: string;
  requester: string;
  group: string;
  justification: string;
  requested_ttl_minutes: number;
  status: RequestStatus;
  decision: Decision;
  decision_reasons: string[];
  requester_risk_band: string;
  requester_risk_score: number;
  target_privileged: boolean;
  created_at: string;
  granted_at: string | null;
  expires_at: string | null;
  approver: string | null;
  closed_at: string | null;
}

export interface AuditEvent {
  id: string;
  request_id: string;
  action: string;
  actor: string;
  detail: string;
  at: string;
}

// --- Access certification (Wave 4+ — deferred) ---
export interface CertItem {
  id: string;
  campaign_id: string;
  principal: string;
  group: string;
  tier: string;
  risk_band: string;
  risk_score: number;
  standing: boolean;
  enabled: boolean;
  last_logon_days: number | null;
  recommendation: string; // KEEP | REVIEW | REVOKE
  reason: string;
  decision: string | null; // certified | revoked
  reviewer: string | null;
  note: string | null;
  decided_at: string | null;
}

export interface CertCampaign {
  id: string;
  name: string;
  scope: string;
  status: string; // open | complete
  created_at: string;
  total_items: number;
  decided_items: number;
  revoked_items: number;
}

export interface ComplianceControl {
  framework: string;
  control: string;
  title: string;
  status: string; // satisfied | in_progress | attention
  detail: string;
}
