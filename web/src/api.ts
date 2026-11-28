import type {
  AccessRequest,
  AdSyncState,
  Alert,
  AttackPath,
  AuditEvent,
  BlastRadius,
  CatalogEntry,
  CertCampaign,
  CertItem,
  ComplianceControl,
  DriftReport,
  GovernanceProposal,
  GpoExposure,
  GraphSnapshot,
  Health,
  Principal,
  RiskScore,
  RoleMiningResult,
} from "./types";

// Requests go through the Vite dev proxy (/api -> http://localhost:8000).
const BASE = "/api";

async function get<T>(path: string): Promise<T> {
  const res = await fetch(`${BASE}${path}`);
  if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
  return res.json() as Promise<T>;
}

async function post<T>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(`${BASE}${path}`, {
    method: "POST",
    headers: body === undefined ? undefined : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const j = (await res.json()) as { detail?: string };
      if (j?.detail) detail = j.detail;
    } catch {
      /* ignore */
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => get<Health>("/health"),
  alerts: () => get<Alert[]>("/alerts"),
  triageAlert: (id: string) => post<Alert>(`/alerts/${id}/triage`),
  principals: () => get<Principal[]>("/graph/principals"),
  risk: (name: string) => get<RiskScore>(`/graph/principals/${encodeURIComponent(name)}/risk`),
  blastRadius: (name: string) =>
    get<BlastRadius>(`/graph/principals/${encodeURIComponent(name)}/blast-radius`),
  governanceProposal: (useLlm = true) =>
    get<GovernanceProposal>(
      `/agents/restructuring/proposal?use_llm=${useLlm}&max_tokens=4000`,
    ),
  attackPaths: (principal?: string) =>
    get<AttackPath[]>(
      `/graph/attack-paths?limit=200${
        principal ? `&principal=${encodeURIComponent(principal)}` : ""
      }`,
    ),
  roleMining: (minSupport = 2) =>
    get<RoleMiningResult>(`/agents/role-mining/candidates?min_support=${minSupport}`),
  brokerCatalog: () => get<CatalogEntry[]>("/broker/catalog"),
  brokerRequests: (status?: string) =>
    get<AccessRequest[]>(`/broker/requests${status ? `?status=${status}` : ""}`),
  brokerSubmit: (body: {
    requester: string;
    group: string;
    justification: string;
    ttl_minutes: number;
  }) => post<AccessRequest>("/broker/requests", body),
  brokerDecide: (id: string, approver: string, approve: boolean, note?: string) =>
    post<AccessRequest>(`/broker/requests/${id}/decision`, { approver, approve, note }),
  brokerRevoke: (id: string, approver: string, note?: string) =>
    post<AccessRequest>(`/broker/requests/${id}/revoke`, { approver, approve: false, note }),
  brokerAudit: (requestId?: string) =>
    get<AuditEvent[]>(`/broker/audit${requestId ? `?request_id=${requestId}` : ""}`),
  certCampaigns: () => get<CertCampaign[]>("/certification/campaigns"),
  certCreate: (name: string) =>
    post<CertCampaign>("/certification/campaigns", { name }),
  certItems: (id: string) => get<CertItem[]>(`/certification/campaigns/${id}/items`),
  certDecide: (
    campaignId: string,
    itemId: string,
    reviewer: string,
    approve: boolean,
    note?: string,
  ) =>
    post<CertItem>(
      `/certification/campaigns/${campaignId}/items/${itemId}/decision`,
      { reviewer, approve, note },
    ),
  certEvidence: (id: string) =>
    get<ComplianceControl[]>(`/certification/campaigns/${id}/evidence`),
  timelineSnapshots: () => get<GraphSnapshot[]>("/timeline/snapshots"),
  timelineDrift: (fromId?: string, toId?: string) => {
    const params = new URLSearchParams();
    if (fromId) params.set("from", fromId);
    if (toId) params.set("to", toId);
    const q = params.toString();
    return get<DriftReport>(`/timeline/drift${q ? `?${q}` : ""}`);
  },
  timelinePrincipal: (name: string) =>
    get<{ principal: string; entries: { snapshot_id: string; collected_at: string; groups: string[]; privileged_groups: string[] }[] }>(
      `/timeline/principals/${encodeURIComponent(name)}`,
    ),
  gpoExposure: () => get<GpoExposure[]>("/gpo/exposure"),
  gpoSyncState: () => get<AdSyncState | null>("/gpo/sync-state"),
};
