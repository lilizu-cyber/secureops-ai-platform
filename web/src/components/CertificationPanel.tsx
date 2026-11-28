import { useEffect, useState } from "react";
import { api } from "../api";
import type { CertCampaign, CertItem, ComplianceControl } from "../types";

const REVIEWER = "reviewer@secureops";

function recClass(rec: string): string {
  if (rec === "REVOKE") return "critical";
  if (rec === "REVIEW") return "medium";
  return "low"; // KEEP
}

function bandClass(band: string): string {
  if (band === "CRITICAL" || band === "HIGH") return "high";
  if (band === "MEDIUM") return "medium";
  return "low";
}

function evidenceClass(status: string): string {
  if (status === "satisfied") return "low";
  if (status === "in_progress") return "medium";
  return "high"; // attention
}

export function CertificationPanel() {
  const [campaigns, setCampaigns] = useState<CertCampaign[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [items, setItems] = useState<CertItem[]>([]);
  const [evidence, setEvidence] = useState<ComplianceControl[]>([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("Q3 Privileged Access Review");

  async function loadCampaigns() {
    setLoading(true);
    setError(null);
    try {
      const list = await api.certCampaigns();
      setCampaigns(list);
      if (list.length > 0 && !selected) await selectCampaign(list[0].id);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }

  async function selectCampaign(id: string) {
    setSelected(id);
    setError(null);
    try {
      const [it, ev] = await Promise.all([api.certItems(id), api.certEvidence(id)]);
      setItems(it);
      setEvidence(ev);
    } catch (e) {
      setError(String(e));
    }
  }

  async function refreshSelected() {
    const list = await api.certCampaigns();
    setCampaigns(list);
    if (selected) await selectCampaign(selected);
  }

  async function create() {
    setBusy(true);
    setError(null);
    try {
      const c = await api.certCreate(name.trim() || "Privileged Access Review");
      await loadCampaigns();
      await selectCampaign(c.id);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  async function decide(item: CertItem, approve: boolean) {
    setBusy(true);
    setError(null);
    try {
      await api.certDecide(item.campaign_id, item.id, REVIEWER, approve);
      await refreshSelected();
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    void loadCampaigns();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const current = campaigns.find((c) => c.id === selected) ?? null;
  const pending = items.filter((i) => !i.decision);
  const decided = items.filter((i) => i.decision);

  return (
    <div className="panel">
      <div className="panel-header">
        <span>
          Access Certification
          <span className="section-sub"> review campaigns · compliance evidence</span>
        </span>
        <button className="btn" disabled={loading} onClick={() => void loadCampaigns()}>
          {loading ? "Loading…" : "Refresh"}
        </button>
      </div>
      <div className="panel-body">
        {error && <p className="error-text">{error}</p>}

        <div className="broker-form">
          <label className="field">
            <span>New campaign</span>
            <input value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <button className="btn primary" disabled={busy} onClick={() => void create()}>
            {busy ? "Working…" : "Start campaign"}
          </button>
          {campaigns.length > 0 && (
            <label className="field">
              <span>Campaign</span>
              <select
                value={selected ?? ""}
                onChange={(e) => void selectCampaign(e.target.value)}
              >
                {campaigns.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} — {c.status} ({c.decided_items}/{c.total_items})
                  </option>
                ))}
              </select>
            </label>
          )}
        </div>

        <p className="muted gov-section-hint">
          Each direct membership of a privileged group is a review item, scored with the
          IAM rubric and marked standing vs. broker JIT. Revoking a standing item removes
          the AD group edge; JIT grants expire on their own. Complete a campaign to satisfy
          DORA / NIS2 / ISO 27001 / SOC 2 / HIPAA / PCI DSS access-review controls.
        </p>

        {current && (
          <>
            <div className="gov-summary">
              <div className="gov-stat">
                <span className="gov-stat-label">Items</span>
                <strong>{current.total_items}</strong>
              </div>
              <div className="gov-stat">
                <span className="gov-stat-label">Reviewed</span>
                <strong>
                  {current.decided_items}/{current.total_items}
                </strong>
              </div>
              <div className="gov-stat">
                <span className="gov-stat-label">Revoked</span>
                <strong>{current.revoked_items}</strong>
              </div>
              <div className="gov-stat">
                <span className="gov-stat-label">Status</span>
                <strong>{current.status}</strong>
              </div>
            </div>

            {items.length === 0 ? (
              <p className="muted">
                No privileged memberships found. Seed the graph or run the collector first.
              </p>
            ) : (
              <>
                {pending.length > 0 && <h4 className="cert-subhead">Pending review</h4>}
                <div className="role-list">
                  {[...pending, ...decided].map((it) => (
                    <div className="role-card" key={it.id}>
                      <div className="role-card-head" style={{ cursor: "default" }}>
                        <span className="role-name">
                          <strong>{it.principal}</strong>
                          <span className="muted"> → {it.group}</span>
                          {it.tier === "Tier 0" && (
                            <span className="sev critical">Tier 0</span>
                          )}
                          {!it.standing && <span className="chip">JIT</span>}
                          {!it.enabled && <span className="sev high">disabled</span>}
                        </span>
                        <span style={{ display: "flex", gap: 8, alignItems: "center" }}>
                          <span className={`sev ${bandClass(it.risk_band)}`}>
                            {it.risk_band} {it.risk_score}
                          </span>
                          <span className={`sev ${recClass(it.recommendation)}`}>
                            {it.recommendation}
                          </span>
                        </span>
                      </div>
                      <div className="role-detail" style={{ borderTop: "none", paddingTop: 4 }}>
                        <p className="role-rationale">{it.reason}</p>
                        {it.last_logon_days != null && (
                          <p className="muted">Last logon: {it.last_logon_days}d ago</p>
                        )}
                        {it.decision ? (
                          <p>
                            <span
                              className={`sev ${it.decision === "revoked" ? "critical" : "low"}`}
                            >
                              {it.decision}
                            </span>{" "}
                            <span className="muted">
                              by {it.reviewer}
                              {it.decided_at
                                ? ` · ${new Date(it.decided_at).toLocaleString()}`
                                : ""}
                            </span>
                          </p>
                        ) : (
                          <div style={{ display: "flex", gap: 8, marginTop: 6 }}>
                            <button
                              className="btn"
                              disabled={busy}
                              onClick={() => void decide(it, true)}
                            >
                              Certify (keep)
                            </button>
                            <button
                              className="btn danger"
                              disabled={busy}
                              onClick={() => void decide(it, false)}
                            >
                              Revoke
                            </button>
                          </div>
                        )}
                      </div>
                    </div>
                  ))}
                </div>
              </>
            )}

            {evidence.length > 0 && (
              <>
                <h4 className="cert-subhead">Compliance evidence</h4>
                <div className="cert-evidence">
                  {evidence.map((c) => (
                    <div className="audit-row" key={`${c.framework}-${c.control}`}>
                      <span className={`sev ${evidenceClass(c.status)}`}>{c.status}</span>
                      <span>
                        <strong>
                          {c.framework} {c.control}
                        </strong>{" "}
                        — {c.title}
                        <br />
                        <span className="muted">{c.detail}</span>
                      </span>
                    </div>
                  ))}
                </div>
              </>
            )}
          </>
        )}
      </div>
    </div>
  );
}
