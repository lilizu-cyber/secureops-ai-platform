import { useEffect, useState } from "react";
import { api } from "../api";
import type { CandidateRole, RoleMiningResult } from "../types";

function statusClass(status: string): string {
  if (status === "CONFIRMED") return "low";
  if (status === "REVIEW") return "medium";
  return "high"; // FLAGGED
}

export function RoleMiningPanel() {
  const [result, setResult] = useState<RoleMiningResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      setResult(await api.roleMining());
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  return (
    <div className="panel">
      <div className="panel-header">
        <span>
          Role Mining
          <span className="section-sub"> candidate RBAC roles · effective access</span>
        </span>
        <button className="btn" disabled={loading} onClick={() => void load()}>
          {loading ? "Mining…" : "Re-mine"}
        </button>
      </div>
      <div className="panel-body">
        {error && <p className="error-text">Failed to mine roles: {error}</p>}
        {loading && !result && <p className="muted">Clustering entitlement bundles…</p>}

        {result && (
          <>
            <div className="gov-summary">
              <div className="gov-stat">
                <span className="gov-stat-label">Users</span>
                <strong>{result.users}</strong>
              </div>
              <div className="gov-stat">
                <span className="gov-stat-label">Entitlements</span>
                <strong>{result.entitlements}</strong>
              </div>
              <div className="gov-stat">
                <span className="gov-stat-label">Candidate roles</span>
                <strong>{result.candidate_roles}</strong>
              </div>
              <div className="gov-stat">
                <span className="gov-stat-label">Coverage</span>
                <strong>{Math.round(result.coverage * 100)}%</strong>
              </div>
            </div>

            <p className="muted gov-section-hint">
              Bundles of effective group membership shared by {result.min_support}+ users
              (closed frequent-itemset mining), named from HR attributes. CONFIRMED = strong
              department/title agreement; FLAGGED = assign a human owner before adoption.
            </p>

            {result.roles.length === 0 ? (
              <p className="muted">No candidate roles found at this support threshold.</p>
            ) : (
              <div className="role-list">
                {result.roles.map((r: CandidateRole) => {
                  const open = expanded === r.role_id;
                  return (
                    <div className="role-card" key={r.role_id}>
                      <div
                        className="role-card-head"
                        onClick={() => setExpanded(open ? null : r.role_id)}
                      >
                        <span className="role-name">
                          <span className="role-code">{r.role_id}</span>
                          <strong>{r.proposed_name}</strong>
                          {r.privileged && <span className="sev critical">Tier 0/1</span>}
                        </span>
                        <span style={{ display: "flex", gap: 8, alignItems: "center" }}>
                          <span className="role-meta">
                            {r.member_count} member{r.member_count === 1 ? "" : "s"} ·{" "}
                            {r.entitlements.length} entitlement
                            {r.entitlements.length === 1 ? "" : "s"} ·{" "}
                            {Math.round(r.confidence * 100)}% conf
                          </span>
                          <span className={`sev ${statusClass(r.status)}`}>{r.status}</span>
                        </span>
                      </div>

                      <div className="role-chips">
                        {r.entitlements.map((e) => (
                          <span className="chip" key={e}>
                            {e}
                          </span>
                        ))}
                      </div>

                      {open && (
                        <div className="role-detail">
                          <p className="role-rationale">{r.rationale}</p>
                          <p>
                            <strong>Members:</strong> {r.members.join(", ")}
                          </p>
                          {r.exceptions.length > 0 && (
                            <div className="role-exceptions">
                              <strong>Exceptions (extra entitlements beyond the role):</strong>
                              <ul>
                                {r.exceptions.map((ex) => (
                                  <li key={ex.user}>
                                    {ex.user}: {ex.extra_entitlements.join(", ")}
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
