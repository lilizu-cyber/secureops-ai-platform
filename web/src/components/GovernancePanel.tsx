import { useEffect, useState } from "react";
import ReactMarkdown from "react-markdown";
import { api } from "../api";
import type { GovernanceFinding, GovernanceProposal } from "../types";

function priorityClass(priority: string): string {
  if (priority === "P1") return "critical";
  if (priority === "P2") return "high";
  if (priority === "P3") return "medium";
  return "low";
}

export function GovernancePanel() {
  const [proposal, setProposal] = useState<GovernanceProposal | null>(null);
  const [loading, setLoading] = useState(true);
  const [useLlm, setUseLlm] = useState(true);
  const [selectedFinding, setSelectedFinding] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function load(llm = useLlm) {
    setLoading(true);
    setError(null);
    try {
      const data = await api.governanceProposal(llm);
      setProposal(data);
      setSelectedFinding((prev) =>
        prev && data.findings.some((f) => f.finding_id === prev) ? prev : null,
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const selected = proposal?.findings.find((f) => f.finding_id === selectedFinding);

  return (
    <div className="governance-layout">
      <div className="panel">
        <div className="panel-header">
          <span>
            IAM Governance Proposal
            <span className="section-sub"> Agent 2 · restructuring</span>
          </span>
          <span style={{ display: "flex", gap: 8, alignItems: "center" }}>
            <label className="toggle-label">
              <input
                type="checkbox"
                checked={useLlm}
                onChange={(e) => setUseLlm(e.target.checked)}
                disabled={loading}
              />
              LLM narrative
            </label>
            <button className="btn" disabled={loading} onClick={() => void load(useLlm)}>
              {loading ? "Generating…" : "Regenerate"}
            </button>
          </span>
        </div>
        <div className="panel-body">
          {error && <p className="error-text">Failed to load proposal: {error}</p>}

          {loading && !proposal && <p className="muted">Building governance proposal…</p>}

          {proposal && (
            <>
              <div className="gov-summary">
                <div className="gov-stat">
                  <span className="gov-stat-label">Engine</span>
                  <span className="engine-tag">{proposal.engine}</span>
                </div>
                <div className="gov-stat">
                  <span className="gov-stat-label">Findings</span>
                  <strong>{proposal.findings.length}</strong>
                </div>
                <div className="gov-stat">
                  <span className="gov-stat-label">P1 immediate</span>
                  <strong className="score" style={{ color: "var(--crit)" }}>
                    {proposal.findings.filter((f) => f.priority === "P1").length}
                  </strong>
                </div>
                <div className="gov-stat">
                  <span className="gov-stat-label">Users / groups</span>
                  <strong>
                    {proposal.counts.users} / {proposal.counts.groups}
                  </strong>
                </div>
                <div className="gov-stat">
                  <span className="gov-stat-label">Privileged</span>
                  <strong>{proposal.counts.privileged_accounts}</strong>
                </div>
              </div>

              <h3 className="gov-section-title">Deterministic findings</h3>
              <p className="muted gov-section-hint">
                Rule violations from the identity graph (RULE-03 through RULE-11). These ground
                the LLM proposal as CONFIRMED evidence.
              </p>

              {proposal.findings.length === 0 ? (
                <p className="muted">No rule violations detected.</p>
              ) : (
                <div className="findings-table-wrap">
                  <table className="findings-table">
                    <thead>
                      <tr>
                        <th>ID</th>
                        <th>Priority</th>
                        <th>Rule</th>
                        <th>Subject</th>
                        <th>Owner</th>
                      </tr>
                    </thead>
                    <tbody>
                      {proposal.findings.map((f: GovernanceFinding) => (
                        <tr
                          key={f.finding_id}
                          className={f.finding_id === selectedFinding ? "selected" : ""}
                          onClick={() =>
                            setSelectedFinding(
                              f.finding_id === selectedFinding ? null : f.finding_id,
                            )
                          }
                        >
                          <td>{f.finding_id}</td>
                          <td>
                            <span className={`sev ${priorityClass(f.priority)}`}>
                              {f.priority}
                            </span>
                          </td>
                          <td>{f.rule}</td>
                          <td>{f.subject}</td>
                          <td>{f.owner}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {selected && (
                <div className="finding-detail">
                  <h4>
                    {selected.finding_id} · {selected.rule} · {selected.subject}
                  </h4>
                  <p>
                    <strong>Current state:</strong> {selected.current_state}
                  </p>
                  <p>
                    <strong>Risk:</strong> {selected.risk}
                  </p>
                  <p>
                    <strong>Proposed state:</strong> {selected.proposed_state}
                  </p>
                  <p>
                    <strong>Rollback:</strong> {selected.rollback}
                  </p>
                </div>
              )}
            </>
          )}
        </div>
      </div>

      {proposal && (
        <div className="panel">
          <div className="panel-header">
            Full proposal
            <span className="section-sub">Sections 0–3 · {proposal.proposal_markdown.length.toLocaleString()} chars</span>
          </div>
          <div className="panel-body proposal-md">
            <ReactMarkdown>{proposal.proposal_markdown}</ReactMarkdown>
          </div>
        </div>
      )}
    </div>
  );
}
