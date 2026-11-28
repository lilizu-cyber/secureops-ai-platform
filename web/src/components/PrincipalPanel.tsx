import type { Principal, RiskScore } from "../types";

function scoreColor(score: number): string {
  if (score >= 75) return "var(--crit)";
  if (score >= 50) return "var(--high)";
  if (score >= 25) return "var(--med)";
  return "var(--low)";
}

function bandClass(band: string): string {
  if (band === "CRITICAL") return "critical";
  if (band === "HIGH") return "high";
  if (band === "MEDIUM") return "medium";
  return "low";
}

export function PrincipalPanel({
  principals,
  selected,
  risk,
  onSelect,
}: {
  principals: Principal[];
  selected: string | null;
  risk: RiskScore | null;
  onSelect: (name: string) => void;
}) {
  return (
    <div className="panel">
      <div className="panel-header">
        Identity Risk
        <span className="section-sub">IAM rubric · graph context</span>
      </div>
      <div className="panel-body">
        {principals.map((p) => {
          const isSel = p.name === selected;
          const score = isSel && risk ? risk.score : null;
          return (
            <div
              key={p.name}
              className={`principal${isSel ? " selected" : ""}`}
              onClick={() => onSelect(p.name)}
            >
              <div>
                <div>
                  {p.display_name} <span className="muted">({p.name})</span>
                </div>
                <div className="alert-meta">
                  {p.group_count} groups · {p.priv_groups} privileged
                  {!p.enabled && <span className="muted"> · disabled</span>}
                </div>
              </div>
              {score !== null ? (
                <span className="score" style={{ color: scoreColor(score) }}>
                  {score}
                </span>
              ) : (
                <span className="muted">view</span>
              )}
            </div>
          );
        })}

        {risk && (
          <div className="runbook">
            <h4>
              Risk factors for {risk.principal} — {risk.score}/100{" "}
              <span className={`sev ${bandClass(risk.risk_band)}`}>{risk.risk_band}</span>
            </h4>
            <ul className="factors">
              {risk.factors.map((f, i) => (
                <li key={i}>• {f}</li>
              ))}
            </ul>
            <div className="alert-meta" style={{ marginTop: 6 }}>
              Blast radius: {risk.blast_radius_size} objects · {risk.sensitive_reachable}{" "}
              sensitive
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
