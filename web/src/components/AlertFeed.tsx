import type { Alert } from "../types";

function scoreColor(score: number): string {
  if (score >= 75) return "var(--crit)";
  if (score >= 50) return "var(--high)";
  if (score >= 25) return "var(--med)";
  return "var(--low)";
}

export function AlertFeed({
  alerts,
  selectedId,
  onSelect,
}: {
  alerts: Alert[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  return (
    <div className="panel">
      <div className="panel-header">
        AI Alert Feed
        <span className="section-sub">{alerts.length} alerts · triaged</span>
      </div>
      <div className="panel-body">
        {alerts.length === 0 && (
          <p className="muted">No alerts yet. Seed the graph, then ingest events.</p>
        )}
        {alerts.map((a) => {
          const selected = a.id === selectedId;
          return (
            <div
              key={a.id}
              className={`alert${selected ? " selected" : ""}`}
              onClick={() => onSelect(a.id)}
            >
              <div className="alert-top">
                <span className="alert-title">{a.title}</span>
                <span className={`sev ${a.severity}`}>{a.severity}</span>
              </div>
              <div className="alert-meta">
                actor <strong>{a.actor}</strong> · risk{" "}
                <span className="score" style={{ color: scoreColor(a.risk_score) }}>
                  {a.risk_score}
                </span>
                /100
                {a.triage_engine && <span className="engine-tag"> {a.triage_engine}</span>}
              </div>

              {selected && a.runbook && (
                <div className="runbook" onClick={(e) => e.stopPropagation()}>
                  <h4>Summary</h4>
                  <p>{a.runbook.summary}</p>
                  <h4>Why it matters</h4>
                  <p>{a.runbook.why_it_matters}</p>
                  <h4>Blast radius</h4>
                  <p>{a.runbook.blast_radius_summary}</p>
                  <h4>Remediation</h4>
                  <ol>
                    {a.runbook.steps.map((s, i) => (
                      <li key={i}>{s}</li>
                    ))}
                  </ol>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
