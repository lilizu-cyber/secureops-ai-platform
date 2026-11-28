import type { BlastRadius } from "../types";

const KIND_ORDER = ["Group", "Permission", "Application", "Computer", "User"];

export function BlastRadiusView({ data }: { data: BlastRadius | null }) {
  if (!data) {
    return (
      <div className="panel">
        <div className="panel-header">Blast Radius</div>
        <div className="panel-body">
          <p className="muted">Select a principal to compute what they can reach.</p>
        </div>
      </div>
    );
  }

  const byKind = KIND_ORDER.map((kind) => ({
    kind,
    nodes: data.nodes.filter((n) => n.kind === kind && n.id !== data.root),
  })).filter((g) => g.nodes.length > 0);

  return (
    <div className="panel">
      <div className="panel-header">
        Blast Radius — {data.root}
        <span className="section-sub">
          {data.reachable_count} reachable · {data.sensitive_count} sensitive
        </span>
      </div>
      <div className="panel-body">
        {byKind.map((g) => (
          <div key={g.kind} style={{ marginBottom: 10 }}>
            <div className="kind" style={{ marginBottom: 4 }}>
              {g.kind} ({g.nodes.length})
            </div>
            <div>
              {g.nodes.map((n) => (
                <span
                  key={n.id}
                  className={`br-node${n.sensitive ? " sensitive" : ""}`}
                  title={n.sensitive ? "Sensitive asset" : undefined}
                >
                  {n.label}
                </span>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
