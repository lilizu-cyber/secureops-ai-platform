import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import type { AttackPath, AttackPathStep } from "../types";

const REL_LABELS: Record<string, string> = {
  MEMBER_OF: "member of",
  HAS_ACCESS: "has access",
  GRANTS: "grants",
  ADMIN_OF: "admin of",
  GENERIC_ALL: "GenericAll",
  GENERIC_WRITE: "GenericWrite",
  WRITE_DACL: "WriteDacl",
  WRITE_OWNER: "WriteOwner",
  FORCE_CHANGE_PASSWORD: "ForceChangePassword",
  ADD_MEMBER: "AddMember",
  ADD_SELF_MEMBER: "AddSelfMember",
  CAN_DCSYNC: "DCSync",
};

function relLabel(type: string): string {
  return REL_LABELS[type] ?? type;
}

function targetClass(kind: string, tier: number | null | undefined): string {
  if (tier === 0 || kind === "Group" && tier === 0) return "critical";
  if (tier === 1) return "high";
  if (kind === "Computer") return "high";
  if (kind === "Group") return "critical";
  return "medium";
}

function tierBadge(tier: number | null | undefined): string | null {
  if (tier === 0) return "T0";
  if (tier === 1) return "T1";
  return null;
}

export function AttackPathsPanel({
  onInspect,
}: {
  onInspect?: (principal: string) => void;
}) {
  const [paths, setPaths] = useState<AttackPath[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      setPaths(await api.attackPaths());
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  const stats = useMemo(() => {
    const entries = new Set(paths.map((p) => p.source));
    const dcsync = paths.filter((p) => p.rights.includes("CAN_DCSYNC")).length;
    const toDa = paths.filter((p) => p.target === "Domain Admins").length;
    const tier0 = paths.filter((p) => p.target_tier === 0).length;
    const tier1 = paths.filter((p) => p.target_tier === 1).length;
    return { total: paths.length, entries: entries.size, dcsync, toDa, tier0, tier1 };
  }, [paths]);

  return (
    <div className="panel">
      <div className="panel-header">
        <span>
          Attack Paths
          <span className="section-sub"> ACL takeover → Tier 0 / Tier 1</span>
        </span>
        <button className="btn" disabled={loading} onClick={() => void load()}>
          {loading ? "Loading…" : "Refresh"}
        </button>
      </div>
      <div className="panel-body">
        {error && <p className="error-text">Failed to load attack paths: {error}</p>}

        {loading && paths.length === 0 && (
          <p className="muted">Computing privilege-escalation paths…</p>
        )}

        {!loading && !error && paths.length === 0 && (
          <p className="muted">
            No ACL-based attack paths to Tier 0/1 crown jewels found. Load directory data
            with ACL edges (run the collector or offline demo) to populate this view.
          </p>
        )}

        {paths.length > 0 && (
          <>
            <div className="gov-summary">
              <div className="gov-stat">
                <span className="gov-stat-label">Paths</span>
                <strong>{stats.total}</strong>
              </div>
              <div className="gov-stat">
                <span className="gov-stat-label">Entry identities</span>
                <strong>{stats.entries}</strong>
              </div>
              <div className="gov-stat">
                <span className="gov-stat-label">→ Tier 0</span>
                <strong className="score" style={{ color: "var(--crit)" }}>
                  {stats.tier0}
                </strong>
              </div>
              <div className="gov-stat">
                <span className="gov-stat-label">→ Tier 1</span>
                <strong className="score" style={{ color: "var(--high)" }}>
                  {stats.tier1}
                </strong>
              </div>
              <div className="gov-stat">
                <span className="gov-stat-label">DCSync</span>
                <strong className="score" style={{ color: "var(--crit)" }}>
                  {stats.dcsync}
                </strong>
              </div>
              <div className="gov-stat">
                <span className="gov-stat-label">→ Domain Admins</span>
                <strong className="score" style={{ color: "var(--crit)" }}>
                  {stats.toDa}
                </strong>
              </div>
            </div>

            <p className="muted gov-section-hint">
              Shortest routes from a principal to a Tier 0 (identity) or Tier 1 (crown-jewel
              app/server) asset that traverse at least one ACL takeover edge (highlighted). Parsed
              from <code>nTSecurityDescriptor</code>, not group membership alone.
            </p>

            <div className="path-list">
              {paths.map((p, i) => (
                <div className="path-card" key={`${p.source}->${p.target}-${i}`}>
                  <div className="path-card-head">
                    <span className="path-endpoints">
                      {onInspect ? (
                        <button
                          type="button"
                          className="link-btn"
                          title={`Inspect ${p.source} in Operations`}
                          onClick={() => onInspect(p.source)}
                        >
                          {p.source}
                        </button>
                      ) : (
                        <strong>{p.source}</strong>
                      )}
                      <span className="path-arrow">→</span>
                      {tierBadge(p.target_tier) && (
                        <span className={`sev ${p.target_tier === 0 ? "critical" : "high"}`} style={{ marginRight: 6 }}>
                          {tierBadge(p.target_tier)}
                        </span>
                      )}
                      <span className={`sev ${targetClass(p.target_kind, p.target_tier)}`}>{p.target}</span>
                    </span>
                    <span className="path-meta">
                      {p.length} hop{p.length === 1 ? "" : "s"} · {p.acl_edges} ACL ·{" "}
                      {p.target_reason}
                    </span>
                  </div>
                  <div className="path-chain">
                    {p.steps.map((s: AttackPathStep, j: number) => (
                      <span className="path-seg" key={j}>
                        {j === 0 && <span className="path-node">{s.source}</span>}
                        <span className={`path-edge${s.acl ? " acl" : ""}`}>
                          <span className="path-edge-label">{relLabel(s.type)}</span>
                        </span>
                        <span className={`path-node${j === p.steps.length - 1 ? " target" : ""}`}>
                          {s.target}
                        </span>
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
