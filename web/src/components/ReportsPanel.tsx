import { useEffect, useState } from "react";
import { api } from "../api";
import type { DriftReport, GpoExposure, GraphSnapshot } from "../types";

function fmtTime(iso: string): string {
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

export function ReportsPanel() {
  const [snapshots, setSnapshots] = useState<GraphSnapshot[]>([]);
  const [drift, setDrift] = useState<DriftReport | null>(null);
  const [gpoExposure, setGpoExposure] = useState<GpoExposure[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [exportMsg, setExportMsg] = useState<string | null>(null);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const [snaps, driftReport, gpo] = await Promise.all([
        api.timelineSnapshots(),
        api.timelineDrift().catch(() => null),
        api.gpoExposure().catch(() => []),
      ]);
      setSnapshots(snaps);
      setDrift(driftReport);
      setGpoExposure(gpo);
    } catch (e) {
      setError(String(e));
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, []);

  async function download(path: string, filename: string) {
    setExportMsg(null);
    try {
      const res = await fetch(`/api${path}`);
      if (!res.ok) throw new Error(`${res.status} ${res.statusText}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      a.click();
      URL.revokeObjectURL(url);
      setExportMsg(`Downloaded ${filename}`);
    } catch (e) {
      setExportMsg(`Export failed: ${e}`);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
      <div className="panel">
        <div className="panel-header">
          <span>
            Exportable Evidence
            <span className="section-sub"> read-only · JSON or text</span>
          </span>
          <button className="btn" disabled={loading} onClick={() => void load()}>
            {loading ? "Loading…" : "Refresh"}
          </button>
        </div>
        <div className="panel-body">
          {exportMsg && <p className="muted">{exportMsg}</p>}
          <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
            <button className="btn" onClick={() => void download("/reports/full?format=json", "evidence-report.json")}>
              Full report (JSON)
            </button>
            <button className="btn" onClick={() => void download("/reports/full?format=text", "evidence-report.txt")}>
              Full report (text)
            </button>
            <button className="btn" onClick={() => void download("/reports/risk-posture?format=json", "risk-posture.json")}>
              Risk posture (JSON)
            </button>
            <button className="btn" onClick={() => void download("/reports/attack-paths", "attack-paths.json")}>
              Attack paths (JSON)
            </button>
            <button className="btn" onClick={() => void download("/reports/inventory", "inventory.json")}>
              Inventory (JSON)
            </button>
          </div>
          <p className="muted" style={{ marginTop: 12 }}>
            Text exports are suitable for print-to-PDF. No AD write access is required.
          </p>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <span>
            Identity Timeline &amp; Drift
            <span className="section-sub"> membership changes between snapshots</span>
          </span>
        </div>
        <div className="panel-body">
          {error && <p className="error-text">{error}</p>}
          {loading && <p className="muted">Loading snapshots…</p>}

          {!loading && snapshots.length === 0 && (
            <p className="muted">
              No snapshots yet. Run{" "}
              <code>python -m app.seed.seed_timeline</code> or load AD data with the collector
              (snapshots are captured automatically on each load).
            </p>
          )}

          {snapshots.length > 0 && (
            <>
              <p className="muted">{snapshots.length} snapshot(s) on record.</p>
              <ul style={{ margin: "8px 0 0", paddingLeft: 18 }}>
                {snapshots.map((s) => (
                  <li key={s.id} style={{ marginBottom: 4 }}>
                    <strong>{s.id}</strong>
                    {s.label ? ` · ${s.label}` : ""} · {fmtTime(String(s.collected_at))} ·{" "}
                    {s.membership_count} memberships ({s.privileged_membership_count} privileged)
                  </li>
                ))}
              </ul>
            </>
          )}

          {drift && (
            <div style={{ marginTop: 16 }}>
              <h3 style={{ margin: "0 0 8px", fontSize: 14 }}>
                Drift: {drift.from_snapshot.id} → {drift.to_snapshot.id}
              </h3>
              <p className="muted">
                Privileged added: {drift.privileged_added.length} · Privileged removed:{" "}
                {drift.privileged_removed.length}
              </p>
              {drift.events.filter((e) => e.privileged).length === 0 ? (
                <p className="muted">No privileged membership drift between the latest snapshots.</p>
              ) : (
                <ul style={{ margin: "8px 0 0", paddingLeft: 18 }}>
                  {drift.events
                    .filter((e) => e.privileged)
                    .map((e) => (
                      <li key={`${e.change}-${e.user}-${e.group}`} style={{ marginBottom: 6 }}>
                        <span className={`sev ${e.change === "added" ? "high" : "medium"}`}>
                          {e.change}
                        </span>{" "}
                        <strong>{e.user}</strong> → {e.group}
                      </li>
                    ))}
                </ul>
              )}
            </div>
          )}

          {!loading && snapshots.length === 1 && (
            <p className="muted" style={{ marginTop: 12 }}>
              Capture a second snapshot after a collector run to see drift.
            </p>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          <span>
            GPO Exposure
            <span className="section-sub"> OU-linked policies → affected users &amp; computers</span>
          </span>
        </div>
        <div className="panel-body">
          {loading && <p className="muted">Loading GPO exposure…</p>}
          {!loading && gpoExposure.length === 0 && (
            <p className="muted">
              No GPO links in the graph. Run{" "}
              <code>python -m app.collectors.offline_demo</code> or a live collector with OU/GPO
              enumeration.
            </p>
          )}
          {gpoExposure.length > 0 && (
            <table className="data-table" style={{ width: "100%", marginTop: 8 }}>
              <thead>
                <tr>
                  <th>Container</th>
                  <th>GPO</th>
                  <th>Users</th>
                  <th>Computers</th>
                  <th>Flags</th>
                  <th>Sample users</th>
                </tr>
              </thead>
              <tbody>
                {gpoExposure.map((row) => (
                  <tr key={`${row.container_dn}-${row.gpo_name}`}>
                    <td>{row.container_name}</td>
                    <td>{row.gpo_name}</td>
                    <td>{row.user_count}</td>
                    <td>{row.computer_count}</td>
                    <td>
                      {row.enforced && <span className="sev high">enforced</span>}
                      {row.disabled && <span className="sev medium">disabled</span>}
                      {!row.enforced && !row.disabled && <span className="muted">linked</span>}
                    </td>
                    <td className="muted">{row.sample_users.join(", ") || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
