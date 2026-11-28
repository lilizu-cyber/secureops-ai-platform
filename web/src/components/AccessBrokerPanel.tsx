import { useEffect, useState } from "react";
import { api } from "../api";
import type { AccessRequest, AuditEvent, CatalogEntry } from "../types";

function statusClass(status: string): string {
  if (status === "active") return "low";
  if (status === "pending") return "medium";
  if (status === "denied" || status === "revoked") return "high";
  return "info"; // expired
}

function fmtTime(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
}

function Countdown({ expiresAt }: { expiresAt: string | null }) {
  const [, tick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => tick((n) => n + 1), 1000);
    return () => clearInterval(t);
  }, []);
  if (!expiresAt) return null;
  const ms = new Date(expiresAt).getTime() - Date.now();
  if (ms <= 0) return <span className="ttl expired">expired</span>;
  const mins = Math.floor(ms / 60000);
  const secs = Math.floor((ms % 60000) / 1000);
  return (
    <span className="ttl">
      {mins}m {secs.toString().padStart(2, "0")}s left
    </span>
  );
}

export function AccessBrokerPanel() {
  const [catalog, setCatalog] = useState<CatalogEntry[]>([]);
  const [requests, setRequests] = useState<AccessRequest[]>([]);
  const [audit, setAudit] = useState<AuditEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [requester, setRequester] = useState("");
  const [group, setGroup] = useState("");
  const [justification, setJustification] = useState("");
  const [ttl, setTtl] = useState(60);
  const [approver, setApprover] = useState("sec-lead");

  async function refresh() {
    try {
      const [c, r, a] = await Promise.all([
        api.brokerCatalog(),
        api.brokerRequests(),
        api.brokerAudit(),
      ]);
      setCatalog(c);
      setRequests(r);
      setAudit(a);
      if (!group && c.length) setGroup(c[0].group);
    } catch (e) {
      setError(String(e));
    }
  }

  useEffect(() => {
    void refresh();
    const t = setInterval(() => void refresh(), 15000);
    return () => clearInterval(t);
  }, []);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await api.brokerSubmit({ requester, group, justification, ttl_minutes: ttl });
      setJustification("");
      await refresh();
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err));
    } finally {
      setBusy(false);
    }
  }

  async function act(fn: () => Promise<unknown>) {
    setError(null);
    setBusy(true);
    try {
      await fn();
      await refresh();
    } catch (err) {
      setError(String(err instanceof Error ? err.message : err));
    } finally {
      setBusy(false);
    }
  }

  const selectedGroup = catalog.find((c) => c.group === group);

  return (
    <div className="governance-layout">
      <div className="panel">
        <div className="panel-header">
          JIT Access Request
          <span className="section-sub">request → policy → time-boxed grant</span>
        </div>
        <div className="panel-body">
          {error && <p className="error-text">{error}</p>}
          <form className="broker-form" onSubmit={submit}>
            <label>
              Requester
              <input
                value={requester}
                onChange={(e) => setRequester(e.target.value)}
                placeholder="admin account (sAMAccountName)"
                required
              />
            </label>
            <label>
              Group
              <select value={group} onChange={(e) => setGroup(e.target.value)}>
                {catalog.map((c) => (
                  <option key={c.group} value={c.group}>
                    {c.group} ({c.tier})
                  </option>
                ))}
              </select>
            </label>
            <label>
              TTL (min)
              <input
                type="number"
                min={1}
                max={selectedGroup?.max_ttl_minutes ?? 480}
                value={ttl}
                onChange={(e) => setTtl(Number(e.target.value))}
              />
            </label>
            <label className="broker-just">
              Justification
              <input
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                placeholder="why access is needed"
                required
              />
            </label>
            <button className="btn" type="submit" disabled={busy || !catalog.length}>
              {busy ? "…" : "Request access"}
            </button>
          </form>
          {selectedGroup && (
            <p className="muted gov-section-hint">
              {selectedGroup.group} · {selectedGroup.tier} · {selectedGroup.member_count}{" "}
              standing member(s) · max TTL {selectedGroup.max_ttl_minutes}m.
              {selectedGroup.privileged &&
                " Tier 0 targets always require human approval."}
            </p>
          )}
          <div className="broker-approver">
            <label>
              Acting approver
              <input value={approver} onChange={(e) => setApprover(e.target.value)} />
            </label>
          </div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          Requests &amp; grants
          <span className="section-sub">{requests.length} total</span>
        </div>
        <div className="panel-body">
          {requests.length === 0 ? (
            <p className="muted">No access requests yet.</p>
          ) : (
            <div className="findings-table-wrap">
              <table className="findings-table">
                <thead>
                  <tr>
                    <th>Requester</th>
                    <th>Group</th>
                    <th>Status</th>
                    <th>Risk</th>
                    <th>TTL / expiry</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {requests.map((r) => (
                    <tr key={r.id}>
                      <td>{r.requester}</td>
                      <td>
                        {r.group}
                        {r.target_privileged && <span className="sev critical">T0</span>}
                      </td>
                      <td>
                        <span className={`sev ${statusClass(r.status)}`}>{r.status}</span>
                      </td>
                      <td>{r.requester_risk_band}</td>
                      <td>
                        {r.status === "active" ? (
                          <Countdown expiresAt={r.expires_at} />
                        ) : (
                          `${r.requested_ttl_minutes}m`
                        )}
                      </td>
                      <td>
                        {r.status === "pending" && (
                          <span className="row-actions">
                            <button
                              className="btn small"
                              disabled={busy}
                              onClick={() =>
                                void act(() => api.brokerDecide(r.id, approver, true))
                              }
                            >
                              Approve
                            </button>
                            <button
                              className="btn small ghost"
                              disabled={busy}
                              onClick={() =>
                                void act(() => api.brokerDecide(r.id, approver, false, "denied"))
                              }
                            >
                              Deny
                            </button>
                          </span>
                        )}
                        {r.status === "active" && (
                          <button
                            className="btn small ghost"
                            disabled={busy}
                            onClick={() =>
                              void act(() => api.brokerRevoke(r.id, approver, "manual revoke"))
                            }
                          >
                            Revoke
                          </button>
                        )}
                        {(r.status === "denied" ||
                          r.status === "expired" ||
                          r.status === "revoked") && (
                          <span className="muted" title={r.decision_reasons.join(" | ")}>
                            {r.decision === "deny" ? "policy denied" : "closed"}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-header">
          Audit trail
          <span className="section-sub">append-only · request → decision → grant → expiry</span>
        </div>
        <div className="panel-body">
          {audit.length === 0 ? (
            <p className="muted">No audit events yet.</p>
          ) : (
            <ul className="audit-log">
              {audit.map((e) => (
                <li key={e.id}>
                  <span className="audit-time">{fmtTime(e.at)}</span>
                  <span className={`audit-action ${e.action}`}>{e.action}</span>
                  <span className="audit-actor">{e.actor}</span>
                  <span className="audit-detail">{e.detail}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
