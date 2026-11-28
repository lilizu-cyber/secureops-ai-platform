import { useEffect, useMemo, useState } from "react";
import { api } from "./api";
import type { Alert, BlastRadius, FeatureFlags, Health, Principal, RiskScore } from "./types";
import { AlertFeed } from "./components/AlertFeed";
import { PrincipalPanel } from "./components/PrincipalPanel";
import { BlastRadiusView } from "./components/BlastRadiusView";
import { GovernancePanel } from "./components/GovernancePanel";
import { AttackPathsPanel } from "./components/AttackPathsPanel";
import { RoleMiningPanel } from "./components/RoleMiningPanel";
import { CertificationPanel } from "./components/CertificationPanel";
import { AccessBrokerPanel } from "./components/AccessBrokerPanel";

import { ReportsPanel } from "./components/ReportsPanel";

type Tab = "operations" | "attack-paths" | "governance" | "access" | "reports";
type GovView = "restructuring" | "role-mining" | "certification";

const DEFAULT_FEATURES: FeatureFlags = {
  governance_restructuring: true,
  role_mining: false,
  broker: false,
  certification: false,
};

const TAB_TAGS: Record<Tab, string> = {
  operations: "identity graph · risk · AI triage",
  "attack-paths": "ACL attack paths · privilege escalation",
  governance: "graph-grounded IAM analysis",
  access: "JIT access broker · zero standing privilege",
  reports: "timeline · drift · exportable evidence",
};

export default function App() {
  const [tab, setTab] = useState<Tab>("operations");
  const [govView, setGovView] = useState<GovView>("restructuring");
  const [health, setHealth] = useState<Health | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<string | null>(null);

  const [principals, setPrincipals] = useState<Principal[]>([]);
  const [selectedPrincipal, setSelectedPrincipal] = useState<string | null>(null);
  const [risk, setRisk] = useState<RiskScore | null>(null);
  const [blast, setBlast] = useState<BlastRadius | null>(null);

  const features = useMemo(
    () => health?.features ?? DEFAULT_FEATURES,
    [health?.features],
  );

  const showGovernance = features.governance_restructuring;
  const showAccess = features.broker;
  const showRoleMining = features.role_mining;
  const showCertification = features.certification;

  useEffect(() => {
    api.health().then(setHealth).catch((e) => setError(String(e)));
    api.alerts().then(setAlerts).catch((e) => setError(String(e)));
    api.principals().then(setPrincipals).catch((e) => setError(String(e)));
  }, []);

  useEffect(() => {
    if (tab === "access" && !showAccess) setTab("operations");
    if (tab === "governance" && !showGovernance) setTab("operations");
    if (govView === "role-mining" && !showRoleMining) setGovView("restructuring");
    if (govView === "certification" && !showCertification) setGovView("restructuring");
  }, [tab, govView, showAccess, showGovernance, showRoleMining, showCertification]);

  async function selectPrincipal(name: string) {
    setSelectedPrincipal(name);
    setRisk(null);
    setBlast(null);
    try {
      const [r, b] = await Promise.all([api.risk(name), api.blastRadius(name)]);
      setRisk(r);
      setBlast(b);
    } catch (e) {
      setError(String(e));
    }
  }

  function selectAlert(id: string) {
    const next = id === selectedAlert ? null : id;
    setSelectedAlert(next);
    const alert = alerts.find((a) => a.id === id);
    if (alert && next) void selectPrincipal(alert.actor);
  }

  function inspectPrincipal(name: string) {
    setTab("operations");
    void selectPrincipal(name);
  }

  const connected = health?.neo4j_connected;
  const mvpMode = health?.mvp_mode ?? "read-only";

  return (
    <div className="app">
      <div className="topbar">
        <div className="brand">
          <h1>SecureOps AI</h1>
          <span className="tag">{TAB_TAGS[tab]}</span>
          {mvpMode === "read-only" && (
            <span className="tag" style={{ opacity: 0.85 }}>
              read-only MVP
            </span>
          )}
        </div>
        <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <nav className="tab-nav">
            <button
              type="button"
              className={`tab-btn${tab === "operations" ? " active" : ""}`}
              onClick={() => setTab("operations")}
            >
              Operations
            </button>
            <button
              type="button"
              className={`tab-btn${tab === "attack-paths" ? " active" : ""}`}
              onClick={() => setTab("attack-paths")}
            >
              Attack Paths
            </button>
            {showGovernance && (
              <button
                type="button"
                className={`tab-btn${tab === "governance" ? " active" : ""}`}
                onClick={() => setTab("governance")}
              >
                Analysis
              </button>
            )}
            <button
              type="button"
              className={`tab-btn${tab === "reports" ? " active" : ""}`}
              onClick={() => setTab("reports")}
            >
              Reports
            </button>
            {showAccess && (
              <button
                type="button"
                className={`tab-btn${tab === "access" ? " active" : ""}`}
                onClick={() => setTab("access")}
              >
                Access
              </button>
            )}
          </nav>
          <span className="status-pill">
            <span className={`dot ${connected ? "ok" : "bad"}`} />
            {health
              ? `Neo4j ${connected ? "connected" : "down"} · triage: ${health.triage_engine}`
              : "connecting…"}
          </span>
        </div>
      </div>

      {error && tab === "operations" && (
        <div className="panel" style={{ marginBottom: 16, borderColor: "var(--crit)" }}>
          <div className="panel-body" style={{ color: "var(--crit)" }}>
            API error: {error}. Is the backend running on :8000 and the graph seeded?
          </div>
        </div>
      )}

      {tab === "operations" && (
        <div className="grid">
          <AlertFeed alerts={alerts} selectedId={selectedAlert} onSelect={selectAlert} />
          <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
            <PrincipalPanel
              principals={principals}
              selected={selectedPrincipal}
              risk={risk}
              onSelect={selectPrincipal}
            />
            <BlastRadiusView data={blast} />
          </div>
        </div>
      )}

      {tab === "attack-paths" && <AttackPathsPanel onInspect={inspectPrincipal} />}

      {tab === "governance" && showGovernance && (
        <>
          {(showRoleMining || showCertification) && (
            <nav className="subtab-nav">
              <button
                type="button"
                className={`subtab-btn${govView === "restructuring" ? " active" : ""}`}
                onClick={() => setGovView("restructuring")}
              >
                Restructuring
              </button>
              {showRoleMining && (
                <button
                  type="button"
                  className={`subtab-btn${govView === "role-mining" ? " active" : ""}`}
                  onClick={() => setGovView("role-mining")}
                >
                  Role Mining
                </button>
              )}
              {showCertification && (
                <button
                  type="button"
                  className={`subtab-btn${govView === "certification" ? " active" : ""}`}
                  onClick={() => setGovView("certification")}
                >
                  Certification
                </button>
              )}
            </nav>
          )}
          {govView === "restructuring" && <GovernancePanel />}
          {showRoleMining && govView === "role-mining" && <RoleMiningPanel />}
          {showCertification && govView === "certification" && <CertificationPanel />}
        </>
      )}

      {tab === "access" && showAccess && <AccessBrokerPanel />}

      {tab === "reports" && <ReportsPanel />}
    </div>
  );
}
