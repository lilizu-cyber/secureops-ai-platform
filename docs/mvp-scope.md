# SecureOps AI — MVP Scope & Implementation Plan

**Revision:** July 2026  
**Principle:** Prove the differentiator (graph + AI reasoning) fast, read-only first, on real AD data.

**Naming:** Product waves (Wave 1–4), IAM Agent report sections, and finding priority (P1–P4) are defined in [naming.md](naming.md).

**Feature flags:** Deferred capabilities are off by default (`FEATURES_BROKER_ENABLED`, etc.). See [naming.md](naming.md#feature-flags).

---

## 1. MVP Thesis

SecureOps AI is not another vault, not another IGA suite, and not a session recorder. It is a **read-only AD authorization visibility and analysis platform** that answers one question that PAM and IGA leave open:

> *Who has effective privileged access to Active Directory — through direct membership, nested groups, and ACL rights — and what attack paths does that create?*

The MVP delivers **discovery, analysis, and reporting** only. It does not write to AD, enforce policy, or replace any existing tool. It is the **authorization CAT scan** that every PAM and IGA deployment needs before they can decide what to vault or what to remediate.

---

## 2. Keep / Cut / Defer

### KEEP — MVP scope (build and ship now)

| Capability | Description | Why it's in MVP |
|-----------|-------------|-----------------|
| **AD Discovery (LDAP collector)** | Users, groups, computers, OUs, SPNs, delegation flags, password ages, `adminCount`, `nTSecurityDescriptor` | Foundation — without the graph, nothing else works |
| **Identity graph (Neo4j)** | Nodes = principals + groups + computers; edges = `MEMBER_OF`, nested membership | The core model. Everything is a graph query |
| **ACL attack-path analysis** | Parse binary security descriptors → typed takeover edges (GenericAll, WriteDacl, ForceChangePassword, DCSync) → shortest-path to Tier 0 | The primary differentiator — finds privilege that group membership alone misses |
| **IAM risk rubric** | Additive scoring (0–100): DA membership, password age, SPN count, delegation, enabled state, `adminCount` | Universal scoring language for all downstream views |
| **Blast-radius analysis** | For any principal, list all reachable privileged groups and computers | Answers "if this account is compromised, what can the attacker reach?" |
| **AI triage (runbooks)** | Claude / NVIDIA / offline fallback generates plain-English explanations and remediation steps, grounded in graph evidence | Turns raw risk scores into actionable narratives |
| **Read-only dashboard** | Operations feed, Attack Paths view, identity detail with risk breakdown | The demo surface — what the buyer sees and touches |
| **DC Security log ingest** | Event ID mapping (4662 → DCSync, 4728/4732 → privilege escalation, 4769 → Kerberoasting, 4625 → brute force) + triage | Reactive detection on existing signal — no new agents |
| **Identity timeline & drift detection** | Track membership changes over time; flag new or removed privileged access since last snapshot | Answers "what changed since last week?" |
| **Exportable evidence** | PDF/JSON reports of risk posture, open attack paths, identity inventory | The output buyers take to auditors |
| **Offline synthetic demo** | Finance/healthcare demo graph (e-newadmin, svc-epic-bkp, svc-swift, t-trader, p-nurse, oldsvc-cerner) | Demo without needing a live domain |

### CUT — removed from scope entirely (not in MVP, not deferred)

| Capability | Reason for cut |
|-----------|----------------|
| Generic IGA suite features | Out of positioning scope — this is an admin-authorization tool, not workforce provisioning |
| Broad SIEM/SOAR orchestration | Integrate via event export, not orchestrate. MVP exports findings; SIEM correlation is the customer's job |
| Multi-domain automation | MVP targets single-domain discovery. Multi-forest is a later architecture decision |
| Password vaulting or rotation | That is CyberArk's job. SecureOps does not touch passwords |
| Session management or recording | That is PSM's job. Out of scope permanently |

### DEFER — validated future work (not in MVP, but planned)

| Capability | Why deferred | Trigger to build |
|-----------|-------------|-----------------|
| **Role mining (frequent-itemset clustering)** | Adds complexity without proving the core loop. The discovery + attack-path story is sufficient to win a pilot | After 3+ real AD deployments produce enough entitlement data to mine |
| **JIT broker write-back (LDAP group add/remove)** | Requires write access to AD — increases risk surface and deployment friction. Read-only first builds trust | Customer pilot demands it after seeing discovery value |
| **Certification campaigns + compliance evidence** | Review workflows assume broker write-back exists. Premature without standing-privilege reduction as a prerequisite | After JIT broker is deployed on at least one managed group |
| **AD expiring links / PAM feature support** | Requires AD forest functional mode 2012+ and schema extension. Add once write-back is proven in a lab | Part of JIT broker production hardening |
| **MFA / session signal integration** (Entra ID, Okta) | The policy engine needs MFA freshness to make deny decisions. MVP does not do deny — it reports | When broker write-back moves to production |
| **Kerberos TTL lab validation** | Important for JIT correctness but irrelevant for read-only discovery | When broker write-back moves to production |
| **App-level RBAC / OIDC auth** | Single-user or demo-auth is fine for MVP. Real roles (certifier vs admin vs auditor) come later | Multi-tenant or first customer pilot |
| **Large-domain scale testing (100k+ objects)** | Synthetic demo is 20–50 objects. Scale validation is important but not blocking for first engagements | Before first enterprise-scale deployment |
| **ServiceNow / ITSM webhook integration** | Approval routing from ITSM only matters when there are approvals (JIT broker deferred) | With broker write-back |
| **Manager-based approver routing** | Requires AD `manager` attribute populated and a workflow engine | With broker write-back |

---

## 3. MVP Architecture

```
React + Vite dashboard (read-only reporting)
         │
         ▼ HTTP
  ┌─────────────────────────────────────┐
  │  FastAPI Backend                     │
  │                                     │
  │  ┌─────────┐  ┌───────────────┐     │
  │  │ risk    │  │ blast-radius  │     │
  │  │ engine  │  │ engine        │     │
  │  └────┬────┘  └──────┬────────┘     │
  │       │              │              │
  │  ┌────▼──────────────▼────────┐     │
  │  │  AI triage (Claude/NVIDIA) │     │
  │  └───────────┬────────────────┘     │
  │              │                      │
  │  ┌───────────▼──────────────────┐   │
  │  │  Neo4j identity graph        │   │
  │  │  (users, groups, ACL edges)  │   │
  │  └───────────┬──────────────────┘   │
  │              │                      │
  │  ┌───────────▼────────────┐         │
  │  │  LDAP collector        │         │
  │  │  (read-only bind)      │         │
  │  └────────────────────────┘         │
  │                                     │
  │  ┌────────────────────────┐         │
  │  │  Winlog ingest          │         │
  │  │  (event → alert)        │         │
  │  └────────────────────────┘         │
  └─────────────────────────────────────┘
```

Key constraints:
- **All AD access is read-only.** The bind account needs only `LDAP` read rights — no write permissions anywhere.
- **Graph is the source of truth for analysis.** Queries compute effective membership by traversing `MEMBER_OF` chains up to depth 6. ACL edges are stored as typed relationships.
- **AI is grounded in graph data.** Every runbook cites specific graph evidence (group names, ACL rights, password ages). If the graph does not have the data, the field is UNKNOWN — not fabricated.
- **Dashboard is read-only.** No request/approve/deny UI. The Operations tab shows alerts; the Attack Paths tab shows paths; the identity detail shows risk and history.
- **All infrastructure runs in Docker Compose.** Single-node Neo4j, Postgres/TimescaleDB for event storage, Redis for queue. No Kubernetes, no cloud dependency for the MVP.

### Data flow

```
AD DC ──LDAP(S)──▶ Collector ──▶ Neo4j (graph)
                                      │
DC Security ──▶ Winlog ingest ──▶ Event store ──▶ AI triage ──▶ Alerts
                                      │
Dashboard ◀── API ────────────────────┘
```

- Collector is scheduled (cron or once daily for MVP). Real-time delta sync via USN is P1 hardening, not MVP.
- Winlog ingest is event-driven (POST `/ingest/winlog`). Batch or stream.
- AI triage is synchronous per event (or batch for backfill). No streaming inference.

---

## 4. Why This Order Is Safer and More Credible

### The risk of building write-back first

Every JIT broker or policy-enforcement feature depends on write access to Active Directory. Write access to privileged groups is **Tier 0 access** — compromising the broker account is a domain-takeover vector. Building write-back before discovery means:

- You do not know which groups are privileged (so you cannot scope the broker's write permission).
- You do not know which accounts have hidden escalation paths (so you cannot trust the reviewer's decisions).
- You cannot explain why a specific membership is risky (so you cannot defend a revocation).

### The credibility argument

A read-only discovery and analysis tool is:
- **Safe to deploy.** No change risk. No rollback plan needed. Minimal permission request.
- **Fast to value.** Day one: point it at a domain, get a report of every privileged account and every attack path.
- **A natural predecessor to enforcement.** "Here are the 47 accounts with standing Domain Admin access and the 12 ACL-based escalation paths to Tier 0" is a conversation starter. "Let me write to your Domain Admins group" is a conversation ender.
- **Sellable as a standalone assessment.** Even without JIT or cert, an attack-path report on crown-jewel groups is a billable deliverable for compliance (DORA Art. 9, NIS2 Art. 21).

### The validation loop

Read-only MVP proves the three claims a buyer needs to believe before they let you write:

1. **Your graph is accurate** — does the effective-membership query match ADUC?
2. **Your attack paths are real** — can a red team reproduce the ACL chain you found?
3. **Your AI runbooks are useful** — does the remediation advice actually reduce risk?

Only after all three are validated on real AD should you build the broker.

---

## 5. Prioritized Backlog (Build Order)

### Wave 1 — Core graph and discovery (MVP, ship now)

| # | Item | Effort | Depends on |
|---|------|--------|------------|
| 1 | LDAP collector: users, groups, computers, attributes | 3–4 wk | Read-only bind account |
| 2 | Neo4j identity graph model + loader | 2 wk | Collector output |
| 3 | ACL parsing: binary nTSecurityDescriptor → typed edges | 2 wk | Collector (needs objectSid resolution) |
| 4 | Risk rubric: additive scoring 0–100 | 1 wk | Graph model |
| 5 | Blast-radius queries: reachable privileged groups from any principal | 1 wk | Graph model + ACL edges |
| 6 | Attack-path queries: shortest-path to Tier 0 via membership + ACL | 2 wk | ACL edges + risk rubric |
| 7 | AI triage pipeline: graph context → LLM → runbook | 2 wk | Risk + blast-radius API |
| 8 | Dashboard: Operations feed, Attack Paths view, identity detail | 3–4 wk | All API endpoints |
| 9 | DC Security log ingest: event mapping + triage | 1 wk | AI triage pipeline |

**Wave 1 total:** ~17–19 wk solo, ~8–10 wk with two people

### Wave 2 — Analysis depth and reporting (MVP-hardening, ship next)

| # | Item | Effort | Depends on |
|---|------|--------|------------|
| 10 | Identity timeline: snapshot membership changes + drift detection | 2 wk | Collector scheduling |
| 11 | Exportable reports: PDF/JSON risk posture, attack paths, identity inventory | 2 wk | Wave 1 API |
| 12 | GPO link enumeration (GPO → OU → computer/group exposure) | 2 wk | LDAP collector |
| 13 | Service-account coverage analysis (SPN count, delegation, Kerberoast risk) | 1 wk | Risk rubric |
| 14 | Webhook/API alert export to SIEM (CEF or JSON) | 1 wk | DC log ingest |
| 15 | USN delta sync for incremental collection | 2 wk | LDAP collector |

**Wave 2 total:** ~10 wk solo, ~5 wk with two people

### Wave 3 — Multi-source enrichment (pilot-ready)

| # | Item | Effort | Depends on |
|---|------|--------|------------|
| 16 | Entra ID connector (users, groups, MFA status, app registrations) | 3 wk | Wave 2 |
| 17 | Okta connector (users, groups, MFA, app assignments) | 3 wk | Wave 2 |
| 18 | Hybrid correlation: AD sid → Entra/Okta user → unified identity | 2 wk | Connectors |
| 19 | Application permission analysis (OAuth scopes, consent grants) | 2 wk | Entra connector |
| 20 | Dashboard: Governance tab with compliance mapping (read-only) | 2 wk | Wave 2 + connectors |

**Wave 3 total:** ~12 wk solo, ~6 wk with two people

### Wave 4 — JIT broker (write-back, only after pilot validation)

| # | Item | Effort | Depends on |
|---|------|--------|------------|
| 21 | Broker request API (simulate mode, graph-only) | 2 wk | Wave 1 completed + validated |
| 22 | Policy engine: deny-by-default, TTL caps, Tier 0 approval routing | 2 wk | Risk rubric |
| 23 | LDAP write-back: group add/remove over LDAP | 2 wk | AD bind with write scope |
| 24 | AD expiring links / PAM feature support | 1 wk | Write-back |
| 25 | Kerberos TTL lab validation | 1 wk | Write-back |
| 26 | Break-glass exclusion (RULE-01) | <1 wk | Policy engine |

**Wave 4 total:** ~8 wk solo, ~4 wk with two people

---

## 6. Risks and Gaps in the Current Design

### AD discovery risks

| Risk | Severity | Mitigation |
|------|----------|------------|
| **Nested group depth exceeds traversal limit.** Current queries traverse `MEMBER_OF` up to depth 6. Real AD can have deeper nesting, especially with domain-local → global → universal group chains. | Medium | Make traversal depth configurable. Benchmark query performance at depth 8–10. Warn in the dashboard if truncation occurs. |
| **nTSecurityDescriptor parsing misses ACL types.** Current code handles DACL but not SACL (system ACEs). SACLs are less common for privilege escalation but can contain forwardable audit-config ACEs. | Low | Add SACL parsing in a follow-up. MVP reports "ACL edges from DACL only." |
| **objectSid resolution across domains.** The collector stores SIDs but cross-domain trustee resolution requires referral chasing or a global catalog lookup. SIDs from trusted domains resolve to UNKNOWN in MVP. | Medium | Document as a known limitation. Multi-forest is deferred. |
| **Replication delay causes stale reads.** LDAP reads hit a single DC by default. If changes replicate to that DC after the read window, the graph snapshot is stale. | Low | Timestamp every snapshot. Display `collected_at` in the dashboard. |
| **Group membership changes between collection and analysis.** Membership is a point-in-time read. A user added to Domain Admins one minute after collection is invisible until the next sweep. | Low (MVP) | Accept staleness for MVP. USN delta sync (Wave 2 item 15) reduces the window. |
| **LDAP page size limits.** Default max page size on Windows is 1000 objects. Large domains require multiple pages; failures in mid-page cause partial snapshots. | Medium | Implement page-size configuration and partial-snapshot detection. Log warnings on incomplete collections. |
| **Unicode/encoding issues in LDAP attributes.** Service accounts or groups with non-ASCII characters in sAMAccountName or DN can cause loader failures or graph inconsistencies. | Low | Validate and sanitize string attributes. Log and skip records with unresolvable encoding. |

### Service-account coverage gaps

| Gap | Impact | Workaround |
|-----|--------|------------|
| **gMSA accounts** have `objectClass=msDS-GroupManagedServiceAccount`, not `user`. Current filter misses them. | Service accounts invisible in graph | Add `msDS-GroupManagedServiceAccount` to the LDAP filter (Wave 2). |
| **Local admin rights (ADMIN_OF)** require SAMR enumeration per machine, not LDAP. SharpHound-style. | Incomplete blast radius — the dashboard shows AD-level privilege but not local admin sprawl | Document as UNKNOWN. Mark in the dashboard. |
| **Managed service accounts (MSA)** also use a different objectClass. | Same as gMSA | Include `msDS-ManagedServiceAccount` in the extended filter. |
| **Computer accounts (`DC01$`)** are in the graph but their local groups are not. | Cannot answer "who is local admin on this DC?" | Deferred. Not LDAP-derivable. |

### Analysis gaps

| Gap | Impact | Workaround |
|-----|--------|------------|
| **Constrained delegation to specific SPNs** is stored but not analyzed for escalation risk. A service with constrained delegation to `CIFS/DC01` is effectively Domain Admin on that server. | Missing attack-path edge | Add constrained-delegation analysis in Wave 2. |
| **Resource-based constrained delegation (RBCD)** is not parsed. RBCD allows a computer to delegate to a service if the service has `msDS-AllowedToActOnBehalfOfOtherIdentity` set. | Known BloodHound-class escalation path invisible | Add RBCD parsing in Wave 2. Medium complexity. |
| **AdminSDHolder / SDProp protection** is not modelled. Accounts with `adminCount=1` get re-ACLed every 60 minutes by SDProp. The ACL parsing picks this up indirectly, but membership changes that SDProp reverts are not tracked. | False positives on ACL edges that SDProp silently reverts | Document. Compare ACL snapshot at collection time vs 60 minutes later to detect SDProp interference. |
| **Group Managed Service Account (gMSA) password retrieval rights** are stored in `msDS-GroupMSAMembership`. Not a group membership, not parsed. | Cannot see which principals can retrieve gMSA passwords | Add `msDS-GroupMSAMembership` ACL parsing in follow-up. |
| **LAPS password read rights** are stored as an extended right on computer objects. Not parsed. | Cannot see who can read local admin passwords via LAPS | Add LAPS extended-right detection in follow-up. |
| **Kerberoastability** is inferred from SPN count > 0, which is correct but coarse. Does not distinguish AES-only (safe) from RC4 (roastable) SPN encryption types. | HIGH-risk flag on service accounts with only AES SPNs | Deferred until the collector reads msDS-SupportedEncryptionTypes. |
| **DCSync detection** requires both `GetChanges` and `GetChangesAll` on the domain root. Current logic handles this but only for the domain root — not for application partitions. | Narrow false-negative window | Document scope. Add Application partition check in Wave 2. |

### Deployment and operational risks

| Risk | Severity | Mitigation |
|------|----------|------------|
| **Collector network path to DC.** On-prem collector VM needs routable LDAP/LDAPS to a domain controller. Some orgs block this from non-AD-joined machines. | Medium | Deploy collector on a lightweight Windows VM joined to the domain, or use a domain-joined jump host. Document the requirement. |
| **Certificate validation for LDAPS.** Self-signed or internal CA certs require explicit trust configuration. | Low | Support `AD_IGNORE_CERT=true` for dev/lab (documented as insecure). Production must use valid certs. |
| **Dashboard exposes the graph via API.** If deployed without auth, anyone on the network can query privileged-account data. | High (deployment) | MVP assumes localhost-only deployment. Document that production deployment must sit behind a reverse proxy with OIDC/auth. |

---

## 7. Success Criteria

### MVP done when:

- [ ] LDAP collector runs against a real AD domain and populates the Neo4j graph with users, groups, computers, and ACL edges
- [ ] Risk rubric produces non-trivial scores (not all 0, not all 100) for every principal
- [ ] Attack-path queries find at least one multi-hop path to a privileged group
- [ ] AI triage generates a runbook from a real alert that includes specific graph evidence
- [ ] Dashboard shows: Operations feed, Attack Paths, identity detail view with risk breakdown
- [ ] DC Security log ingest maps 4662/4728/4769/4625 to typed alerts with triage
- [x] Export endpoint produces a risk-posture report (JSON or text)
- [ ] All AD access is read-only. No write permissions requested or configured.
- [ ] Offline demo graph runs without any external dependency (no AD, no LLM API key required)

### Pilot-ready (after Wave 2):

- [x] Identity timeline shows membership changes across snapshots
- [x] Exportable reports: JSON/text risk posture, attack paths, inventory, drift
- [x] GPO exposure enumeration for privileged groups
- [ ] Service-account Kerberoast risk analysis with delegated SPN context
- [x] USN delta sync reduces collection time for incremental updates
- [ ] SIEM export of alerts in CEF or standard JSON format

---

## 8. Design Constraints (Non-Negotiable)

1. **Read-only first.** No AD write access in MVP. If a feature requires Write or GenericWrite on any AD object, it is deferred.
2. **Graph evidence in every AI output.** If the AI runbook cannot cite a specific graph edge, attribute, or path, the runbook is not actionable. Hallucinated group names or ACL rights are unacceptable.
3. **UNKNOWN is honest.** If the collector cannot derive a field (MFA status, interactive login, local admin rights), the field is `None` — not fabricated, not defaulted. The risk rubric handles `None` as "no evidence" (neutral), not as "safe."
4. **No vaulting.** SecureOps does not store, rotate, or manage passwords. Break-glass accounts are referenced by name only; their credentials live in CyberArk or another vault.
5. **No session management.** SecureOps does not broker RDP/SSH sessions, record keystrokes, or intercept authentication. It answers authorization questions about group membership.
6. **Deny-by-default for the broker (when built).** The JIT broker, when it arrives, is deny-by-default. Every grant requires an explicit policy decision. No standing access can be granted through the broker.
7. **The dashboard is read-only.** No request/approve/deny buttons in MVP. The UI observes and reports; it does not act.