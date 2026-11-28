# CyberArk integration boundaries

How **CyberArk Privilege Cloud / PAM** relates to **SecureOps AI** (Privileged Access Graph
Broker). This document is the implementation reference for what we build, what we integrate, and
what we deliberately do not replicate.

**Positioning in one line:** CyberArk is the **credential and session** plane for onboarded
privileged accounts; SecureOps is the **AD authorization** plane for privileged **group
membership** (discover → JIT broker → certify).

---

## Architecture split

```
┌─────────────────────────────────────────────────────────────┐
│  ITSM (optional)          ServiceNow / BMC — approval SLA,  │
│                           escalations, on-call, holidays    │
└────────────────────────────┬────────────────────────────────┘
                             │ approval decision (webhook/API)
┌────────────────────────────▼────────────────────────────────┐
│  SECUREOPS — Authorization control plane                    │
│  Graph discovery · ACL attack paths · Role mining         │
│  JIT broker (policy, TTL, audit) · Certification · Winlog   │
└──────────────┬──────────────────────────────┬───────────────┘
               │                              │
               │ break-glass, service accts,  │ same humans may
               │ SP secrets, local admin      │ also use PSM checkout
┌──────────────▼──────────────────────────────▼───────────────┐
│  CYBERARK — Credential + session plane                        │
│  Vault · SRS · Platforms · PSM / SIA · Recordings · Auditors  │
└───────────────────────────────────────────────────────────────┘
               │
               ▼
        Target systems (known accounts on known hosts)
```

CyberArk assumes the privileged **account** is identified, onboarded to a **Platform**, and (for
full controls) the **credential is vaulted**. SecureOps assumes **group membership is
authorization** in AD and controls who may enter privileged groups, for how long, and why.

---

## CyberArk capability summary (from PAM Cloud training)

### Credential lifecycle (Vault + SRS)

| Capability | Description |
|------------|-------------|
| **Master Policy** | Org-wide defaults (rotation interval, baseline security) |
| **Platform** | Technology-specific overrides (Windows, Linux SSH, SAP, Entra app secrets) |
| **Onboarding** | Registers metadata only — does **not** create or change accounts on target until an operation runs |
| **Verify** | Confirm vault password = target password (drift detection) |
| **Change** | Rotate password per platform policy (SRS, cloud-generated, encrypted to connector) |
| **Reconcile** | Reset password via privileged reconcile account (e.g. Domain Admin, Entra SP with Application Administrator) |
| **Linked accounts** | Usages discovered but **not** auto-onboarded (Trojan-horse risk); admin review required |

### Access session plane (PSM / SIA)

| Capability | Requires vaulted credential? |
|------------|------------------------------|
| **Reason for access** | Partially — supported on Ad Hoc (user-supplied creds) |
| **Dual control (approval)** | Yes (full path) |
| **Exclusive access** | Yes |
| **OTP** | Yes |
| **PSM Ad Hoc** | Credentials **outside** vault → only reason-for-access; no dual control / exclusive / OTP |

### Governance and operations

| Area | CyberArk behavior |
|------|-------------------|
| **Workflow** | Access platform, **not** a BPM engine — advanced workflow via ServiceNow/BMC |
| **Manager approval** | Routes to AD `Manager` attribute when populated |
| **Auditor role** | Read-only: safes, audit logs, session recordings |
| **PSM Manager** | Real-time watch, suspend, resume, terminate sessions |
| **Recordings** | Temp on PSM → encrypted → Vault (`PSMRecordings`); segregate safes for GDPR (e.g. EU-only auditor role) |
| **SIEM** | Bidirectional — consume + export audit/session events |
| **Reporting** | Predefined reports only; no SQL/ODBC; custom = export + external processing |

---

## SecureOps capability summary (this repo)

| Plane | What it does |
|-------|----------------|
| **Discover** | LDAP collector, ACL parsing, attack paths, IAM rubric |
| **Mine** | Role mining from effective entitlements + HR attributes |
| **Broker** | Deny-by-default JIT group membership, TTL, audit, optional LDAP write-back |
| **Certify** | Review campaigns, revoke standing edges, DORA/NIS2/ISO/SOC 2/HIPAA/PCI evidence |
| **Detect** | Windows Security events → `/ingest/winlog` → triage alerts |

**Explicit non-goals:** vault, password rotation (SRS), PSM session brokering, session recording,
connector protocol, platform marketplace for password plugins.

---

## Capability matrix

| Capability | CyberArk | SecureOps | Action |
|------------|----------|-----------|--------|
| Vault secrets | Core | No | **Integrate** — break-glass, service accounts, SP secrets |
| Password verify / change / reconcile (SRS) | Core | No | **CyberArk owns** |
| Master Policy → Platform hierarchy | Core | Broker `BROKER_*` + per-group catalog/TTL | **Analog** — same design pattern |
| Account onboarding (metadata) | Per known account | Full-directory LDAP graph | **Complement** — discovery before vault onboarding |
| Privilege / path discovery | Weak | Graph + ACL attack paths | **SecureOps owns** |
| Unknown standing admins | Gap until onboarded | Rubric + attack paths + cert | **SecureOps owns** |
| Reason for access | Checkout / Ad Hoc | JIT `justification` field | **Aligned** |
| Dual control | Vault checkout approval | Tier 0 `needs_approval` + human `decide` | **Parallel** (authorization, not session) |
| Exclusive access | Credential lock | Time-boxed JIT membership | **Parallel** (time-exclusive, not password) |
| OTP | Vault-managed | No | **CyberArk owns** |
| ITSM workflow (SLA, escalations) | Integrate ServiceNow/BMC | Not built | **Build** — webhook on pending JIT |
| Manager-based approval | AD `Manager` | Not built | **Build** — collector + approver routing |
| PSM / SIA session monitoring | Core | No | **CyberArk owns** |
| Session recordings + GDPR safes | Core | No | **CyberArk owns** |
| Access certification (IGA-style) | Limited | Campaigns + compliance controls | **SecureOps owns** |
| Role / entitlement cleanup | No | Role mining | **SecureOps owns** |
| SIEM export (producer) | Audit + session events | Broker audit + cert (Neo4j); partial | **Build** — CEF/JSON export |
| SIEM import (consumer) | Yes | Winlog → `/ingest/winlog` | **SecureOps owns** DC identity events |
| Custom reporting / SQL | Blocked by design | Own graph + API | **SecureOps advantage** for compliance views |
| ZSP (empty privileged groups) | Not credential model | Core design | **SecureOps owns** |
| Entra client secret rotation | Via reconcile SP | No | **CyberArk owns** |

---

## Integration rules (implementation)

### RULE-01 — Break-glass never uses the broker

Already enforced in `backend/app/broker/policy.py` via `BROKER_BREAK_GLASS_ACCOUNTS`.

- Break-glass accounts (e.g. `break-glass-01`, `break-glass-02`) keep **standing** access.
- JIT requests **naming** break-glass accounts are **denied**.
- Those accounts are **vaulted in CyberArk** for checkout and emergency use — not broker-managed.

### RULE-02 — Vault credentials; broker authorization

| Asset | System |
|-------|--------|
| Password / client secret / local admin password | CyberArk (Platform + SRS) |
| Membership in `Domain Admins`, `PHI-Admins`, `SWIFT-Operators`, etc. | SecureOps JIT broker (+ write-back when `BROKER_WRITEBACK_MODE=ldap`) |
| Session to `EPIC-DB01` or `SWIFT-GW01` with vaulted cred | CyberArk PSM checkout |
| “May this nurse/trader be in PHI-Admins for 60 minutes?” | SecureOps policy + audit |

### RULE-03 — Ad Hoc ≈ standing privilege outside control

CyberArk **PSM Ad Hoc** (user-supplied credentials) mirrors **standing admin outside vault/broker**:

- Only weak controls (reason for access).
- Operational goal: **shrink** this class via discovery, certification, and JIT — not replicate Ad Hoc in SecureOps.

### RULE-04 — Do not duplicate SRS, PSM, or recording pipeline

No password generation, connector agents, or session video in this repo. Integration points are:

- **Events out** — broker audit, cert decisions → SIEM (same federation pattern as CyberArk).
- **Approvals in** — ITSM approval ID → `POST /broker/requests/{id}/decision` (future).

### RULE-05 — Compliance segregation

CyberArk: separate recording safes + GDPR Auditor role.

SecureOps analog (built/planned):

- Certification campaigns scoped to privileged groups (e.g. `PHI-Admins` only for healthcare reviews).
- Evidence export tagged by framework (DORA, HIPAA, etc.) — see `certification.compliance_evidence()`.
- App roles (roadmap): certifier ≠ broker admin ≠ platform auditor.

---

## Policy hierarchy mapping

| CyberArk | SecureOps | Config / code |
|----------|-----------|---------------|
| Master Policy (defaults) | Broker global policy | `BROKER_*` in `.env`, `app/broker/policy.py` |
| Platform override | Per-group catalog entry | `build_catalog()`, privileged + `max_ttl_minutes` |
| Per-account exception | **Anti-pattern** | Policy is requester + target **group**, not one-off accounts |
| Platform name exact match | Group `name` = sAMAccountName; write-back uses `dn` | Collector + `loader.py`, `provisioner.py` |

---

## Example: finance + healthcare estate

| Identity / system | CyberArk | SecureOps |
|-------------------|----------|-----------|
| `break-glass-01` | Vault, checkout, SRS if rotated | **Excluded** from broker (RULE-01) |
| `svc-swift` (14 SPNs) | Vault + platform rotation / reconcile | Graph risk + Kerberoast detection; **no** JIT for service password |
| `svc-epic-bkp` | Vault; Entra/AD reconcile as configured | Graph + DCSync path detection; delegation in rubric |
| `t-trader` | PSM checkout to trading jump host if vaulted | JIT request to `Trading-Approvers` / cert of standing access |
| `p-nurse` | Rarely vaulted | JIT to `Clinical-Staff`; low-risk auto-approve if policy allows |
| `PHI-Admins` membership | N/A (group not a vault object) | Broker catalog, TTL cap, Tier 0 approval, cert campaign |
| PSM recording of SWIFT session | `PSMRecordings` or finance-specific safe | Out of scope — link SIEM IDs in future correlation |

---

## What to build next (CyberArk-aware roadmap — MVP edition)

The MVP is **read-first**: no write-back, no JIT enforcement, no certification automation.
The priority is proving the discovery + attack-path loop before asking for write permissions.

### MVP priorities (ship now)

| Priority | SecureOps MVP work | Relates to CyberArk |
|----------|-------------------|---------------------|
| 1 | Read-only LDAP collector → full privileged-access inventory | Discovers standing admins CyberArk may not have onboarded |
| 2 | ACL attack-path analysis → typed takeover edges to Tier 0 | Reveals escalation paths vault-first PAM does not address |
| 3 | AI triage runbooks for DC Security events (4662/4728/4769/4625) | Correlates with PSM session logs in SIEM |
| 4 | Identity timeline + drift detection | Answers "who was added to Domain Admins since last snapshot?" |
| 5 | Exportable evidence (PDF/JSON) for compliance reporting | Provides the authorization-side evidence DORA/NIS2/SOC 2 require |

### Deferred (after MVP validation)

| Priority | SecureOps work | Relates to CyberArk |
|----------|----------------|---------------------|
| 6 | AD lab + LDAP write-back + Kerberos TTL test | Proves authorization control CyberArk does not provide |
| 7 | SIEM export (broker audit + cert events) | Same producer role as CyberArk audit feed |
| 8 | ServiceNow / ITSM webhook for `pending` JIT | Same pattern as CyberArk + ServiceNow |
| 9 | Manager-based approver from AD `manager` in collector | Parity with CyberArk native manager routing |
| 10 | Scoped cert campaigns + evidence export (PDF/JSON) | Analog to GDPR recording safes + auditor role split |
| 11 | App auth (OIDC) + SoD: certifier / approver / admin | Analog to Auditor vs PSM Manager vs platform admin |

**Do not build:** SRS, CPM, PSM connectors, session recording storage, platform import marketplace,
password reconciliation against Domain Admin (CyberArk + reconcile account already do this for
**passwords**; SecureOps reconciles **group membership** via expiry sweep + write-back — deferred).

---

## SIEM and audit correlation (target state)

Both systems should feed the same SIEM with **different event types**:

| Source | Example events |
|--------|----------------|
| **CyberArk** | Checkout, session start/end, recording available, password change, dual-control approval |
| **SecureOps** | JIT requested/granted/expired/revoked, write-back success/failure, cert item revoked, DCSync alert from winlog |

Correlation example: CyberArk session checkout for `t-trader` **after** SecureOps JIT grant to
`Trading-Approvers` — expected. Checkout **without** prior JIT grant — investigation.

Implementation status:

- **Ingest:** `POST /ingest/winlog`, `winlog_ingest` CLI — done.
- **Export:** not implemented — use Neo4j audit queries or add `/broker/audit/export` (roadmap).

---

## Configuration reference (SecureOps side)

```dotenv
# Break-glass: vault in CyberArk, never JIT (RULE-01)
BROKER_BREAK_GLASS_ACCOUNTS=break-glass-01,break-glass-02

# Groups the broker may manage (empty = all privileged groups in graph)
BROKER_MANAGED_GROUPS=PHI-Admins,Trading-Approvers,SWIFT-Operators

# simulate = graph only; ldap = also modify AD group membership
BROKER_WRITEBACK_MODE=simulate

# Optional: AD expiring links (PAM optional feature) when write-back is ldap
BROKER_WRITEBACK_USE_TTL=false
```

CyberArk Platform names must match **exactly** for onboarding (training note). SecureOps uses
**group `name`** (sAMAccountName) in the broker UI and **`dn`** for LDAP write-back — ensure
collector-loaded `dn` matches the live directory.

---

## Training concepts → interview / design checklist

| CyberArk principle | SecureOps equivalent |
|------------------|----------------------|
| Onboarding does not create accounts on target | Graph load is read-only; grant/revoke only changes **membership** |
| Exceptions at Platform, not per account | Managed groups + policy tiers, not per-user broker rules |
| Ad Hoc = weak controls when creds outside vault | Standing group membership outside broker = same class of risk |
| CyberArk is not a workflow engine | Broker does minimal approval; ITSM for complex workflow |
| Manager attribute for approval | Roadmap: `manager` from AD in collector |
| Auditor vs PSM Manager SoD | Roadmap: certifier vs session ops (we have no PSM) |
| GDPR recording segregation | Scoped cert campaigns + regional reviewer roles |
| No custom SQL on CyberArk audit DB | We own Neo4j + API — custom compliance views allowed |

---

## Related documentation

- [README](../../README.md) — broker, certification, winlog ingest
- [exercises.md](../exercises.md) — hands-on learning path
- [privileged-access-broker-design.canvas.tsx](C:\Users\iliri\.cursor\projects\c-Users-iliri-Downloads-secureOps-AI-Platform\canvases\privileged-access-broker-design.canvas.tsx) — product architecture and build-vs-buy
