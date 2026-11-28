# IAM Governance Report — `corp.local` (offline demo)

**Generated:** graph-derived analysis (Neo4j offline demo)  
**Engine:** deterministic rules + graph evidence (LLM narrative: start API + `use_llm=true` for NVIDIA expansion)  
**Domain:** Finance + healthcare synthetic estate (`SWIFT-GW01`, `PHI-Admins`, `Trading-Approvers`)

---

## SECTION 0 — DATA QUALITY REPORT

| Gap | Prefix | Impact |
|-----|--------|--------|
| No 90-day usage logs | **UNKNOWN** | RULE-01 / RULE-10 (unused access) cannot be CONFIRMED |
| `mfa_registered` null on all users | **UNKNOWN** | MFA +15 not applied; cannot claim “no MFA” |
| No Okta / Entra app export | **UNKNOWN** | Phase 1C app tiering incomplete |
| No HR feed | **FLAGGED** | Manager routing, termination workflows |
| No SIEM / breach feed | **UNKNOWN** | Behavioural signals unavailable |
| ACL edges in graph | **CONFIRMED** | Attack paths from `nTSecurityDescriptor` parsing |

---

## SECTION 1 — EXECUTIVE SUMMARY

**CONFIRMED:** Environment contains **7 users**, **9 groups**, **2 service accounts**, **3 computers**, **2 accounts** with effective Domain/Enterprise Admin reach.

### Top 5 critical risks (CONFIRMED)

1. **CONFIRMED:** `svc-epic-bkp` — Kerberos **unconstrained delegation** while member of `PHI-Admins` (REC-001, RULE-06, P1).
2. **CONFIRMED:** **Helpdesk** group holds **DCSync** on `DC01$` — any member (`t-trader`, `p-nurse`) has Tier 0 path (7 attack paths total).
3. **CONFIRMED:** `t-trader` (finance) has **WriteDacl** on `PHI-Admins` — cross-silo healthcare admin takeover without group membership.
4. **CONFIRMED:** `a-jvance` — standing Domain Admin, **410-day password**, score **70 HIGH**.
5. **CONFIRMED:** `e-newadmin` inherits Domain Admins via **Tier0-Admins → Domain Admins** nesting.

### Top 3 priority actions

| Priority | Action | Evidence |
|----------|--------|----------|
| P1 | Remove unconstrained delegation from `svc-epic-bkp` | REC-001 |
| P1 | Strip Helpdesk DCSync + ForceChangePassword ACLs | Attack paths (CONFIRMED) |
| P1 | Remove `t-trader` WriteDacl on `PHI-Admins` | Attack path (CONFIRMED) |

**INFERRED compliance posture:** Gaps vs DORA Art. 9, HIPAA §164.308(a)(4), NIS2 Art. 21(2)(i) on privileged access segregation and service-account hygiene.

---

## SECTION 2 — PHASE 1 FINDINGS

### 1A. Topology (CONFIRMED)

```
Enterprise Admins
  └── Domain Admins (member: a-jvance)
        └── Tier0-Admins (member: e-newadmin)

PHI-Admins (svc-epic-bkp)     [ACL: t-trader WriteDacl]
Trading-Approvers (t-trader, oldsvc-cerner)
SWIFT-Operators (svc-swift)
Helpdesk (p-nurse, t-trader)  [ACL: DCSync → DC01$, FCP → a-jvance]
```

| Check | Result |
|-------|--------|
| Circular groups | **CONFIRMED:** none |
| Nesting depth > 3 | **CONFIRMED:** none (max 2) |
| Single-member privileged groups | **CONFIRMED:** Domain Admins, PHI-Admins |

### 1B. Risk scores — HIGH+ (CONFIRMED)

| Account | Score | Band | Top factors |
|---------|------:|------|-------------|
| a-jvance | 70 | HIGH | +30 DA/EA, +20 adminCount, +20 pwd >365d |
| oldsvc-cerner | 45 | MEDIUM | +25 disabled in group |
| svc-swift | 40 | MEDIUM | +20 pwd >365d, +10 pwd never exp, +10 SPN>10 |
| e-newadmin | 30 | MEDIUM | +30 DA/EA (nested) |
| svc-epic-bkp | 25 | MEDIUM | +25 unconstrained delegation |

### Attack paths (CONFIRMED)

| Source | Target | ACL rights |
|--------|--------|------------|
| t-trader | PHI-Admins | WRITE_DACL |
| t-trader / p-nurse | DC01$ | CAN_DCSYNC (via Helpdesk) |
| t-trader / p-nurse | Domain Admins | FORCE_CHANGE_PASSWORD → a-jvance |

---

## SECTION 3 — PHASE 2 RESTRUCTURING PROPOSALS

### Rules engine (CONFIRMED)

| ID | Rule | Pri | Subject |
|----|------|-----|---------|
| REC-001 | RULE-06 | P1 | svc-epic-bkp — remove unconstrained delegation |
| REC-002 | RULE-05 | P2 | svc-swift — password age 540d |
| REC-003 | RULE-05 | P2 | svc-swift — 14 SPNs (Kerberoast) |
| REC-004 | RULE-09 | P3 | Domain Admins — single-member group |
| REC-005 | RULE-09 | P3 | PHI-Admins — single-member group |

### Graph-confirmed additions (not yet in rules engine)

**REC-006 (P1) — Helpdesk ACL remediation**  
- **CONFIRMED:** Helpdesk → DCSync on DC; FCP on `a-jvance`  
- **PROPOSED:** Remove replication rights; JIT broker for break-glass password reset  
- **ROLLBACK:** Restore ACEs from SD export backup  

**REC-007 (P1) — Cross-silo SoD**  
- **CONFIRMED:** `t-trader` WriteDacl on `PHI-Admins`  
- **PROPOSED:** Remove ACE; enforce finance ≠ PHI admin path (HIPAA SoD)  

**REC-008 (P2) — Flatten Tier0-Admins nesting**  
- **CONFIRMED:** `e-newadmin` gets DA via ops group nesting  
- **PROPOSED:** Remove DA nesting; JIT broker for Tier 0  

**REC-009 (P2) — Disabled account in finance group**  
- **CONFIRMED:** `oldsvc-cerner` disabled in `Trading-Approvers`  
- **PROPOSED:** Remove membership; archive account  

---

## SECTIONS 4–6 — Okta / workflows / dynamic auth

**UNKNOWN** — no Okta tenant, HR, or SIEM data.  
**INFERRED design intent:** Tier 3 JIT via SecureOps broker (`PHI-Admins`, `Trading-Approvers`); break-glass in CyberArk only.

---

## Regenerate with NVIDIA LLM

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
# separate terminal:
Invoke-RestMethod "http://localhost:8000/agents/restructuring/proposal?use_llm=true&max_tokens=8000" |
  Select-Object engine, findings
```

Or: **Governance → Restructuring → Generate** in the dashboard.

---

*Cursor rule: `.cursor/rules/iam-governance-agent.mdc`*
