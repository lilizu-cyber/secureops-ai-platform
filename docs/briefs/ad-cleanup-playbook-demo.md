# AD Cleanup Playbook — Finance / Healthcare Demo Estate

**Purpose:** Turn SecureOps Attack Paths findings into **real AD remediation tickets**.  
**Scope:** Synthetic demo graph (`offline_demo`) — same pattern applies to live AD after collector run.  
**Principle:** SecureOps does **not** write to AD. AD / IAM engineering executes fixes; re-run collector to verify.

---

## Baseline (before cleanup)

| Metric | Typical demo value |
|--------|-------------------|
| Attack paths (ACL → Tier 0/1) | **11** |
| Entry identities | **2** (`t-trader`, `p-nurse`) |
| Root cause cluster | **Helpdesk** group ACEs on 4 objects + **1 direct ACE** on PHI-Admins |

**Success criteria after cleanup:**

- Attack paths → **0** (or only documented exceptions)
- Entry identities → **0**
- Drift: no new privileged adds without change ticket
- Export `evidence-report.json` before/after for audit

---

## Priority order (fix once, collapse many paths)

Fixing **Helpdesk ACLs** removes **8 of 11 paths** (both entry identities share the same bridge).

| Priority | Fix | Paths removed |
|----------|-----|---------------|
| **P1** | Remove Helpdesk **DCSync** on DC01 | 2 |
| **P2** | Remove Helpdesk **ForceChangePassword** on `a-jvance` | 4 (DA + EA via nesting) |
| **P3** | Remove Helpdesk **WriteDacl** on `Trading-Approvers` | 2 |
| **P4** | Remove Helpdesk **GenericWrite** on `SWIFT-GW01$` | 2 |
| **P5** | Remove **t-trader** **WriteDacl** on `PHI-Admins` | 1 |
| **P6** | Membership + design hygiene (see below) | Prevents recurrence |

---

## Ticket templates

Copy into ServiceNow / Jira / AD change record. Adjust approvers per your Tier 0 process.

---

### P1 — CRITICAL: Remove DCSync delegation from Helpdesk on domain controller

**Finding:** Attack path `t-trader` / `p-nurse` → `Helpdesk` → **DCSync** → `DC01$`  
**Risk:** Any Helpdesk member can replicate AD (domain hash dump). Tier 0. DORA/HIPAA critical.  
**Rule:** Effective privilege via ACL, not group membership — ADUC group view will **not** show this.

**Change:**

1. On **DC01** (or domain head object where ACE is attached), open **Advanced Security Settings** → **Security** tab.
2. Find ACE for **`Helpdesk`** (or `CORP\Helpdesk`) with extended rights:
   - *Replicating Directory Changes*
   - *Replicating Directory Changes All*
3. **Remove** those ACEs (both required for DCSync).
4. Do **not** grant replication rights to Tier 2 groups on DC or domain NC head.

**Verify:**

```powershell
# After change + replication settle:
cd backend
.\.venv\Scripts\python.exe -m app.collectors.offline_demo --no-alerts
curl http://localhost:8000/graph/attack-paths
```

Expect: **DCSync** stat = 0; no paths ending at `DC01$`.

**Rollback:** Restore ACE from change-record export / AD backup snapshot (document before change).

---

### P2 — CRITICAL: Remove ForceChangePassword on Domain Admin user `a-jvance`

**Finding:** Paths to **Domain Admins** and **Enterprise Admins** via  
`Helpdesk` → **ForceChangePassword** → `a-jvance` → `member of` → `Domain Admins` → …

**Risk:** Helpdesk member can reset DA password → full domain compromise.

**Change:**

1. On user object **`a-jvance`**, Security → Advanced.
2. Remove **`Helpdesk`** ACE granting **Reset Password** / `User-Force-Change-Password` extended right.
3. Confirm no other Tier 2 groups have FCP on Tier 0 user objects (run SecureOps export inventory).

**Alternative (design):** Delegate password reset only on OU `OU=Standard Users,…` via **Delegation Control Wizard** — never on admin OUs or admin users.

**Verify:** Re-collect; paths with target **Domain Admins** / **Enterprise Admins** via FCP should be **0**.

---

### P3 — HIGH: Remove WriteDacl on Tier 1 group `Trading-Approvers`

**Finding:** `Helpdesk` → **WriteDacl** → `Trading-Approvers`  
**Risk:** Finance trade-approval group ACL takeover — wire fraud / SoD (helpdesk or clinical user path).

**Change:**

1. On group **`Trading-Approvers`**, remove **`Helpdesk`** **Write permissions** / **Modify permissions** (WriteDacl).
2. Restrict group modification to **Tier 1 finance IAM** role only.

**Verify:** No attack paths with target `Trading-Approvers` and ACL edge from Helpdesk.

---

### P4 — HIGH: Remove GenericWrite on Tier 1 server `SWIFT-GW01$`

**Finding:** `Helpdesk` → **GenericWrite** → `SWIFT-GW01$`  
**Risk:** Tamper with payment gateway computer object in AD (crown jewel).

**Change:**

1. On computer object **`SWIFT-GW01$`**, remove **`Helpdesk`** GenericWrite / WriteDacl / GenericAll.
2. Server object ACLs should be owned by **Tier 1 server admins** only.

**Verify:** No paths ending at `SWIFT-GW01$`.

---

### P5 — CRITICAL: Remove cross-silo WriteDacl — `t-trader` on `PHI-Admins`

**Finding:** Direct 1-hop path **`t-trader` → WriteDacl → `PHI-Admins`** (not via Helpdesk).  
**Risk:** Finance user can seize healthcare admin group — HIPAA / SoD violation.

**Change:**

1. On group **`PHI-Admins`**, remove ACE for user **`t-trader`** (WriteDacl / Write permissions).
2. Investigate **who granted** the ACE (change log / ticket history); enforce SoD approval for cross-division ACL grants.

**Verify:** No 1-hop path from `t-trader` to `PHI-Admins`.

---

### P6 — MEDIUM: Membership and structural hygiene (prevents recurrence)

These are **Analysis tab** findings, not all shown as ACL attack paths.

#### P6a — Review Helpdesk membership

**Users:** `t-trader`, `p-nurse` (and any user without tier-2 support job function)

**Action:**

- Remove from **`Helpdesk`** if not active support staff.
- Require **separate** privileged support account for tier-2 operators (no dual finance/clinical + helpdesk).

**Verify:** Blast radius for `t-trader` / `p-nurse` no longer includes Helpdesk bridge (even after ACL fixes, membership should match job role).

#### P6b — Flatten risky nesting: `Tier0-Admins` → `Domain Admins`

**Finding:** `e-newadmin` reaches DA via ops group nesting (membership path, not ACL).

**Action:**

- Remove **`Tier0-Admins`** from **`Domain Admins`** (or remove nesting).
- Grant infra access via **JIT** (Wave 4) or dedicated vaulted admin accounts — not broad ops group nesting.

#### P6c — Service accounts (from Operations + Analysis)

| Account | Issue | Action |
|---------|-------|--------|
| `svc-epic-bkp` | Unconstrained delegation (RULE-06) | Remove unconstrained; use resource-based constrained delegation scoped to required SPNs |
| `svc-swift` | 14 SPNs, 540-day password (RULE-05) | Migrate to **gMSA**; remove unused SPNs |
| `oldsvc-cerner` | Disabled but still in privileged-ish group | Remove from groups; delete or archive account |

#### P6d — Single-member privileged groups (RULE-09)

**Groups:** `Domain Admins`, `PHI-Admins` (single member in demo)

**Action:** Add **secondary break-glass / deputy** per policy, or document named owner + annual review — avoid one-person Tier 0 groups without oversight.

---

## Path → ticket mapping (all 11)

| # | Source | Path (summary) | Ticket |
|---|--------|----------------|--------|
| 1 | t-trader | → PHI-Admins (WriteDacl) | **P5** |
| 2 | t-trader | → DC01 (Helpdesk → DCSync) | **P1** + **P6a** |
| 3 | p-nurse | → DC01 (Helpdesk → DCSync) | **P1** + **P6a** |
| 4 | t-trader | → Domain Admins (Helpdesk → FCP → a-jvance) | **P2** + **P6a** |
| 5 | p-nurse | → Domain Admins (same) | **P2** + **P6a** |
| 6 | t-trader | → Enterprise Admins (extends #4) | **P2** |
| 7 | p-nurse | → Enterprise Admins (extends #5) | **P2** |
| 8 | t-trader | → Trading-Approvers (Helpdesk → WriteDacl) | **P3** + **P6a** |
| 9 | p-nurse | → Trading-Approvers (same) | **P3** + **P6a** |
| 10 | t-trader | → SWIFT-GW01 (Helpdesk → GenericWrite) | **P4** + **P6a** |
| 11 | p-nurse | → SWIFT-GW01 (same) | **P4** + **P6a** |

---

## Verification runbook (after change window)

1. **Wait** for AD replication (typically 15–60 min; note DC used for LDAP read).
2. **Full collect** (not delta only, if ACLs changed on many objects):
   ```powershell
   cd backend
   .\.venv\Scripts\python.exe -m app.collectors.run_collector --full
   ```
   Or reload demo: `python -m app.collectors.offline_demo --no-alerts`
3. **Attack Paths** tab → Refresh → confirm path count.
4. **Reports** → download `evidence-report.json` → attach to change record.
5. **Timeline** → capture snapshot label `post-cleanup-YYYY-MM-DD` for drift baseline.
6. Optional: red-team spot-check — attempt to reproduce **one** path in lab (not production).

---

## Realistic timeline (production estate)

| Phase | Duration | Outcome |
|-------|----------|---------|
| Week 1 | Export + prioritize | P1–P5 tickets approved |
| Week 2 | Execute ACL removals (change window) | Helpdesk bridge collapsed |
| Week 3 | Membership + nesting (P6) | Entry identities reduced |
| Week 4 | Re-scan + audit export | Evidence pack for compliance |

Demo estate: **5 ACL changes + 2 membership reviews** can zero out all 11 paths in **one maintenance window**.

---

## What BloodHound would do differently (same cleanup)

BloodHound would show the same ACL edges after import. **Remediation is identical** — these tickets still apply. SecureOps adds **entry-identity count, drift, RULE findings, and export** so the cleanup program is easier to run and prove.

---

## Related docs

- [mvp-scope.md](../mvp-scope.md) — Wave 4 JIT (prevent standing mess returning)  
- [integrations/cyberark.md](../integrations/cyberark.md) — vault vs group authorization split  
