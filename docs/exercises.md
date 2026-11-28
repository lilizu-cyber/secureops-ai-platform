# SecureOps AI — Hands-On Exercises (MVP Edition)

Guided exercises for the **read-first MVP**: discovery, attack paths, risk scoring, AI triage,
identity timeline, and reporting. **No Active Directory lab is required for Exercises 1–9** —
use the offline finance/healthcare demo graph.

> Exercises 10–12 (JIT broker, role mining, certification) are **deferred** from the MVP and
> documented here for reference only. The MVP priority is reading the AD authorization surface —
> not writing to it.

For the interactive version, open the canvas beside chat:
`C:\Users\iliri\.cursor\projects\c-Users-iliri-Downloads-secureOps-AI-Platform\canvases\secureops-exercises.canvas.tsx`
(Command Palette → **Open Canvas** → `secureops-exercises`)

---

## Before you start

Prerequisites: **Docker Desktop**, **Python 3.12+**, **Node 18+**.

```powershell
# 1. Infrastructure
cd infra
docker compose up -d

# 2. Load the offline demo graph (finance/healthcare identities + ACL attack paths)
cd ..\backend
.\.venv\Scripts\python.exe -m app.collectors.offline_demo

# 3. API
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000

# 4. Dashboard (separate terminal)
cd ..\web
npm run dev
```

- Dashboard: http://localhost:5173
- API docs: http://localhost:8000/docs
- Neo4j Browser: http://localhost:7474 (`neo4j` / `secureops123`)

**Demo identities to know:**

| Account | Story |
|---------|-------|
| `e-newadmin` | Fresh admin via nested `Tier0-Admins` → `Domain Admins` |
| `svc-epic-bkp` | Epic backup service account, unconstrained delegation, DCSync-capable |
| `svc-swift` | SWIFT gateway service account, Kerberoastable (14 SPNs) |
| `t-trader` | Finance trader; ACL path to `PHI-Admins` via `WriteDacl` |
| `p-nurse` | Clinical staff, lower baseline risk |
| `oldsvc-cerner` | Disabled account still in a privileged group |

---

## Exercise 1 — Group membership = authorization

**Goal:** Internalize why auditing **group membership** matters more than vaulting passwords.

**Learn:** Kerberos PAC, standing privilege, why read-first discovery is the first step.

- [ ] Open Neo4j Browser and run:
  ```cypher
  MATCH (u:User {name: 'e-newadmin'})-[:MEMBER_OF*1..5]->(g:Group)
  RETURN u.name, g.name, g.privileged
  ```
- [ ] Dashboard → **Operations** → select `e-newadmin`. Note risk band and blast radius.
- [ ] Answer: *If this user logs in right now, what admin power travels with every Kerberos ticket?*

**Check:** You can explain why `e-newadmin` is dangerous without mentioning a vaulted password.

**Read:** `backend/app/collectors/offline_demo.py` (top comment block)

---

## Exercise 2 — The identity graph (Discover)

**Goal:** See how Active Directory becomes a Neo4j graph.

**Learn:** Users, groups, computers, `MEMBER_OF`, `dn` vs `name`.

- [ ] API: `GET http://localhost:8000/graph/principals`
- [ ] Neo4j:
  ```cypher
  MATCH (u:User)-[m:MEMBER_OF]->(g:Group {privileged: true})
  RETURN u.name, g.name, m.jit
  ORDER BY g.name
  ```
- [ ] Identify one **standing** membership (`jit` is null/false).

**Check:** You know `name` = sAMAccountName (UI) and `dn` = LDAP path (write-back, deferred).

**Read:** `backend/app/collectors/loader.py`

---

## Exercise 3 — ACL attack paths

**Goal:** Find privilege escalation that is **not** group membership.

**Learn:** `nTSecurityDescriptor`, takeover edges, multi-hop paths.

- [ ] Dashboard → **Attack Paths**. Find a path where `t-trader` reaches Tier 0 via a **red ACL edge**.
- [ ] Click `t-trader` — you should cross-link to **Operations**.
- [ ] Neo4j:
  ```cypher
  MATCH (u:User {name: 't-trader'})-[r]->(t)
  WHERE type(r) IN ['WRITE_DACL','FORCE_CHANGE_PASSWORD','CAN_DCSYNC']
  RETURN type(r), t.name
  ```

**Check:** You can explain how `t-trader` reaches Tier 0 without being in `Domain Admins`.

**Read:** `backend/app/collectors/ad_acl.py`, `backend/app/services/graph.py`

---

## Exercise 4 — IAM risk rubric

**Goal:** See how one additive rubric drives the entire risk posture.

**Learn:** Risk bands, factors, UNKNOWN fields (`mfa_registered`).

- [ ] Compare in **Operations**: `svc-epic-bkp` vs `p-nurse`.
- [ ] API:
  ```
  GET /graph/principals/svc-epic-bkp/risk
  GET /graph/principals/p-nurse/risk
  ```
- [ ] List 2–3 `factors` that push `svc-epic-bkp` higher.

**Check:** You understand `mfa_registered: null` means UNKNOWN, not "no MFA".

**Read:** `backend/app/services/rubric.py`

---

## Exercise 5 — Blast radius

**Goal:** For any principal, list every privileged group and computer they can reach.

**Learn:** Graph traversal, effective access, crown-jewel exposure.

- [ ] Dashboard → select `svc-epic-bkp` → view **Blast Radius**.
- [ ] API:
  ```
  GET /graph/principals/svc-epic-bkp/blast-radius
  ```
- [ ] Note how many privileged groups are reachable. Trace the path for one.

**Check:** You can explain blast radius in one sentence: "If this account is compromised, the attacker can reach these assets."

**Read:** `backend/app/services/blast_radius.py`

---

## Exercise 6 — Live attack detection (DC log → alert)

**Goal:** Trace reactive detection from Windows event to triaged alert.

**Learn:** Event IDs 4662 / 4728 / 4769 / 4625, mapping, time-to-detect.

- [ ] Dry-run mapping:
  ```powershell
  cd backend
  .\.venv\Scripts\python.exe -m app.collectors.winlog_ingest --demo --dry-run
  ```
  Expect 4 identity events: `privilege_escalation`, `dcsync`, `kerberoasting`, `brute_force`.
- [ ] Load alerts:
  ```powershell
  .\.venv\Scripts\python.exe -m app.collectors.winlog_ingest --demo
  ```
- [ ] Dashboard → **Operations** — open each alert, expand the runbook.
- [ ] In `winlog.py`, find which Event ID maps to `dcsync`.

**Check:** You can name the Event ID for DCSync and explain that detection is fast **once logs arrive**.

**Read:** `backend/app/collectors/winlog.py`, `backend/app/routers/ingest.py`

---

## Exercise 7 — AI triage runbooks

**Goal:** See how graph data grounds AI explanations.

**Learn:** LLM fallback chain, evidence citation, UNKNOWN handling.

- [ ] Dashboard → **Operations** → open the `dcsync` alert for `svc-epic-bkp`.
- [ ] Expand the **Runbook** — note that every claim cites a specific graph edge or attribute.
- [ ] Find a field where the runbook says UNKNOWN (e.g. MFA status). Confirm the graph does not have that data.
- [ ] API:
  ```
  GET /alerts?event_type=dcsync
  ```

**Check:** You can verify a runbook claim against the graph. If the runbook says "password is 410 days old," there is a matching `pwd_last_set_days` in Neo4j.

**Read:** `backend/app/services/llm.py`, `backend/app/services/triage.py`

---

## Exercise 8 — Identity timeline and drift detection

**Goal:** Track membership changes over time and detect ungoverned changes.

**Learn:** Snapshot comparison, drift events, temporal analysis.

- [ ] This exercise requires at least two collector snapshots. If running offline, the demo seeds a "day 1" and "day 2" state:
  ```powershell
  .\.venv\Scripts\python.exe -m app.seed.seed_timeline
  ```
- [ ] API:
  ```
  GET /timeline/principals/e-newadmin
  GET /timeline/drift
  GET /timeline/snapshots
  ```
- [ ] Dashboard → **Reports** tab — review drift events (privileged added/removed).
- [ ] Identify `t-trader -> PHI-Admins` as privileged drift after running `seed_timeline`.

**Check:** You can answer "who was added to Domain Admins since last week's snapshot?"

---

## Exercise 9 — Exportable evidence and reporting

**Goal:** Produce auditor-ready reports from graph data.

**Learn:** Report generation, compliance framing, export formats.

- [ ] API:
  ```
  GET /reports/risk-posture
  GET /reports/attack-paths
  GET /reports/inventory
  GET /reports/full?format=json
  GET /reports/full?format=text
  ```
- [ ] Dashboard → **Reports** tab — download full evidence (JSON or text).
- [ ] Open the text export — suitable for print-to-PDF; includes risk posture, attack paths, inventory, and drift.

**Check:** You have a JSON or text export showing privileged accounts, ACL attack paths, and drift (when snapshots exist).

**Read:** `backend/app/routers/reports.py`

---

## Deferred exercises (reference only — not MVP)

These exercises depend on features that require AD write access or add significant complexity.
They are documented here for reference when you move beyond the read-first MVP.

### Exercise 10 — JIT broker + Zero Standing Privilege (DEFERRED)

The JIT broker is documented in code (`backend/app/broker/`) but is **deferred from MVP**.
It requires AD write-back and is only relevant after the discovery loop is validated on real AD.

If you want to explore the broker logic in simulate mode:

```powershell
# Confirm BROKER_WRITEBACK_MODE=simulate in backend/.env
.\.venv\Scripts\python.exe -m pytest tests/test_policy.py -v
```

**Key decision:** The broker will be built in a later phase. The MVP's job is to produce the
discovery findings that justify a JIT pilot.

### Exercise 11 — Role mining (DEFERRED)

Role mining (`backend/app/agents/role_mining.py`) is **deferred from MVP**. Discovery +
attack paths are sufficient to win a pilot without the complexity of entitlement clustering.

### Exercise 12 — Access certification (DEFERRED)

Certification campaigns (`backend/app/agents/certification.py`) are **deferred from MVP**.
Review workflows assume broker write-back exists, making them premature before standing-privilege
reduction is underway.

---

## When to create an AD lab

| What you want to test | AD lab needed? | MVP priority? |
|----------------------|----------------|---------------|
| Exercises 1–9 (concepts, offline demo) | **No** | **MVP — do first** |
| Live LDAP collector (`run_collector`) | **Yes** | **MVP — validates real AD discovery** |
| Write-back (`BROKER_WRITEBACK_MODE=ldap`) | **Yes** | Deferred |
| Kerberos TTL (grant expires → ticket drops SIDs) | **Yes** | Deferred |
| Real DC Security log forwarding | **Yes** | **MVP — validates detection pipeline** |

**Right time for an AD lab:** after you comfortably finish **Exercises 1–9**, and specifically
after you want to validate the LDAP collector against a real domain controller. An AD lab is
**not required** to learn graph discovery, attack paths, risk scoring, AI triage, timeline,
or reporting — the offline demo covers all of that.

---

## AD lab exercises (after Exercises 1–9)

### Minimum lab setup

- 1 VM: **Windows Server 2022** Eval, 4 GB RAM, 60 GB disk
- Isolated network (host-only / private switch) — never on your home LAN domain
- Promote to DC: e.g. `corp.local`
- Create groups/users mirroring the demo (see table above)
- Service account: `svc-collector` — **read-only LDAP only**

### Lab A — Read-only collector

```dotenv
# backend/.env
AD_SERVER=dc01.corp.local
AD_USE_SSL=false          # lab only; use LDAPS in production
AD_BIND_DN=corp\svc-collector
AD_BIND_PASSWORD=...
AD_BASE_DN=DC=corp,DC=local
```

```powershell
.\.venv\Scripts\python.exe -m app.collectors.run_collector --dry-run
.\.venv\Scripts\python.exe -m app.collectors.run_collector
```

- [ ] Compare Neo4j graph to ADUC (Users & Computers) — do all memberships match?

### Lab B — Real Security logs

- [ ] Enable advanced audit policy on the DC.
- [ ] Export Security events to JSON; ingest:
  ```powershell
  .\.venv\Scripts\python.exe -m app.collectors.winlog_ingest events.json
  ```

### Lab C — Collector hardening (Wave 2)

- [x] USN delta sync: `uSNChanged` filter + `AdSyncState` watermark (`--full` / `--delta`).
- [x] GPO link enumeration: read `gPLink` and `gPOptions` on OUs → `GET /gpo/exposure`.
- [ ] ObjectSid resolution for cross-domain trustees.
- [ ] Test page-size limits with 10k+ objects.

Verify GPO exposure offline:

```powershell
cd backend
.\.venv\Scripts\python.exe -m app.collectors.offline_demo
curl http://localhost:8000/gpo/exposure
```

---

## Suggested schedule (MVP)

| Week | Focus | Requires AD? |
|------|-------|--------------|
| 1 | Exercises 1–3: graph, ACL attack paths, risk rubric | No |
| 2 | Exercises 4–6: blast radius, DC detection, AI triage | No |
| 3 | Exercises 7–9: timeline, reports, export | No |
| 4 | Lab A: live LDAP collector against a real DC | Yes |
| 5 | Lab B: real Security log ingest | Yes |
| 6+ | Collector hardening, USN sync, GPO enumeration | Yes (Wave 2) |

---

## One-line pitch (after Exercise 9)

> I can point a read-only LDAP collector at an AD domain and produce: a complete inventory of
> every privileged account, every ACL-based escalation path to Tier 0, AI-triage alerts from
> DC Security events, a drift timeline of membership changes, and exportable compliance evidence
> for DORA/HIPAA — without changing a single group membership or vaulting a single password.

---

## Related docs

- [README](../README.md) — quick start and MVP overview
- [MVP scope](mvp-scope.md) — full keep/cut/defer, backlog, risk analysis
- [privileged-access-broker-design.canvas.tsx](C:\Users\iliri\.cursor\projects\c-Users-iliri-Downloads-secureOps-AI-Platform\canvases\privileged-access-broker-design.canvas.tsx) — product architecture (reference for deferred features)
- [secureOps-AI-learning-path.canvas.tsx](C:\Users\iliri\.cursor\projects\c-Users-iliri-Downloads-secureOps-AI-Platform\canvases\secureOps-AI-learning-path.canvas.tsx) — code-reading order