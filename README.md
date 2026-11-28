# SecureOps AI — Read-First AD Authorization Visibility

AI-native AD authorization analysis and attack-path discovery.

This repo is the **read-first MVP** slice of a larger privileged-access graph broker. It discovers who has effective privileged access in Active Directory — through direct membership, nested groups, and ACL rights — computes risk scores and blast radius, explains attack paths, and generates AI triage runbooks grounded in graph evidence.

> **MVP principle: read-only first.** No AD write access. No JIT enforcement. No vaulting.  
> Prove the graph + AI differentiator before asking for write permissions.

---

## Architecture

```
React + Vite dashboard (read-only reporting)
         │
         ▼ HTTP
  ┌─────────────────────────────────────┐
  │  FastAPI Backend                     │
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

Infra (`infra/docker-compose.yml`): **Neo4j**, **PostgreSQL + TimescaleDB**, **Redis**.

---

## Repo layout

```
/backend   FastAPI service, graph client, risk + triage services, collectors
/web       React + TypeScript + Vite dashboard (read-only)
/infra     docker-compose for Neo4j / Postgres+Timescale / Redis
/docs      MVP scope, slide decks, integration references
```

---

## Quick start

Prerequisites: **Docker Desktop** (with WSL2 on Windows), **Python 3.12+**, **Node 18+**.

### 1. Start infrastructure
```bash
cd infra
docker compose up -d
```
Neo4j browser: http://localhost:7474  (user `neo4j`, password `secureops123`)

### 2. Backend
```bash
cd backend
python -m venv .venv
# Windows:  .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -e .
cp ../.env.example .env          # then optionally add your ANTHROPIC_API_KEY
python -m app.seed.seed_graph    # load synthetic AD + demo alerts into Neo4j
uvicorn app.main:app --reload --port 8000
```
API docs: http://localhost:8000/docs

### 3. Frontend
```bash
cd web
npm install
npm run dev
```
Dashboard: http://localhost:5173

---

## MVP scope — what you get

| Capability | What it does | Status |
|-----------|-------------|--------|
| **AD Discovery** | LDAP(S) collector: users, groups, computers, SPNs, delegation, ACLs | Built |
| **Identity graph (Neo4j)** | Nodes + MEMBER_OF edges + ACL takeover edges | Built |
| **Risk rubric** | Additive 0–100 scoring per identity | Built |
| **Blast radius** | Reachable privileged groups from any principal | Built |
| **Attack paths** | Shortest-path to Tier 0/1 crown jewels via membership + ACL chains | Built |
| **AI triage** | Claude/NVIDIA/offline runbooks with graph evidence | Built |
| **DC Security log ingest** | Event ID mapping (4662/4728/4769/4625) → alerts | Built |
| **Read-only dashboard** | Operations feed, Attack Paths, identity detail | Built |
| **Identity timeline + drift** | Membership change tracking across snapshots | Built |
| **Exportable reports** | PDF/JSON risk posture, attack paths, inventory, drift | Built (JSON + text) |
| **GPO exposure** | OU `gPLink` enumeration → users/computers under linked OUs | Built |
| **USN delta sync** | Incremental LDAP collect via `uSNChanged` watermark | Built |
| **Offline synthetic demo** | Finance/healthcare demo graph (no AD or API key required) | Built |

---

## What is intentionally deferred (not MVP)

| Feature | Why deferred |
|---------|-------------|
| JIT broker write-back (LDAP group add/remove) | Requires AD write access. Deferred until discovery loop is proven on real domains. |
| Role mining (frequent-itemset clustering) | Adds complexity without proving the core loop. Discovery + attack paths are sufficient to win a pilot. |
| Certification campaigns | Review workflows assume broker write-back. Premature without standing-privilege reduction. |
| AD expiring links / PAM feature | Requires forest functional mode 2012+. Part of broker write-back hardening. |
| Multi-domain / multi-forest | Architecture decision for later. MVP targets single-domain discovery. |
| SIEM/SOAR orchestration | Integrate via event export. MVP focuses on AD authorization, not orchestration. |

See **[docs/mvp-scope.md](docs/mvp-scope.md)** for the full keep / cut / defer list, prioritized backlog, and risk analysis. Naming conventions: **[docs/naming.md](docs/naming.md)**.

---

## Feature flags (deferred capabilities)

The read-first MVP hides write/action features by default. Enable explicitly in `backend/.env`:

```dotenv
FEATURES_BROKER_ENABLED=false        # JIT broker + Access tab (Wave 4)
FEATURES_CERTIFICATION_ENABLED=false # Certification campaigns (Wave 4+)
FEATURES_ROLE_MINING_ENABLED=false   # Role mining (Wave 4)
```

`GET /health` returns `mvp_mode: read-only` and a `features` map the dashboard uses to show or hide tabs.

---

## AI triage

If `ANTHROPIC_API_KEY` is set, triage uses **Claude**; else `NVIDIA_API_KEY` uses
**NVIDIA NIM**; else `OPENAI_API_KEY` uses **OpenAI**. Set `LLM_PROVIDER=nvidia` to
force NVIDIA when multiple keys are present. Otherwise it falls back to a deterministic,
rules-based generator so the whole thing runs offline for the demo.

---

## Live attack detection

Point a log forwarder at `POST /ingest/winlog` and SecureOps maps each Windows Security event to an `IdentityEvent`, scores it, and triages it:

| Event ID | Maps to |
|----------|---------|
| **4662** (replication rights on domain head) | `dcsync` |
| **4728 / 4732 / 4756** (member added to security-enabled group) | `privilege_escalation` |
| **4769** (RC4 service-ticket request / SPN roasting) | `kerberoasting` |
| **4625** (repeated failed logons) | `brute_force` |

```bash
# Map + triage a batch of exported events:
python -m app.collectors.winlog_ingest --dry-run events.json   # map + print, no writes
python -m app.collectors.winlog_ingest events.json             # triage + store as alerts
python -m app.collectors.winlog_ingest --demo                  # built-in sample events
```

---

## Timeline & drift (Wave 2)

Each collector load automatically captures a membership snapshot. Compare snapshots for drift:

```bash
cd backend
python -m app.seed.seed_timeline    # demo: baseline + t-trader -> PHI-Admins drift
```

```text
GET /timeline/snapshots
GET /timeline/drift
GET /timeline/principals/e-newadmin
POST /timeline/snapshots/capture?source=manual&label=pre-change
```

## Exportable reports (Wave 2)

```text
GET /reports/full?format=json
GET /reports/full?format=text       # print-to-PDF friendly
GET /reports/risk-posture
GET /reports/attack-paths
GET /reports/inventory
GET /reports/summary
```

Use the dashboard **Reports** tab for one-click downloads, drift summary, and GPO exposure.

## GPO enumeration & USN delta sync (Wave 2)

The LDAP collector reads `gPLink` / `gPOptions` on OUs and domain objects, stores
`OrganizationalUnit -[:LINKED_TO]-> GPO` edges, and exposes affected principals:

```bash
cd backend
python -m app.collectors.run_collector --full    # initial full scan + USN watermark
python -m app.collectors.run_collector --delta   # incremental uSNChanged merge
python -m app.collectors.offline_demo            # synthetic Finance/Healthcare GPO links
```

```text
GET /gpo/links
GET /gpo/exposure
GET /gpo/sync-state
```

Delta sync merges changed objects without clearing the graph. Tombstoned/deleted objects
are not removed automatically — schedule periodic `--full` refreshes for hygiene.

---

## Load real Active Directory data

Configure the `AD_*` keys in `backend/.env` (see `.env.example`) — a **read-only** service account is sufficient — then:

```bash
cd backend
python -m app.collectors.run_collector --dry-run   # connect + summarize, no writes
python -m app.collectors.run_collector --full      # full scan + GPO/OU + USN watermark
python -m app.collectors.run_collector --delta     # incremental uSNChanged merge
python -m app.collectors.run_collector             # auto: delta if watermark exists, else full
```

The collector reads users, groups, computers, OUs, GPO links, and account attributes for the risk rubric and attack-path analysis. Fields that do not exist in on-prem AD (`mfa_registered`, `interactive_login`, `ADMIN_OF`) are left as `UNKNOWN` — never fabricated.

---

## Hands-on exercises

Step-by-step exercises (offline demo first, AD lab later): **[docs/exercises.md](docs/exercises.md)**.

---

## Integrations

- **[CyberArk](docs/integrations/cyberark.md)** — capability matrix, integration boundaries (vault/session vs AD authorization broker), and build-vs-integrate roadmap.

---

## Executive briefs

- **[MVP scope & implementation plan](docs/mvp-scope.md)** — full keep/cut/defer, backlog, risk analysis.
- **[Naming conventions](docs/naming.md)** — Wave 1–4 vs IAM Agent report phases vs finding priority.
- **[AD cleanup playbook (demo)](docs/briefs/ad-cleanup-playbook-demo.md)** — ticket templates mapped to 11 attack paths; verify after fix.
