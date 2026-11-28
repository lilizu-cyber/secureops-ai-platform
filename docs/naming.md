# Naming conventions

SecureOps uses three different "phase" systems. Do not mix them.

## 1. Product waves (roadmap, README, code comments)

| Label | Scope | MVP status |
|-------|-------|------------|
| **Wave 1** | AD discovery, graph, ACL attack paths, risk rubric, blast radius, AI triage, read-only dashboard, winlog ingest | **Ship now** |
| **Wave 2** | Timeline/drift, exportable reports, GPO links, USN delta sync, SIEM export | MVP hardening |
| **Wave 3** | Entra/Okta connectors, hybrid correlation, read-only compliance mapping | Pilot enrichment |
| **Wave 4** | JIT broker, LDAP write-back, certification, role mining | **Deferred** |

### Old product-phase mapping

| Old label | New label |
|-----------|-----------|
| Phase 0 | Wave 1 foundation |
| Phase 1 (LDAP collector) | Wave 1 |
| Phase 2 (ACL / attack paths) | Wave 1 |
| Phase 3 (role mining) | Deferred (Wave 4) |
| Phase 4 (JIT broker) | Wave 4 |
| Phase 5 (certification) | Wave 4+ |

## 2. IAM Governance Agent report sections

In `backend/app/agents/prompts.py` and governance output, **Phase 1–5** refer to
*report structure* (AD discovery, restructuring, Okta, workflow, dynamic auth).
These are **not** product waves. Prefer "Section" in new docs if ambiguity arises.

**Phase 1B** in `rubric.py` is the rubric version identifier — keep as-is.

## 3. Finding remediation priority

**P1–P4** in findings and governance UI mean urgency of a *remediation item*
(e.g. P1 = remove unconstrained delegation). Unrelated to product waves.

## Feature flags

| Env var | Default (MVP) | Enables |
|---------|-----------------|---------|
| `FEATURES_BROKER_ENABLED` | `false` | `/broker/*` router, Access tab |
| `FEATURES_CERTIFICATION_ENABLED` | `false` | `/certification/*` router, Certification subtab |
| `FEATURES_ROLE_MINING_ENABLED` | `false` | `/agents/role-mining/*`, Role Mining subtab |

`GET /health` returns `mvp_mode` (`read-only` | `extended`) and `features` for the dashboard.

See [mvp-scope.md](mvp-scope.md) for full keep / cut / defer list.
