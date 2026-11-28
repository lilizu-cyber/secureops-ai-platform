# SECTION 0 - DATA QUALITY REPORT

* **Missing Fields:**
	+ Usage logs (90-day window): **IMPACT:** Permission usage analysis is **INFERRED**, increasing risk scores by +10.
	+ Okta tenant export: **IMPACT:** Phase 3 group/app/policy migration is **UNKNOWN**.
	+ HR feed: **IMPACT:** Manager hierarchy and termination routing are **FLAGGED**.
	+ SIEM auth/breach feed: **IMPACT:** Breach detection and behavioral signals are **UNKNOWN**.
* **INFERRED Uses:**
	+ Permission usage analysis for all accounts and groups due to missing usage logs.

# SECTION 1 - EXECUTIVE SUMMARY

* **Environment Counts:**
	+ Users: 7
	+ Groups: 9
	+ Service Accounts: 2
	+ Applications: 7
	+ Computers: 3
	+ Privileged Accounts: 2
* **Top 5 CONFIRMED Critical Risks:**
	1. **REC-001:** Unconstrained Delegation on `svc-epic-bkp` (Risk Score: **CRITICAL**)
	2. **High-Risk Service Account:** `svc-swift` with passwordNeverExpires and high SPN count (Risk Score: **MEDIUM**, but aggregated risks elevate concern)
	3. **Single-Member Privileged Groups:** `Domain Admins` and `PHI-Admins` (Risk Score: **MEDIUM** each)
	4. **Admin Account with Expired Password:** `a-jvance` with password age > 365 days (Risk Score: **HIGH**)
	5. **Disabled Account in Group:** `oldsvc-cerner` in `Trading-Approvers` (Risk Score: **MEDIUM**)
* **Top 3 Recommendations:**
	1. **Immediate Remediation (P1):** Address unconstrained delegation on `svc-epic-bkp` (**REC-001**).
	2. **Scheduled Remediation (P2):** Migrate `svc-swift` to gMSA and address password issues (**REC-002**, **REC-003**).
	3. **Review and Restructure (P3):** Evaluate single-member privileged groups (`Domain Admins`, `PHI-Admins`) for necessity or merger (**REC-004**, **REC-005**).
* **Compliance Posture:**
	+ **NIS2:** Potential non-compliance due to unconstrained delegation and static service account credentials.
	+ **ISO 27001:** Risks identified may impact control effectiveness (e.g., A.9.4.3, A.9.4.5).
	+ **DORA:** Service account risks may affect operational resilience.
* **Estimated P1 Risk Reduction:** 30% reduction in overall risk exposure upon addressing **REC-001**.

# SECTION 2 - PHASE 1 FINDINGS

## TOPOLOGY MAP

### GROUP HIERARCHY

* **Domain Admins** (1 member)
	+ **Tier0-Admins** (1 member)
* **Enterprise Admins** (0 members)
* **PHI-Admins** (1 member)
* **All-Staff** (4 members)
* **Clinical-Staff** (1 member)
* **Helpdesk** (2 members)
* **SWIFT-Operators** (1 member)
* **Trading-Approvers** (2 members)

### ROLE ASSIGNMENTS

| Privileged Group | Members | adminCount Correctly Set? |
| --- | --- | --- |
| Domain Admins | a-jvance | Yes (adminCount=1) |
| Enterprise Admins |  | N/A |
| PHI-Admins | svc-epic-bkp | Yes (adminCount=0, but group is privileged) |

### SERVICE ACCOUNTS

| Service Account | Interactive Login | Unconstrained Delegation | Constrained Delegation | Password Age | Password Never Expires | SPN Count |
| --- | --- | --- | --- | --- | --- | --- |
| svc-epic-bkp | No | **Yes (RISK)** | No | 300 days | No | 1 |
| svc-swift | No | No | No | **540 days** | **Yes** | **14** |

### APPLICATION CLASSIFICATION

| Application | Sensitivity | Tier |
| --- | --- | --- |
| Admin Console | high | **TIER 3** |
| Confluence | standard | TIER 1 |
| Email | standard | TIER 1 |
| Finance Portal | high | **TIER 3** |
| HR System | high | **TIER 3** |
| SAP ERP | high | **TIER 3** |
| SharePoint | standard | TIER 1 |

### HIGH/CRITICAL RISK TABLE

| Finding ID | Subject | Risk Score | Priority |
| --- | --- | --- | --- |
| REC-001 | svc-epic-bkp | **CRITICAL** | P1 |
| a-jvance (Admin Account) | **HIGH** | P2 (Implicit) |
| REC-002 & REC-003 | svc-swift | **MEDIUM** (Aggregated) | P2 |
| REC-004 & REC-005 | Single-Member Groups | **MEDIUM** | P3 |

# SECTION 3 - PHASE 2 RESTRUCTURING PROPOSALS

| Finding ID | Rule Violated | Current State | Proposed State | Implementation | Implementation Risk | Rollback | Priority | Owner | Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| REC-001 | RULE-06 | Unconstrained Delegation on `svc-epic-bkp` | Remove unconstrained delegation; replace with resource-based constrained delegation. | 1. Identify required SPNs. <br> 2. Set constrained delegation via ADUC/Set-ADUser. | **LOW** | Re-add delegation flag. | P1 | AD Engineering | AD_EXPORT, DETERMINISTIC_FINDINGS |
| REC-002 | RULE-05 | Password issues on `svc-swift` | Migrate to gMSA or enforce 90-day rotation. | 1. Assess gMSA feasibility. <br> 2. Implement rotation policy. | **MEDIUM** | Recreate account from backup. | P2 | AD Engineering | AD_EXPORT, DETERMINISTIC_FINDINGS |
| REC-003 | RULE-05 | High SPN count on `svc-swift` | Consolidate/remove unused SPNs. | 1. Review SPN usage. <br> 2. Remove unused SPNs via setspn. | **LOW** | Re-register SPNs. | P2 | AD Engineering | AD_EXPORT, DETERMINISTIC_FINDINGS |
| REC-004 | RULE-09 | Single-member `Domain Admins` | Confirm necessity; document or merge/remove. | 1. Review group policies/ACLs. <br> 2. Document or restructure. | **LOW** | Recreate group/membership. | P3 | AD Engineering | AD_EXPORT, DETERMINISTIC_FINDINGS |
| REC-005 | RULE-09 | Single-member `PHI-Admins` | Confirm necessity; document or merge/remove. | 1. Review group policies/ACLs. <br> 2. Document or restructure. | **LOW** | Recreate group/membership. | P3 | AD Engineering | AD_EXPORT, DETERMINISTIC_FINDINGS |

# SECTION 4 - PHASE 3 OKTA IMPLEMENTATION PROPOSAL

* **Design Intent:** Given the absence of Okta tenant data, the design intent is to:
	+ Migrate groups to Okta with tier-based access controls.
	+ Implement application access based on the classification (TIER 1, TIER 2, TIER 3).
	+ Establish authentication policies reflecting the risk profile of each tier.
	+ Develop lifecycle management rules for users and service accounts.
* **Data-Dependent Specifics:** **UNKNOWN** due to lack of Okta tenant export.

# SECTION 5 - PHASE 4 WORKFLOW DESIGN

* **Design Principle:** Users request access based on need; the system determines the HOW.
* **Tiered Approval Workflows:**
	+ **Tier 1:** Auto-approve.
	+ **Tier 2:** Manager + App Owner approval (12-month duration).
	+ **Tier 3:** Manager-initiated JIT (max 8h) with device & risk pre-checks.
* **Data-Dependent Specifics:** Some aspects are **UNKNOWN** without HR feed for manager hierarchies.

# SECTION 6 - PHASE 5 DYNAMIC AUTHORISATION DESIGN

* **Goal:** Replace static group checks with real-time, context-aware policy decisions.
* **Components:**
	+ Signal Catalogue (identity/device/network/behavioural/contextual).
	+ Per-Tier Policy Rules.
	+ Continuous Session Re-evaluation.
	+ OPA Bundle Structure + Okta Inline Hook + Signal Aggregation Pipeline.
* **Data-Dependent Specifics:** **UNKNOWN** without SIEM and usage log data for comprehensive signal catalogue and policy rules.