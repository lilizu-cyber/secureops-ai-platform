"""JIT access broker (Wave 4 — deferred).

Implements the "Broker" plane of the Privileged Access Graph Broker: request ->
policy decision -> time-boxed grant -> expiry -> audit. Access is granted by
adding the requester to a privileged group with a TTL (modelling AD's expiring
links / PAM optional feature), so authorization is controlled without owning the
account-provisioning system.

Design guardrails baked in (see the design canvas "Risks" section):
  * Break-glass accounts bypass the broker entirely (RULE-01) — policy denies them.
  * Deny-by-default policy: MFA, change-freeze, tier-based TTL caps, risk band.
  * Every step is written to an append-only audit trail.

No live AD in this phase: grants create a temporary JIT `MEMBER_OF` edge in Neo4j
with an `expires_at`, and the expiry sweep removes edges past their TTL — the same
lifecycle you'd wire to `Add-ADGroupMember -MemberTimeToLive` in production.
"""
