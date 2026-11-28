"""Broker orchestration: the request -> decide -> grant -> expire lifecycle.

Ties the policy engine (decision point) to the store (enforcement + audit). Every
state transition writes an audit event, so the full chain
(request -> decision -> grant -> usage -> expiry) is reconstructable — the audit
requirement from step 6 of the broker flow.
"""

from __future__ import annotations

from app.broker import policy, provisioner, store
from app.broker.models import (
    AccessRequest,
    CatalogEntry,
    Decision,
    RequestStatus,
)
from app.config import settings
from app.db.neo4j_client import run_query


class BrokerError(RuntimeError):
    pass


def _is_managed(group: str, privileged: bool) -> bool:
    managed = settings.broker_managed_group_set
    if managed:
        return group in managed
    return privileged  # default: every privileged group is requestable


def _group_meta(group: str) -> dict | None:
    rows = run_query(
        """
        MATCH (g:Group {name: $name})
        OPTIONAL MATCH (m)-[:MEMBER_OF]->(g)
        RETURN g.name AS name, coalesce(g.privileged, false) AS privileged,
               g.description AS description, count(DISTINCT m) AS member_count
        """,
        {"name": group},
    )
    return rows[0] if rows else None


def build_catalog() -> list[CatalogEntry]:
    """Requestable groups: privileged groups (or the configured managed set)."""
    rows = run_query(
        """
        MATCH (g:Group)
        OPTIONAL MATCH (m)-[:MEMBER_OF]->(g)
        RETURN g.name AS name, coalesce(g.privileged, false) AS privileged,
               g.description AS description, count(DISTINCT m) AS member_count
        ORDER BY privileged DESC, name
        """
    )
    catalog: list[CatalogEntry] = []
    for r in rows:
        priv = bool(r["privileged"])
        if not _is_managed(r["name"], priv):
            continue
        catalog.append(
            CatalogEntry(
                group=r["name"],
                privileged=priv,
                tier="Tier 0" if priv else "standard",
                member_count=int(r["member_count"]),
                max_ttl_minutes=(
                    settings.broker_tier0_max_ttl_minutes
                    if priv
                    else settings.broker_max_ttl_minutes
                ),
                description=r.get("description"),
            )
        )
    return catalog


def submit_request(requester: str, group: str, justification: str,
                   ttl_minutes: int) -> AccessRequest:
    meta = _group_meta(group)
    if meta is None:
        raise BrokerError(f"Group '{group}' not found in the identity graph.")
    privileged = bool(meta["privileged"])
    if not _is_managed(group, privileged):
        raise BrokerError(f"Group '{group}' is not broker-managed / requestable.")

    decision = policy.evaluate(requester, group, ttl_minutes, privileged)

    if decision.decision == Decision.deny:
        status = RequestStatus.denied
    elif decision.decision == Decision.needs_approval:
        status = RequestStatus.pending
    else:
        status = RequestStatus.active  # will be activated below

    req = store.create_request(
        requester, group, justification, ttl_minutes, decision,
        RequestStatus.pending if status == RequestStatus.active else status,
    )
    store.add_audit(req.id, "requested", requester,
                    f"Requested {group} for {ttl_minutes} min: {justification}")
    store.add_audit(
        req.id, "decided", "system",
        f"{decision.decision.value.upper()} — " + " | ".join(decision.reasons),
    )

    if decision.decision == Decision.deny:
        store.add_audit(req.id, "denied", "system", "Policy denied the request.")
        return store.get_request(req.id)

    if decision.decision == Decision.auto_approve:
        req = store.activate_grant(
            req.id, requester, group, decision.allowed_ttl_minutes, approver="policy"
        )
        store.add_audit(
            req.id, "granted", "system",
            f"Auto-approved JIT membership in {group} for "
            f"{decision.allowed_ttl_minutes} min (expires {req.expires_at:%H:%M UTC}).",
        )
        _provision_grant(req, decision.allowed_ttl_minutes)
        return req

    return store.get_request(req.id)  # pending human approval


def decide_request(request_id: str, approver: str, approve: bool,
                   note: str | None = None) -> AccessRequest:
    req = store.get_request(request_id)
    if req is None:
        raise BrokerError(f"Request '{request_id}' not found.")
    if req.status != RequestStatus.pending:
        raise BrokerError(f"Request is '{req.status.value}', not pending approval.")

    if not approve:
        store.add_audit(request_id, "denied", approver, note or "Denied by approver.")
        return store.close_request(request_id, RequestStatus.denied, approver=approver)

    # Re-evaluate TTL cap at approval time (config may have changed).
    ttl = min(req.requested_ttl_minutes,
              settings.broker_tier0_max_ttl_minutes if req.target_privileged
              else settings.broker_max_ttl_minutes)
    store.add_audit(request_id, "approved", approver, note or "Approved by approver.")
    req = store.activate_grant(request_id, req.requester, req.group, ttl, approver)
    store.add_audit(
        request_id, "granted", approver,
        f"JIT membership in {req.group} for {ttl} min "
        f"(expires {req.expires_at:%H:%M UTC}).",
    )
    _provision_grant(req, ttl)
    return req


def revoke_request(request_id: str, actor: str, reason: str | None = None
                   ) -> AccessRequest:
    req = store.get_request(request_id)
    if req is None:
        raise BrokerError(f"Request '{request_id}' not found.")
    if req.status != RequestStatus.active:
        raise BrokerError(f"Request is '{req.status.value}', not active.")
    store.add_audit(request_id, "revoked", actor,
                    reason or "Access revoked before TTL.")
    closed = store.close_request(request_id, RequestStatus.revoked, approver=actor)
    _provision_revoke(req)
    return closed


def run_expiry_sweep() -> list[str]:
    """Revoke all grants past TTL. Idempotent — safe to call on every list/poll."""
    expired = store.expire_due_grants()
    for rid in expired:
        store.add_audit(rid, "expired", "system", "TTL elapsed — membership revoked.")
        req = store.get_request(rid)
        if req is not None:
            _provision_revoke(req)
    return expired


# --- Directory write-back -----------------------------------------------------
# The store already updated the graph (JIT MEMBER_OF edge); these push the same
# change to a live DC when BROKER_WRITEBACK_MODE=ldap, and always audit the result.
def _provision_grant(req: AccessRequest, ttl_minutes: int) -> None:
    result = provisioner.grant(req.requester, req.group, ttl_minutes, req.expires_at)
    _audit_writeback(req.id, "grant", result)


def _provision_revoke(req: AccessRequest) -> None:
    result = provisioner.revoke(req.requester, req.group)
    _audit_writeback(req.id, "revoke", result)


def _audit_writeback(request_id: str, op: str, result: provisioner.ProvisionResult) -> None:
    action = "writeback" if result.ok else "writeback_failed"
    store.add_audit(request_id, action, f"provisioner:{result.mode}", result.detail)
