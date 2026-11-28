"""Grant enforcement: turn a broker decision into real group membership.

Two modes, selected by ``BROKER_WRITEBACK_MODE``:

* ``simulate`` (default) — the graph is the source of truth. ``activate_grant`` /
  ``expire_due_grants`` in the store already write/remove the JIT ``MEMBER_OF``
  edge, so the provisioner only records that no directory write was attempted.
  Safe for demos, offline runs, and every unit test.
* ``ldap`` — additionally add/remove the member on a live domain controller over
  LDAP(S), using the same ``AD_*`` connection the collector uses (the bind
  account now needs **write** access, ideally scoped to the managed groups). With
  ``BROKER_WRITEBACK_USE_TTL`` the member is added as an AD **expiring link** (the
  PAM optional feature) so the directory enforces the TTL on its own.

The provisioner never raises into the lifecycle: a failed directory write is
captured in the returned :class:`ProvisionResult` and audited, but the graph
state (which the dashboard renders) still advances. ``ldap3`` is imported lazily
so nothing here is required unless LDAP write-back is actually turned on.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from app.config import settings
from app.db.neo4j_client import run_query


@dataclass
class ProvisionResult:
    ok: bool
    mode: str          # "simulate" | "ldap"
    detail: str        # human-readable outcome for the audit trail
    attempted: bool = False  # True only when a directory write was actually tried


def _dn_for(label: str, name: str) -> str | None:
    rows = run_query(
        f"MATCH (n:{label} {{name: $name}}) RETURN n.dn AS dn", {"name": name}
    )
    return rows[0]["dn"] if rows and rows[0].get("dn") else None


def _simulate(action: str, requester: str, group: str) -> ProvisionResult:
    return ProvisionResult(
        ok=True,
        mode="simulate",
        detail=f"Simulated {action}: {requester} {'->' if action == 'grant' else '-x'} "
               f"{group} (graph only; no directory write).",
        attempted=False,
    )


def grant(requester: str, group: str, ttl_minutes: int,
          expires_at: datetime | None = None) -> ProvisionResult:
    """Add `requester` to `group`. Graph is already updated by the store."""
    if not settings.broker_writeback_ldap:
        return _simulate("grant", requester, group)
    return _ldap_modify("add", requester, group, ttl_minutes, expires_at)


def revoke(requester: str, group: str) -> ProvisionResult:
    """Remove `requester` from `group`. Graph is already updated by the store."""
    if not settings.broker_writeback_ldap:
        return _simulate("revoke", requester, group)
    return _ldap_modify("remove", requester, group, 0, None)


def _ldap_modify(op: str, requester: str, group: str, ttl_minutes: int,
                 expires_at: datetime | None) -> ProvisionResult:
    """Perform the actual member add/remove on a live DC (best-effort)."""
    if not settings.ad_configured:
        return ProvisionResult(
            ok=False, mode="ldap", attempted=False,
            detail="LDAP write-back is on but AD_* is not configured; skipped directory write.",
        )

    group_dn = _dn_for("Group", group)
    user_dn = _dn_for("User", requester)
    if not group_dn or not user_dn:
        return ProvisionResult(
            ok=False, mode="ldap", attempted=False,
            detail=f"Could not resolve DNs (group_dn={bool(group_dn)}, "
                   f"user_dn={bool(user_dn)}); skipped directory write.",
        )

    try:
        from ldap3 import MODIFY_ADD, MODIFY_DELETE, Connection, Server
        from ldap3.core.exceptions import LDAPException
    except ImportError:
        return ProvisionResult(
            ok=False, mode="ldap", attempted=False,
            detail="ldap3 not installed; skipped directory write.",
        )

    # Expiring links (PAM optional feature) encode the TTL in the value itself:
    #   member;range=... is read-only; writes use <TTL=seconds>,<DN>.
    member_value = user_dn
    if op == "add" and settings.broker_writeback_use_ttl and ttl_minutes > 0:
        member_value = f"<TTL={ttl_minutes * 60}>,{user_dn}"

    change = MODIFY_ADD if op == "add" else MODIFY_DELETE
    try:
        server = Server(settings.ad_server, port=settings.ad_effective_port,
                        use_ssl=settings.ad_use_ssl)
        conn = Connection(server, user=settings.ad_bind_dn,
                          password=settings.ad_bind_password, auto_bind=True)
    except LDAPException as exc:
        return ProvisionResult(
            ok=False, mode="ldap", attempted=True,
            detail=f"LDAP bind failed during {op}: {exc}",
        )

    try:
        ok = conn.modify(group_dn, {"member": [(change, [member_value])]})
        if ok:
            ttl_note = (f" with TTL {ttl_minutes}m (expiring link)"
                        if op == "add" and settings.broker_writeback_use_ttl else "")
            return ProvisionResult(
                ok=True, mode="ldap", attempted=True,
                detail=f"Directory {op}: {requester} "
                       f"{'->' if op == 'add' else '-x'} {group}{ttl_note}.",
            )
        # A "member already exists / not present" result is benign — the desired
        # end state already holds, so treat it as success for idempotency.
        result = conn.result or {}
        code = result.get("result")
        if (op == "add" and code == 68) or (op == "remove" and code == 53):
            return ProvisionResult(
                ok=True, mode="ldap", attempted=True,
                detail=f"Directory {op} no-op (already in desired state) for "
                       f"{requester}/{group}.",
            )
        return ProvisionResult(
            ok=False, mode="ldap", attempted=True,
            detail=f"Directory {op} failed for {requester}/{group}: "
                   f"{result.get('description', 'unknown error')}.",
        )
    except Exception as exc:  # pragma: no cover - network/runtime failures
        return ProvisionResult(
            ok=False, mode="ldap", attempted=True,
            detail=f"Directory {op} raised for {requester}/{group}: {exc}",
        )
    finally:
        try:
            conn.unbind()
        except Exception:  # pragma: no cover
            pass
