"""Active Directory / LDAP collector (Wave 1 — MVP discovery).

Connects to a domain controller over LDAP(S), pages through users, groups, and
computers, and normalizes them into an `ADSnapshot` that mirrors the platform's
graph model. `ldap3` is imported lazily so the rest of the backend runs without
it installed and so unit tests can exercise the normalization logic offline.

Scope (v1, LDAP-only):
  * Nodes:  User, Group, Computer
  * Edges:  (:User)-[:MEMBER_OF]->(:Group), (:Group)-[:MEMBER_OF]->(:Group)
  * Account attributes for the IAM rubric (enabled, adminCount, password age,
    delegation, SPN count, department, title, ...).

Known gaps (documented, not faked — the IAM uncertainty protocol applies):
  * ADMIN_OF (local admin rights on computers) needs SAMR/session enumeration
    (SharpHound-style) and is NOT derivable from LDAP alone -> left empty.
  * mfa_registered lives in Entra ID / Okta, not AD -> left None (UNKNOWN).
  * interactive_login for service accounts is a GPO ("Deny log on locally")
    decision, not an object attribute -> left None (UNKNOWN).
  * Application / Permission nodes come from Entra app registrations in a later
    collector, not from on-prem AD.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.collectors import ad_acl, ad_attrs, ad_gpo
from app.config import settings

# Attribute sets requested per object class. objectSid + nTSecurityDescriptor
# power ACL / attack-path analysis (Wave 1).
_USER_ATTRS = [
    "sAMAccountName", "distinguishedName", "displayName", "userPrincipalName",
    "userAccountControl", "adminCount", "pwdLastSet", "lastLogonTimestamp",
    "servicePrincipalName", "msDS-AllowedToDelegateTo", "memberOf",
    "department", "title", "description", "objectSid", "nTSecurityDescriptor",
]
_GROUP_ATTRS = [
    "sAMAccountName", "distinguishedName", "groupType", "adminCount",
    "member", "memberOf", "managedBy", "description",
    "objectSid", "nTSecurityDescriptor",
]
_COMPUTER_ATTRS = [
    "sAMAccountName", "distinguishedName", "dNSHostName",
    "operatingSystem", "userAccountControl", "objectSid", "nTSecurityDescriptor",
]

# LDAP filters (paged searches).
_USER_FILTER = "(&(objectCategory=person)(objectClass=user))"
_GROUP_FILTER = "(objectClass=group)"
_COMPUTER_FILTER = "(objectClass=computer)"
_OU_FILTER = "(objectClass=organizationalUnit)"
_DOMAIN_FILTER = "(objectClass=domain)"
_GPO_FILTER = "(objectClass=groupPolicyContainer)"

_OU_ATTRS = ["ou", "distinguishedName", "gPLink", "gPOptions", "name", "description"]
_GPO_ATTRS = ["displayName", "name", "distinguishedName", "gPCFileSysPath"]


@dataclass
class ADSnapshot:
    """Normalized directory data, ready for the loader."""

    users: list[dict] = field(default_factory=list)
    groups: list[dict] = field(default_factory=list)
    computers: list[dict] = field(default_factory=list)
    user_memberships: list[dict] = field(default_factory=list)   # {"user_dn", "group_dn"}
    group_nesting: list[dict] = field(default_factory=list)      # {"child_dn", "parent_dn"}
    # ACL attack edges: {"source_dn", "target_dn", "right"} where `right` is one of
    # GenericAll / WriteDacl / WriteOwner / GenericWrite / ForceChangePassword /
    # AddMember / DCSync.
    acl_edges: list[dict] = field(default_factory=list)
    organizational_units: list[dict] = field(default_factory=list)
    gpos: list[dict] = field(default_factory=list)
    gpo_links: list[dict] = field(default_factory=list)
    collected_at: str = ""
    base_dn: str = ""
    sync_mode: str = "full"  # full | delta
    usn_high_water: int | None = None
    changed_dns: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return {
            "users": len(self.users),
            "groups": len(self.groups),
            "computers": len(self.computers),
            "organizational_units": len(self.organizational_units),
            "gpos": len(self.gpos),
            "gpo_links": len(self.gpo_links),
            "user_memberships": len(self.user_memberships),
            "group_nesting": len(self.group_nesting),
            "acl_edges": len(self.acl_edges),
        }


class ADCollectorError(RuntimeError):
    pass


def _first(value: Any) -> Any:
    """ldap3 returns attributes as lists; collapse single-valued ones."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v]
    return [str(value)]


def _coerce_sid(value: Any) -> str | None:
    """objectSid may arrive as an ldap3-formatted string or raw bytes."""
    value = _first(value)
    if value is None:
        return None
    if isinstance(value, (bytes, bytearray)):
        return ad_acl._sid_to_string(bytes(value)) or None
    return str(value)


def _raw_sd(value: Any) -> bytes | None:
    value = _first(value)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return None


def _normalize_user(dn: str, attrs: dict, privileged_dns: set[str]) -> dict:
    uac = _first(attrs.get("userAccountControl"))
    uac = int(uac) if uac is not None else None
    spns = _as_list(attrs.get("servicePrincipalName"))
    member_of = _as_list(attrs.get("memberOf"))
    sam = _first(attrs.get("sAMAccountName"))

    return {
        "sAMAccountName": sam,
        "dn": dn,
        "sid": _coerce_sid(attrs.get("objectSid")),
        "display_name": _first(attrs.get("displayName")) or sam,
        "upn": _first(attrs.get("userPrincipalName")),
        "enabled": ad_attrs.is_enabled(uac),
        "admin_count": int(_first(attrs.get("adminCount")) or 0),
        "pwd_last_set_days": ad_attrs.days_since(_first(attrs.get("pwdLastSet"))),
        "last_logon_days": ad_attrs.days_since(_first(attrs.get("lastLogonTimestamp"))),
        "password_never_expires": ad_attrs.password_never_expires(uac),
        "unconstrained_delegation": ad_attrs.unconstrained_delegation(uac),
        "constrained_delegation": ad_attrs.constrained_delegation(
            uac, attrs.get("msDS-AllowedToDelegateTo")
        ),
        "spn_count": ad_attrs.spn_count(spns),
        "is_service": ad_attrs.is_service_account(spns, sam),
        # Not derivable from LDAP alone — kept explicit so the rubric treats
        # them as UNKNOWN rather than false-negative.
        "mfa_registered": None,
        "interactive_login": None,
        "department": _first(attrs.get("department")),
        "title": _first(attrs.get("title")),
        "description": _first(attrs.get("description")),
        "member_of_dns": member_of,
        "privileged_via": sorted(set(member_of) & privileged_dns),
    }


def _infer_computer_tier(
    sam: str | None,
    dns_host: str | None,
    *,
    tier1_patterns: set[str] | None = None,
) -> int | None:
    """Classify servers: DC → Tier 0; crown-jewel patterns → Tier 1."""
    name = (sam or "").upper()
    host = (dns_host or "").upper()
    combined = f"{name}{host}"
    if name.startswith("DC") or "-DC" in combined or combined.startswith("DC"):
        return 0
    if tier1_patterns and any(p.upper() in combined for p in tier1_patterns):
        return 1
    return None


def _normalize_group(
    dn: str, attrs: dict, privileged_names: set[str], tier1_names: set[str] | None = None,
) -> dict:
    sam = _first(attrs.get("sAMAccountName"))
    admin_count = int(_first(attrs.get("adminCount")) or 0)
    privileged = (sam in privileged_names) or admin_count == 1
    tier1 = bool(sam and tier1_names and sam in tier1_names and not privileged)
    return {
        "sAMAccountName": sam,
        "dn": dn,
        "sid": _coerce_sid(attrs.get("objectSid")),
        "admin_count": admin_count,
        "privileged": privileged,
        "tier1": tier1,
        "managed_by": _first(attrs.get("managedBy")),
        "description": _first(attrs.get("description")),
        "member_dns": _as_list(attrs.get("member")),
        "member_of_dns": _as_list(attrs.get("memberOf")),
    }


def _normalize_computer(
    dn: str,
    attrs: dict,
    *,
    tier1_patterns: set[str] | None = None,
) -> dict:
    sam = _first(attrs.get("sAMAccountName"))
    dns_host = _first(attrs.get("dNSHostName"))
    return {
        "sAMAccountName": sam,
        "dn": dn,
        "sid": _coerce_sid(attrs.get("objectSid")),
        "dns_host_name": dns_host,
        "operating_system": _first(attrs.get("operatingSystem")),
        "tier": _infer_computer_tier(sam, dns_host, tier1_patterns=tier1_patterns),
    }


def _build_acl_edges(
    raw_objects: list[tuple[str, dict]],
    sid_to_dn: dict[str, str],
) -> list[dict]:
    """Parse each object's nTSecurityDescriptor into attack edges.

    An ACE says "trustee SID holds <rights> over THIS object". We resolve the
    trustee SID to a DN we collected and emit one edge per dangerous right.
    DCSync is derived here: it needs BOTH GetChanges and GetChangesAll on the
    same (domain-head) object.
    """
    edges: list[dict] = []
    for target_dn, attrs in raw_objects:
        sd = _raw_sd(attrs.get("nTSecurityDescriptor"))
        if not sd:
            continue
        for trustee_sid, rights in ad_acl.analyze_descriptor(sd).items():
            source_dn = sid_to_dn.get(trustee_sid)
            if not source_dn or source_dn == target_dn:
                continue
            if "GetChanges" in rights and "GetChangesAll" in rights:
                edges.append({"source_dn": source_dn, "target_dn": target_dn,
                              "right": "DCSync"})
            for right in rights:
                if right in ("GetChanges", "GetChangesAll"):
                    continue  # only meaningful combined (as DCSync)
                edges.append({"source_dn": source_dn, "target_dn": target_dn,
                              "right": right})
    return edges


def _resolve_base_dn(conn: Any, configured: str) -> str:
    if configured.strip():
        return configured.strip()
    # Auto-detect the default naming context from RootDSE.
    conn.search("", "(objectClass=*)", search_scope="BASE",
                attributes=["defaultNamingContext"])
    if conn.entries:
        ctx = conn.entries[0].entry_attributes_as_dict.get("defaultNamingContext")
        if ctx:
            return ctx[0]
    raise ADCollectorError(
        "Could not auto-detect base DN from RootDSE; set AD_BASE_DN explicitly."
    )


def _paged_search(
    conn: Any,
    base_dn: str,
    ldap_filter: str,
    attributes: list[str],
    controls: Any = None,
) -> list[tuple[str, dict]]:
    results: list[tuple[str, dict]] = []
    entry_generator = conn.extend.standard.paged_search(
        search_base=base_dn,
        search_filter=ldap_filter,
        attributes=attributes,
        paged_size=settings.ad_page_size,
        controls=controls,
        generator=True,
    )
    for entry in entry_generator:
        if entry.get("type") != "searchResEntry":
            continue
        dn = entry.get("dn")
        attrs = entry.get("attributes", {})
        if dn:
            results.append((dn, attrs))
    return results


def collect(*, mode: str = "auto") -> ADSnapshot:
    """Connect to AD and return a normalized snapshot. Requires ldap3 + config.

    mode:
      auto  — delta if a prior USN sync state exists, else full
      full  — always full directory scan (+ GPO/OU)
      delta — incremental uSNChanged scan (requires prior full sync state)
    """
    if not settings.ad_configured:
        raise ADCollectorError(
            "Active Directory is not configured. Set AD_SERVER and AD_BIND_DN in .env "
            "(see .env.example), or use the synthetic seeder: python -m app.seed.seed_graph"
        )
    try:
        from ldap3 import ALL, Connection, Server
        from ldap3.core.exceptions import LDAPException
    except ImportError as exc:  # pragma: no cover
        raise ADCollectorError(
            "ldap3 is not installed. Run: pip install -e . (adds ldap3>=2.9)"
        ) from exc

    from app.collectors.usn_sync import delta_filter, get_sync_state, read_root_dse_usn, save_sync_state

    server = Server(
        settings.ad_server,
        port=settings.ad_effective_port,
        use_ssl=settings.ad_use_ssl,
        get_info=ALL,
    )
    try:
        conn = Connection(
            server,
            user=settings.ad_bind_dn,
            password=settings.ad_bind_password,
            auto_bind=True,
        )
    except LDAPException as exc:
        raise ADCollectorError(f"LDAP bind failed: {exc}") from exc

    try:
        from ldap3.protocol.microsoft import security_descriptor_control
        sd_control = security_descriptor_control(sdflags=0x07)
    except Exception:  # pragma: no cover
        sd_control = None

    try:
        root = read_root_dse_usn(conn)
        base_dn = _resolve_base_dn(conn, settings.ad_base_dn or root["base_dn"])
        state = get_sync_state()
        use_delta = mode == "delta" or (mode == "auto" and state is not None)
        if mode == "delta" and state is None:
            raise ADCollectorError(
                "No USN sync state found. Run a full collect first: "
                "python -m app.collectors.run_collector --full"
            )

        last_usn = state["last_usn"] if state else 0
        sync_mode = "delta" if use_delta else "full"

        if use_delta:
            user_filter = delta_filter(_USER_FILTER, last_usn)
            group_filter = delta_filter(_GROUP_FILTER, last_usn)
            computer_filter = delta_filter(_COMPUTER_FILTER, last_usn)
            ou_filter = delta_filter(_OU_FILTER, last_usn)
            gpo_filter = delta_filter(_GPO_FILTER, last_usn)
            raw_users = _paged_search(conn, base_dn, user_filter, _USER_ATTRS, sd_control)
            raw_groups = _paged_search(conn, base_dn, group_filter, _GROUP_ATTRS, sd_control)
            raw_computers = _paged_search(conn, base_dn, computer_filter, _COMPUTER_ATTRS, sd_control)
            raw_ous = _paged_search(conn, base_dn, ou_filter, _OU_ATTRS)
            gpo_base = f"CN=Policies,CN=System,{base_dn}"
            raw_gpos = _paged_search(conn, gpo_base, gpo_filter, _GPO_ATTRS)
        else:
            raw_users = _paged_search(conn, base_dn, _USER_FILTER, _USER_ATTRS, sd_control)
            raw_groups = _paged_search(conn, base_dn, _GROUP_FILTER, _GROUP_ATTRS, sd_control)
            raw_computers = _paged_search(conn, base_dn, _COMPUTER_FILTER, _COMPUTER_ATTRS, sd_control)
            raw_ous = _paged_search(conn, base_dn, _OU_FILTER, _OU_ATTRS)
            raw_domain = _paged_search(conn, base_dn, _DOMAIN_FILTER, ["gPLink", "gPOptions", "name"])
            for dn, attrs in raw_domain:
                raw_ous.append((dn, attrs))
            gpo_base = f"CN=Policies,CN=System,{base_dn}"
            raw_gpos = _paged_search(conn, gpo_base, _GPO_FILTER, _GPO_ATTRS)

        changed_dns = sorted(
            {dn for dn, _ in (*raw_users, *raw_groups, *raw_computers, *raw_ous, *raw_gpos)}
        )

        snapshot = normalize_entries(
            raw_users,
            raw_groups,
            raw_computers,
            privileged_names=settings.ad_privileged_group_set,
            tier1_names=settings.ad_tier1_group_set,
            tier1_host_patterns=settings.ad_tier1_host_pattern_set,
            base_dn=base_dn,
            raw_ous=raw_ous,
            raw_gpos=raw_gpos,
            sync_mode=sync_mode,
            changed_dns=changed_dns,
        )
        snapshot.usn_high_water = root["highest_committed_usn"]

        save_sync_state(
            last_usn=root["highest_committed_usn"],
            domain=root["domain"] or base_dn,
            highest_usn=root["highest_committed_usn"],
        )
        return snapshot
    finally:
        conn.unbind()


def normalize_entries(
    raw_users: list[tuple[str, dict]],
    raw_groups: list[tuple[str, dict]],
    raw_computers: list[tuple[str, dict]],
    *,
    privileged_names: set[str],
    base_dn: str = "",
    tier1_names: set[str] | None = None,
    tier1_host_patterns: set[str] | None = None,
    raw_ous: list[tuple[str, dict]] | None = None,
    raw_gpos: list[tuple[str, dict]] | None = None,
    sync_mode: str = "full",
    changed_dns: list[str] | None = None,
) -> ADSnapshot:
    """Turn raw (dn, attributes) tuples into a normalized ADSnapshot.

    This is the pure, network-free core of the collector: `collect()` calls it
    with live LDAP results, and the offline test harness calls it with synthetic
    records shaped exactly like ldap3 output — so both exercise identical logic.
    """
    # Build DN sets to distinguish user vs group membership targets.
    group_dns = {dn for dn, _ in raw_groups}
    privileged_group_dns = {
        dn for dn, a in raw_groups
        if (_first(a.get("sAMAccountName")) in privileged_names)
        or int(_first(a.get("adminCount")) or 0) == 1
    }

    snapshot = ADSnapshot(
        base_dn=base_dn,
        collected_at=datetime.now(timezone.utc).isoformat(),
    )

    for dn, attrs in raw_groups:
        snapshot.groups.append(_normalize_group(dn, attrs, privileged_names, tier1_names))
    for dn, attrs in raw_computers:
        snapshot.computers.append(
            _normalize_computer(dn, attrs, tier1_patterns=tier1_host_patterns)
        )
    for dn, attrs in raw_users:
        user = _normalize_user(dn, attrs, privileged_group_dns)
        snapshot.users.append(user)
        for group_dn in user["member_of_dns"]:
            if group_dn in group_dns:
                snapshot.user_memberships.append(
                    {"user_dn": dn, "group_dn": group_dn}
                )

    # Group nesting: a group's memberOf entries that are themselves groups.
    for grp in snapshot.groups:
        for parent_dn in grp["member_of_dns"]:
            if parent_dn in group_dns:
                snapshot.group_nesting.append(
                    {"child_dn": grp["dn"], "parent_dn": parent_dn}
                )

    # ACL attack edges — resolve ACE trustee SIDs against everything we collected.
    sid_to_dn: dict[str, str] = {}
    for obj in (*snapshot.users, *snapshot.groups, *snapshot.computers):
        if obj.get("sid"):
            sid_to_dn[obj["sid"]] = obj["dn"]
    snapshot.acl_edges = _build_acl_edges(
        [*raw_users, *raw_groups, *raw_computers], sid_to_dn
    )

    for dn, attrs in raw_ous or []:
        snapshot.organizational_units.append(ad_gpo.normalize_ou(dn, attrs))
    for dn, attrs in raw_gpos or []:
        snapshot.gpos.append(ad_gpo.normalize_gpo(dn, attrs))
    snapshot.gpo_links = ad_gpo.expand_gpo_links(snapshot.organizational_units)
    snapshot.sync_mode = sync_mode
    snapshot.changed_dns = list(changed_dns or [])

    return snapshot
