"""Offline test harness for the AD collector — no domain controller required.

Builds synthetic directory records shaped EXACTLY like `ldap3` output (raw
FILETIME integer ticks, userAccountControl bit flags, DN-based `memberOf`),
then runs them through the real `normalize_entries()` code path. This validates
attribute parsing, delegation/SPN detection, FILETIME->days math, and
membership/nesting edge building without any network bind.

Usage (from backend/, venv active):

  # Pure normalization, print the snapshot — no Neo4j needed:
  python -m app.collectors.offline_demo --dry-run

  # Also load into Neo4j and run the restructuring agent over it:
  python -m app.collectors.offline_demo

Scenario (finance + healthcare, deliberately messy):
  * a-jvance      stale Domain Admin (pwd 410d), adminCount=1
  * e-newadmin    fresh Domain Admin via nested Tier0-Admins (over-broad nesting)
  * svc-swift     Kerberoastable SWIFT service acct (14 SPNs, pwd never expires)
  * svc-epic-bkp  Epic backup acct with Kerberos UNCONSTRAINED delegation
  * oldsvc-cerner disabled Cerner acct still in a privileged group
  * t-trader      finance user in Trading-Approvers + Helpdesk
  * p-nurse       healthcare user in Clinical-Staff + Helpdesk

ACL attack paths (Wave 1 — parsed from synthetic nTSecurityDescriptor blobs):
  * Helpdesk -[ForceChangePassword]-> a-jvance (Domain Admin) -> Domain Admins
  * Helpdesk -[DCSync]-> DC01  (GetChanges + GetChangesAll on the domain head)
  * t-trader -[WriteDacl]-> PHI-Admins (finance -> healthcare admin takeover)
So p-nurse / t-trader (low-privilege helpdesk members) each reach Tier 0.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import uuid
from datetime import datetime, timezone

from app.collectors import ad_acl
from app.collectors.ad_ldap import normalize_entries
from app.models import IdentityEvent

_BASE = "DC=corp,DC=local"
_DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"
_FILETIME_EPOCH_DIFF_100NS = 116444736000000000
_TICKS_PER_SECOND = 10_000_000

# userAccountControl values
UAC_NORMAL = 0x0200
UAC_DISABLED = 0x0202                      # normal + ACCOUNTDISABLE
UAC_PWD_NEVER_EXPIRES = 0x10200            # normal + DONT_EXPIRE_PASSWORD
UAC_UNCONSTRAINED = 0x80200                # normal + TRUSTED_FOR_DELEGATION


def _days_ago_filetime(days: int) -> int:
    """A Windows FILETIME tick count for `days` ago (what AD stores in pwdLastSet)."""
    now = datetime.now(timezone.utc).timestamp()
    unix_seconds = now - days * 86400
    return int(unix_seconds * _TICKS_PER_SECOND) + _FILETIME_EPOCH_DIFF_100NS


def _sid_bytes(sid: str) -> bytes:
    """Inverse of ad_acl._sid_to_string: 'S-1-5-21-a-b-c-RID' -> binary SID."""
    parts = sid.split("-")[1:]
    revision = int(parts[0])
    authority = int(parts[1])
    subs = [int(p) for p in parts[2:]]
    out = bytes([revision, len(subs)]) + authority.to_bytes(6, "big")
    for s in subs:
        out += struct.pack("<I", s)
    return out


def _ace(access_mask: int, trustee_sid: str, object_guid: str | None = None) -> bytes:
    """Build one ACCESS_ALLOWED(_OBJECT) ACE, matching ad_acl.parse_dacl layout."""
    sid = _sid_bytes(trustee_sid)
    if object_guid:
        ace_type = ad_acl.ACCESS_ALLOWED_OBJECT_ACE_TYPE
        flags_field = struct.pack("<I", 0x1)  # ACE_OBJECT_TYPE_PRESENT
        guid = uuid.UUID(object_guid).bytes_le
        body = struct.pack("<I", access_mask) + flags_field + guid + sid
    else:
        ace_type = ad_acl.ACCESS_ALLOWED_ACE_TYPE
        body = struct.pack("<I", access_mask) + sid
    size = 4 + len(body)
    return bytes([ace_type, 0]) + struct.pack("<H", size) + body


def _security_descriptor(aces: list[bytes]) -> bytes:
    """Self-relative SECURITY_DESCRIPTOR with only a DACL populated."""
    acl_body = b"".join(aces)
    acl_size = 8 + len(acl_body)
    dacl = struct.pack("<BBHHH", 2, 0, acl_size, len(aces), 0) + acl_body
    header_len = 20
    # revision, sbz, control(DACL present 0x0004 | self-relative 0x8000), offsets.
    header = struct.pack("<BBH", 1, 0, 0x8004)
    header += struct.pack("<IIII", 0, 0, 0, header_len)  # owner, group, sacl, dacl
    return header + dacl


def _u(cn: str) -> str:
    return f"CN={cn},OU=Accounts,{_BASE}"


def _g(cn: str) -> str:
    return f"CN={cn},OU=Groups,{_BASE}"


def _c(cn: str) -> str:
    return f"CN={cn},OU=Servers,{_BASE}"


def _u_finance(cn: str) -> str:
    return f"CN={cn},OU=Accounts,OU=Finance,OU=Corp,{_BASE}"


def _u_clinical(cn: str) -> str:
    return f"CN={cn},OU=Accounts,OU=Clinical,OU=Healthcare,{_BASE}"


def build_gpo_fixtures() -> tuple[list, list]:
    """Synthetic OUs + GPOs for offline GPO exposure demo."""
    gpo_swift_guid = "11111111-2222-3333-4444-555555555551"
    gpo_hipaa_guid = "11111111-2222-3333-4444-555555555552"
    ou_finance = f"OU=Finance,OU=Corp,{_BASE}"
    ou_clinical = f"OU=Clinical,OU=Healthcare,{_BASE}"
    gpo_swift_dn = f"CN={{{gpo_swift_guid}}},CN=Policies,CN=System,{_BASE}"
    gpo_hipaa_dn = f"CN={{{gpo_hipaa_guid}}},CN=Policies,CN=System,{_BASE}"
    raw_ous = [
        (
            ou_finance,
            {
                "ou": "Finance",
                "gPLink": f"[LDAP://{gpo_swift_dn};2]",
                "gPOptions": 0,
                "description": "Finance division — SWIFT GPO enforced",
            },
        ),
        (
            ou_clinical,
            {
                "ou": "Clinical",
                "gPLink": f"[LDAP://{gpo_hipaa_dn};0]",
                "gPOptions": 0,
                "description": "Healthcare clinical accounts OU",
            },
        ),
    ]
    raw_gpos = [
        (gpo_swift_dn, {"displayName": "SWIFT-Security-Policy", "name": "SWIFT-Security-Policy"}),
        (gpo_hipaa_dn, {"displayName": "HIPAA-Workstation-Lockdown", "name": "HIPAA-Workstation-Lockdown"}),
    ]
    return raw_ous, raw_gpos


# objectSid per principal, so ACE trustees resolve back to a collected node.
SIDS = {
    # groups
    "Domain Admins": f"{_DOMAIN_SID}-512",
    "Enterprise Admins": f"{_DOMAIN_SID}-519",
    "Tier0-Admins": f"{_DOMAIN_SID}-2001",
    "PHI-Admins": f"{_DOMAIN_SID}-2002",
    "Trading-Approvers": f"{_DOMAIN_SID}-2003",
    "SWIFT-Operators": f"{_DOMAIN_SID}-2004",
    "Clinical-Staff": f"{_DOMAIN_SID}-2005",
    "All-Staff": f"{_DOMAIN_SID}-2006",
    "Helpdesk": f"{_DOMAIN_SID}-2007",
    # users
    "a-jvance": f"{_DOMAIN_SID}-1001",
    "e-newadmin": f"{_DOMAIN_SID}-1002",
    "svc-swift": f"{_DOMAIN_SID}-1003",
    "svc-epic-bkp": f"{_DOMAIN_SID}-1004",
    "oldsvc-cerner": f"{_DOMAIN_SID}-1005",
    "t-trader": f"{_DOMAIN_SID}-1006",
    "p-nurse": f"{_DOMAIN_SID}-1007",
    # computers
    "DC01$": f"{_DOMAIN_SID}-1010",
    "EPIC-DB01$": f"{_DOMAIN_SID}-1011",
    "SWIFT-GW01$": f"{_DOMAIN_SID}-1012",
}


def build_raw_entries() -> tuple[list, list, list]:
    """Return (raw_users, raw_groups, raw_computers) as (dn, attrs) tuples."""
    # --- Groups ---
    raw_groups = [
        (_g("Domain Admins"), {
            "sAMAccountName": "Domain Admins", "adminCount": 1,
            "memberOf": [_g("Enterprise Admins")],
            "description": "Tier 0 — full domain control",
        }),
        (_g("Enterprise Admins"), {
            "sAMAccountName": "Enterprise Admins", "adminCount": 1,
            "memberOf": [],
        }),
        (_g("Tier0-Admins"), {
            "sAMAccountName": "Tier0-Admins", "adminCount": 0,
            # Over-broad nesting: this ops group inherits Domain Admins.
            "memberOf": [_g("Domain Admins")],
            "description": "Infra ops — nested into Domain Admins (RISK)",
        }),
        (_g("PHI-Admins"), {
            "sAMAccountName": "PHI-Admins", "adminCount": 1,
            "memberOf": [],
            "description": "Healthcare PHI system administrators",
            # ACL misconfig: a finance trader was granted WriteDacl on this
            # healthcare admin group (cross-silo takeover primitive).
            "nTSecurityDescriptor": _security_descriptor([
                _ace(ad_acl.ADS_RIGHT_WRITE_DAC, SIDS["t-trader"]),
            ]),
        }),
        (_g("Trading-Approvers"), {
            "sAMAccountName": "Trading-Approvers", "adminCount": 0,
            "memberOf": [],
            "description": "Finance — approves trades (SoD-sensitive)",
            # Tier 1 crown jewel: Helpdesk can rewrite ACLs on the approver group.
            "nTSecurityDescriptor": _security_descriptor([
                _ace(ad_acl.ADS_RIGHT_WRITE_DAC, SIDS["Helpdesk"]),
            ]),
        }),
        (_g("SWIFT-Operators"), {
            "sAMAccountName": "SWIFT-Operators", "adminCount": 0,
            "memberOf": [],
        }),
        (_g("Clinical-Staff"), {
            "sAMAccountName": "Clinical-Staff", "adminCount": 0, "memberOf": [],
        }),
        (_g("All-Staff"), {
            "sAMAccountName": "All-Staff", "adminCount": 0, "memberOf": [],
        }),
        (_g("Helpdesk"), {
            "sAMAccountName": "Helpdesk", "adminCount": 0, "memberOf": [],
            "description": "IT service desk — over-permissioned (see ACL edges)",
        }),
    ]

    # --- Users ---
    raw_users = [
        (_u("Jack Vance"), {
            "sAMAccountName": "a-jvance", "displayName": "Jack Vance (Admin)",
            "userPrincipalName": "a-jvance@corp.local",
            "userAccountControl": UAC_NORMAL, "adminCount": 1,
            "pwdLastSet": _days_ago_filetime(410),
            "lastLogonTimestamp": _days_ago_filetime(1),
            "memberOf": [_g("Domain Admins"), _g("All-Staff")],
            "department": "IT", "title": "Domain Administrator",
            # ACL misconfig: the Helpdesk group can reset this Domain Admin's
            # password (ForceChangePassword) — a one-hop path to Tier 0.
            "nTSecurityDescriptor": _security_descriptor([
                _ace(ad_acl.ADS_RIGHT_DS_CONTROL_ACCESS, SIDS["Helpdesk"],
                     ad_acl.GUID_USER_FORCE_CHANGE_PASSWORD),
            ]),
        }),
        (_u("Erin New"), {
            "sAMAccountName": "e-newadmin", "displayName": "Erin New (Admin)",
            "userAccountControl": UAC_NORMAL, "adminCount": 0,
            "pwdLastSet": _days_ago_filetime(15),
            "lastLogonTimestamp": _days_ago_filetime(1),
            # Reaches Domain Admins only via Tier0-Admins nesting.
            "memberOf": [_g("Tier0-Admins"), _g("All-Staff")],
            "department": "IT", "title": "Infrastructure Engineer",
        }),
        (_u("svc-swift"), {
            "sAMAccountName": "svc-swift", "displayName": "SWIFT Gateway Service",
            "userAccountControl": UAC_PWD_NEVER_EXPIRES, "adminCount": 0,
            "pwdLastSet": _days_ago_filetime(540),
            "lastLogonTimestamp": _days_ago_filetime(1),
            "servicePrincipalName": [f"SWIFT/gw{i}.corp.local" for i in range(14)],
            "memberOf": [_g("SWIFT-Operators")],
            "department": "Payments", "title": "SWIFT Service Account",
        }),
        (_u("svc-epic-bkp"), {
            "sAMAccountName": "svc-epic-bkp", "displayName": "Epic Backup Service",
            "userAccountControl": UAC_UNCONSTRAINED, "adminCount": 0,
            "pwdLastSet": _days_ago_filetime(300),
            "lastLogonTimestamp": _days_ago_filetime(2),
            "servicePrincipalName": ["EPICBKP/epic-db01.corp.local"],
            "memberOf": [_g("PHI-Admins")],
            "department": "Clinical Systems", "title": "Epic Backup Account",
        }),
        (_u("oldsvc-cerner"), {
            "sAMAccountName": "oldsvc-cerner", "displayName": "Legacy Cerner Service",
            "userAccountControl": UAC_DISABLED, "adminCount": 0,
            "pwdLastSet": _days_ago_filetime(900),
            "lastLogonTimestamp": _days_ago_filetime(280),
            "memberOf": [_g("Trading-Approvers")],  # disabled but still privileged-ish
            "department": "Clinical Systems", "title": "Decommissioned Service",
        }),
        (_u_finance("Tom Trader"), {
            "sAMAccountName": "t-trader", "displayName": "Tom Trader",
            "userAccountControl": UAC_NORMAL, "adminCount": 0,
            "pwdLastSet": _days_ago_filetime(45),
            "lastLogonTimestamp": _days_ago_filetime(1),
            "memberOf": [_g("Trading-Approvers"), _g("All-Staff"), _g("Helpdesk")],
            "department": "Finance", "title": "Senior Trader",
        }),
        (_u_clinical("Pat Nurse"), {
            "sAMAccountName": "p-nurse", "displayName": "Pat Nurse",
            "userAccountControl": UAC_NORMAL, "adminCount": 0,
            "pwdLastSet": _days_ago_filetime(60),
            "lastLogonTimestamp": _days_ago_filetime(1),
            "memberOf": [_g("Clinical-Staff"), _g("All-Staff"), _g("Helpdesk")],
            "department": "Nursing", "title": "Registered Nurse",
        }),
    ]

    # --- Computers ---
    raw_computers = [
        (_c("DC01"), {"sAMAccountName": "DC01$", "dNSHostName": "dc01.corp.local",
                      "operatingSystem": "Windows Server 2022", "userAccountControl": UAC_NORMAL,
                      # Domain-head DACL (attached to the DC for graph readability):
                      # Helpdesk holds BOTH replication rights -> DCSync primitive.
                      "nTSecurityDescriptor": _security_descriptor([
                          _ace(ad_acl.ADS_RIGHT_DS_CONTROL_ACCESS, SIDS["Helpdesk"],
                               ad_acl.GUID_DS_REPL_GET_CHANGES),
                          _ace(ad_acl.ADS_RIGHT_DS_CONTROL_ACCESS, SIDS["Helpdesk"],
                               ad_acl.GUID_DS_REPL_GET_CHANGES_ALL),
                      ])}),
        (_c("EPIC-DB01"), {"sAMAccountName": "EPIC-DB01$", "dNSHostName": "epic-db01.corp.local",
                           "operatingSystem": "Windows Server 2019", "userAccountControl": UAC_NORMAL}),
        (_c("SWIFT-GW01"), {"sAMAccountName": "SWIFT-GW01$", "dNSHostName": "swift-gw01.corp.local",
                            "operatingSystem": "Windows Server 2019", "userAccountControl": UAC_NORMAL,
                            # Tier 1 payment gateway — Helpdesk holds GenericWrite on the host object.
                            "nTSecurityDescriptor": _security_descriptor([
                                _ace(ad_acl.ADS_RIGHT_GENERIC_WRITE, SIDS["Helpdesk"]),
                            ])}),
    ]

    # Stamp objectSid onto every entry (ldap3 would return this natively).
    for dn, attrs in (*raw_users, *raw_groups):
        attrs["objectSid"] = SIDS.get(attrs["sAMAccountName"])
    for dn, attrs in raw_computers:
        attrs["objectSid"] = SIDS.get(attrs["sAMAccountName"])

    return raw_users, raw_groups, raw_computers


PRIVILEGED = {
    "Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators",
    "Account Operators", "Server Operators", "Backup Operators",
    "Print Operators", "DnsAdmins", "Group Policy Creator Owners", "PHI-Admins",
}

TIER1_GROUPS = {
    "Trading-Approvers", "SWIFT-Operators", "Clinical-Staff",
}

TIER1_HOST_PATTERNS = {"SWIFT", "EPIC", "CERNER", "TRADING"}

# Demo security events whose actors map to the collector accounts above, so the
# Operations tab shows AI-triaged alerts against the same identities the
# Governance tab flags. Framed around finance/healthcare crown-jewel systems.
DEMO_EVENTS = [
    IdentityEvent(
        source="active_directory",
        event_type="privilege_escalation",
        actor="e-newadmin",
        target="Tier0-Admins",
        raw={"change": "added to group", "group": "Tier0-Admins",
             "grants_effective": "Domain Admins (via nesting)", "ticket": None,
             "outside_change_window": True},
    ),
    IdentityEvent(
        source="active_directory",
        event_type="kerberoasting",
        actor="svc-swift",
        target="SWIFT-GW01",
        raw={"spn_enumeration": True, "tgs_requests": 14,
             "crown_jewel": "SWIFT payment gateway"},
    ),
    IdentityEvent(
        source="active_directory",
        event_type="dcsync",
        actor="svc-epic-bkp",
        target="DC01",
        raw={"right": "DS-Replication-Get-Changes", "host": "EPIC-DB01",
             "delegation": "unconstrained", "phi_system": "Epic EHR"},
    ),
    IdentityEvent(
        source="okta",
        event_type="impossible_travel",
        actor="t-trader",
        target="Trading-Approvers",
        raw={"location_a": "Frankfurt, DE", "location_b": "Singapore, SG",
             "minutes_apart": 18},
    ),
]


def load_alerts() -> list[str]:
    """Triage the demo events and persist them as alerts. Returns alert ids."""
    from app.db.neo4j_client import run_query
    from app.services import store
    from app.services.triage import triage_event

    # Clear any stale alerts (e.g. from a previous seed_graph run) so the feed
    # matches the collector accounts.
    run_query("MATCH (a:Alert) DETACH DELETE a")

    ids: list[str] = []
    for event in DEMO_EVENTS:
        runbook, severity, risk_score, engine = triage_event(event)
        alert = store.create_alert_from_event(event, severity, risk_score)
        store.save_triage(alert.id, runbook, severity, engine)
        ids.append(alert.id)
    return ids


def _print_snapshot(snapshot) -> None:
    print(f"Base DN: {snapshot.base_dn}")
    print("Counts:")
    for k, v in snapshot.counts().items():
        print(f"  {k:18} {v}")

    print("\nParsed users (from raw FILETIME / UAC):")
    print(f"  {'sAMAccountName':16} {'enab':4} {'adm':3} {'pwdAge':7} "
          f"{'svc':3} {'spn':3} {'uncDel':6} {'pwdNvr':6}")
    for u in snapshot.users:
        print(f"  {u['sAMAccountName']:16} "
              f"{str(u['enabled']):4.4} "
              f"{u['admin_count']:<3} "
              f"{str(u['pwd_last_set_days']):7.7} "
              f"{str(u['is_service']):3.3} "
              f"{u['spn_count']:<3} "
              f"{str(u['unconstrained_delegation']):6.6} "
              f"{str(u['password_never_expires']):6.6}")

    print("\nGroup nesting edges (child -> parent):")
    key = {g["dn"]: g["sAMAccountName"] for g in snapshot.groups}
    for n in snapshot.group_nesting:
        print(f"  {key.get(n['child_dn'], n['child_dn'])} -> "
              f"{key.get(n['parent_dn'], n['parent_dn'])}")

    print("\nACL attack edges (trustee -[right]-> object), parsed from "
          "nTSecurityDescriptor:")
    all_key = {**key,
               **{u["dn"]: u["sAMAccountName"] for u in snapshot.users},
               **{c["dn"]: c["sAMAccountName"] for c in snapshot.computers}}
    for e in snapshot.acl_edges:
        print(f"  {all_key.get(e['source_dn'], e['source_dn'])} "
              f"-[{e['right']}]-> {all_key.get(e['target_dn'], e['target_dn'])}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline AD collector demo")
    parser.add_argument("--dry-run", action="store_true",
                        help="Normalize and print only; do not touch Neo4j.")
    parser.add_argument("--no-replace", action="store_true",
                        help="Merge into the existing graph instead of clearing it.")
    parser.add_argument("--no-alerts", action="store_true",
                        help="Skip generating demo alerts (identity data only).")
    args = parser.parse_args(argv)

    raw_users, raw_groups, raw_computers = build_raw_entries()
    raw_ous, raw_gpos = build_gpo_fixtures()
    snapshot = normalize_entries(
        raw_users, raw_groups, raw_computers,
        privileged_names=PRIVILEGED, base_dn=_BASE,
        tier1_names=TIER1_GROUPS,
        tier1_host_patterns=TIER1_HOST_PATTERNS,
        raw_ous=raw_ous,
        raw_gpos=raw_gpos,
    )
    _print_snapshot(snapshot)

    if args.dry_run:
        print("\n[dry-run] Normalization verified. Nothing written to Neo4j.")
        return 0

    # Load + run the agent — imported lazily so --dry-run needs no DB/driver.
    from app.collectors import loader
    from app.db.neo4j_client import close_driver, verify_connectivity

    if not verify_connectivity():
        print("\nCannot reach Neo4j. Start infra (docker compose up -d) or use --dry-run.",
              file=sys.stderr)
        return 1

    print("\nLoading snapshot into Neo4j "
          f"({'merge' if args.no_replace else 'replace'}) ...")
    loaded = loader.load_snapshot(
        snapshot,
        replace=not args.no_replace,
        snapshot_source="offline_demo",
    )
    for k, v in loaded.items():
        print(f"  {k:14} {v}")

    if not args.no_alerts:
        print("\nGenerating + triaging demo alerts ...")
        alert_ids = load_alerts()
        print(f"  created {len(alert_ids)} alerts")

    from app.agents import restructuring
    export = restructuring.build_ad_export()
    findings = restructuring.detect_findings(export)

    print("\nRubric risk scores over the loaded graph:")
    for u in sorted(export["users"], key=lambda x: x["rubric_risk_score"], reverse=True):
        print(f"  {u['sAMAccountName']:16} {u['rubric_risk_score']:>3} "
              f"{u['rubric_risk_band']}")

    print(f"\nDeterministic findings: {len(findings)}")
    for f in findings:
        print(f"  {f['finding_id']} {f['priority']} {f['rule']} -> {f['subject']}")

    from app.services.graph import attack_paths
    paths = attack_paths()
    print(f"\nAttack paths to Tier 0/1 crown jewels (via ACL takeover edges): {len(paths)}")
    for p in paths[:12]:
        chain = p.steps[0].source
        for s in p.steps:
            marker = "*" if s.acl else ""
            chain += f" -[{s.type}{marker}]-> {s.target}"
        print(f"  {chain}  ({p.target_reason})")
    if paths:
        print("  (* = ACL takeover edge parsed from nTSecurityDescriptor)")

    close_driver()
    print("\nDone. This is the full collector -> graph -> agent path on synthetic data.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
