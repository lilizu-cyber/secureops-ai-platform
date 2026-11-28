"""Map Windows Security event-log records to SecureOps `IdentityEvent`s.

This is the detection front-door: a log forwarder (winlogbeat, NXLog, an EVTX
export, or a SIEM webhook) hands us raw Windows Security events and we turn the
ones that matter into the same `IdentityEvent` shape the triage pipeline already
scores. It is a **pure**, network-free module — no Neo4j, no LLM — so it unit
tests offline and can run inside any ingest path.

Detections (Windows Security channel event IDs):
  * 4662  — operation on the domain head using the replication extended rights
            (DS-Replication-Get-Changes / -All GUIDs) -> ``dcsync``
  * 4728  — member added to a security-enabled **global** group
  * 4732  — member added to a security-enabled **local** group
  * 4756  — member added to a security-enabled **universal** group
            -> ``privilege_escalation``
  * 4769  — Kerberos service-ticket request with RC4 (0x17) encryption, the
            signature of SPN roasting -> ``kerberoasting``
  * 4625  — failed logon; aggregated per target account over a batch, emitted as
            ``brute_force`` once a threshold is crossed.

Input shape is tolerant: winlogbeat (`winlog.event_id` / `event_data`),
`Get-WinEvent | ConvertTo-Json` (`Id` / `Properties`), and raw
`EventID` / `EventData` are all accepted.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.models import IdentityEvent

# Extended-rights GUIDs that together constitute DCSync.
_REPL_GUIDS = {
    "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes
    "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",  # DS-Replication-Get-Changes-All
    "89e95b76-444d-4c62-991a-0facbeda640c",  # Get-Changes-In-Filtered-Set
}

_GROUP_ADD_IDS = {4728, 4732, 4756}
_DEFAULT_BRUTE_FORCE_THRESHOLD = 5


@dataclass
class NormalizedEvent:
    event_id: int | None
    data: dict[str, Any]
    computer: str | None = None
    occurred_at: datetime | None = None
    raw: dict[str, Any] = field(default_factory=dict)


def _to_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _ci_get(data: dict[str, Any], *names: str) -> Any:
    """Case-insensitive lookup across several candidate keys."""
    lowered = {str(k).lower(): v for k, v in data.items()}
    for name in names:
        if name.lower() in lowered:
            return lowered[name.lower()]
    return None


def _parse_time(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    text = str(value)
    # .NET/JSON dates like "/Date(1720000000000)/"
    if text.startswith("/Date(") and text.endswith(")/"):
        ms = _to_int(text[6:-2].split("+")[0].split("-")[0])
        if ms is not None:
            return datetime.fromtimestamp(ms / 1000, tz=timezone.utc)
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None


def normalize_raw(raw: dict[str, Any]) -> NormalizedEvent:
    """Flatten the common Windows-event JSON shapes into a NormalizedEvent."""
    winlog = raw.get("winlog") if isinstance(raw.get("winlog"), dict) else None

    if winlog:
        event_id = _to_int(winlog.get("event_id"))
        data = winlog.get("event_data") or {}
        computer = winlog.get("computer_name") or raw.get("host")
    else:
        event_id = _to_int(_ci_get(raw, "EventID", "event_id", "Id"))
        data = _ci_get(raw, "EventData", "event_data", "Data") or {}
        computer = _ci_get(raw, "Computer", "computer_name", "MachineName")

    if not isinstance(data, dict):
        data = {}

    occurred = _parse_time(
        _ci_get(raw, "TimeCreated", "@timestamp", "timestamp", "utc_time")
    )
    return NormalizedEvent(event_id=event_id, data=data, computer=computer,
                           occurred_at=occurred, raw=raw)


def _sam_from_dn(value: str | None) -> str | None:
    """Best-effort principal name from a DN or DOMAIN\\name / name@domain string."""
    if not value:
        return None
    text = str(value).strip()
    if text.startswith("CN=") or ",CN=" in text or ",OU=" in text or ",DC=" in text:
        first = text.split(",")[0]
        if "=" in first:
            return first.split("=", 1)[1]
    if "\\" in text:
        return text.split("\\", 1)[1]
    if "@" in text:
        return text.split("@", 1)[0]
    return text


def _clean_group(value: str | None) -> str | None:
    name = _sam_from_dn(value)
    return name


def _map_group_add(ev: NormalizedEvent) -> IdentityEvent | None:
    d = ev.data
    group = _clean_group(_ci_get(d, "TargetUserName", "GroupName"))
    member = _sam_from_dn(_ci_get(d, "MemberName", "MemberSid"))
    subject = _ci_get(d, "SubjectUserName")
    if not group:
        return None
    actor = member or subject or "unknown"
    return _mk(ev, "privilege_escalation", actor, group, {
        "member": member,
        "group": group,
        "changed_by": subject,
        "event_id": ev.event_id,
        "member_sid": _ci_get(d, "MemberSid"),
    })


def _map_dcsync(ev: NormalizedEvent) -> IdentityEvent | None:
    d = ev.data
    props = _ci_get(d, "Properties", "AccessMask", "ObjectType")
    blob = " ".join(str(v) for v in (props if isinstance(props, list) else [props])).lower()
    # Some forwarders flatten the GUID into its own field.
    guid_field = str(_ci_get(d, "ObjectType") or "").lower()
    if not any(g in blob or g in guid_field for g in _REPL_GUIDS):
        return None
    subject = _ci_get(d, "SubjectUserName")
    if not subject:
        return None
    # Machine accounts (DC$) replicating is normal — skip obvious DC traffic.
    if str(subject).endswith("$"):
        return None
    return _mk(ev, "dcsync", str(subject), ev.computer or "domain", {
        "right": "DS-Replication-Get-Changes",
        "host": ev.computer,
        "event_id": ev.event_id,
    })


def _map_kerberoast(ev: NormalizedEvent) -> IdentityEvent | None:
    d = ev.data
    enc = str(_ci_get(d, "TicketEncryptionType", "EncryptionType") or "").lower()
    # 0x17 = RC4-HMAC, the crackable ticket attackers request for roasting.
    if enc not in ("0x17", "23", "17"):
        return None
    service = _clean_group(_ci_get(d, "ServiceName"))
    requester = _sam_from_dn(_ci_get(d, "TargetUserName")) or "unknown"
    if not service or service.endswith("$") or service == "krbtgt":
        return None  # machine SPNs / krbtgt are normal
    return _mk(ev, "kerberoasting", str(requester), service, {
        "service_account": service,
        "encryption": "RC4-HMAC (0x17)",
        "client_address": _ci_get(d, "IpAddress"),
        "event_id": ev.event_id,
    })


def _mk(ev: NormalizedEvent, event_type: str, actor: str, target: str | None,
        raw: dict[str, Any]) -> IdentityEvent:
    kwargs: dict[str, Any] = {
        "source": "windows_security",
        "event_type": event_type,
        "actor": actor,
        "target": target,
        "raw": {k: v for k, v in raw.items() if v is not None},
    }
    if ev.occurred_at is not None:
        kwargs["occurred_at"] = ev.occurred_at
    return IdentityEvent(**kwargs)


def map_event(raw: dict[str, Any]) -> IdentityEvent | None:
    """Map a single Windows event to an IdentityEvent, or None if not relevant.

    Note: 4625 (failed logon) is intentionally handled only by `map_events`,
    which aggregates a burst into one brute-force event.
    """
    ev = normalize_raw(raw)
    if ev.event_id in _GROUP_ADD_IDS:
        return _map_group_add(ev)
    if ev.event_id == 4662:
        return _map_dcsync(ev)
    if ev.event_id == 4769:
        return _map_kerberoast(ev)
    return None


def map_events(
    raws: list[dict[str, Any]],
    *,
    brute_force_threshold: int = _DEFAULT_BRUTE_FORCE_THRESHOLD,
) -> list[IdentityEvent]:
    """Map a batch of raw events, aggregating 4625 failures into brute-force alerts."""
    events: list[IdentityEvent] = []
    failed: dict[str, list[NormalizedEvent]] = {}

    for raw in raws:
        ev = normalize_raw(raw)
        if ev.event_id == 4625:
            target = _ci_get(ev.data, "TargetUserName") or "unknown"
            failed.setdefault(str(target), []).append(ev)
            continue
        mapped = map_event(raw)
        if mapped is not None:
            events.append(mapped)

    for target, attempts in failed.items():
        if len(attempts) < brute_force_threshold:
            continue
        last = attempts[-1]
        sources = sorted({
            str(_ci_get(a.data, "IpAddress", "WorkstationName") or "?")
            for a in attempts
        })
        events.append(_mk(last, "brute_force", target, None, {
            "failed_attempts": len(attempts),
            "sources": sources,
            "event_id": 4625,
        }))

    return events
