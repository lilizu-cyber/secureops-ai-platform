"""CLI to ingest Windows Security events into the triage pipeline.

Reads raw events from a JSON file (an array or JSON-lines) or uses a built-in
demo batch, maps them to `IdentityEvent`s (see `winlog.py`), and either prints
them (`--dry-run`) or triages + stores them as alerts in Neo4j.

Examples:
    python -m app.collectors.winlog_ingest --demo --dry-run
    python -m app.collectors.winlog_ingest --demo
    python -m app.collectors.winlog_ingest events.json
    python -m app.collectors.winlog_ingest --no-clear events.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from app.collectors import winlog

# Synthetic raw Windows Security events framed around finance/healthcare crown
# jewels, matching the accounts the offline AD demo loads. Shapes intentionally
# mix winlogbeat and raw EventData to exercise the normalizer.
DEMO_WINLOG_EVENTS: list[dict[str, Any]] = [
    # 4728 — e-newadmin added to a Tier 0 group outside change control.
    {
        "winlog": {
            "event_id": 4728,
            "computer_name": "DC01.corp.local",
            "event_data": {
                "MemberName": "CN=e-newadmin,OU=Admins,DC=corp,DC=local",
                "MemberSid": "S-1-5-21-1004336348-1177238915-682003330-1002",
                "TargetUserName": "Tier0-Admins",
                "SubjectUserName": "a-jvance",
            },
        },
        "@timestamp": "2026-07-14T21:02:11Z",
    },
    # 4662 — svc-epic-bkp exercises replication rights (DCSync) against the domain.
    {
        "EventID": 4662,
        "Computer": "DC01.corp.local",
        "TimeCreated": "2026-07-14T21:05:44Z",
        "EventData": {
            "SubjectUserName": "svc-epic-bkp",
            "ObjectServer": "DS",
            "Properties": [
                "Control Access",
                "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2",
                "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2",
            ],
        },
    },
    # 4769 — RC4 service ticket for the SWIFT payment gateway account (roasting).
    {
        "EventID": 4769,
        "Computer": "DC01.corp.local",
        "TimeCreated": "2026-07-14T21:07:03Z",
        "EventData": {
            "TargetUserName": "t-trader@corp.local",
            "ServiceName": "svc-swift",
            "TicketEncryptionType": "0x17",
            "IpAddress": "10.20.30.44",
        },
    },
    # 4769 — normal AES ticket, must be ignored (not roasting).
    {
        "EventID": 4769,
        "EventData": {
            "TargetUserName": "p-nurse@corp.local",
            "ServiceName": "EPIC-DB01$",
            "TicketEncryptionType": "0x12",
        },
    },
]

# A burst of failed logons against one finance account -> one brute-force alert.
DEMO_WINLOG_EVENTS += [
    {
        "EventID": 4625,
        "EventData": {
            "TargetUserName": "t-trader",
            "IpAddress": "45.83.12.9",
            "Status": "0xC000006A",
        },
    }
    for _ in range(7)
]


def _load_events(path: str) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        text = fh.read().strip()
    if not text:
        return []
    if text[0] == "[":
        return json.loads(text)
    # JSON-lines
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ingest Windows Security events")
    parser.add_argument("path", nargs="?", help="JSON array or JSON-lines file of raw events")
    parser.add_argument("--demo", action="store_true",
                        help="Use the built-in synthetic event batch.")
    parser.add_argument("--dry-run", action="store_true",
                        help="Map + print identity events; do not touch Neo4j.")
    parser.add_argument("--no-clear", action="store_true",
                        help="Keep existing alerts (default clears them first).")
    parser.add_argument("--threshold", type=int, default=5,
                        help="Failed-logon count that triggers a brute-force alert.")
    args = parser.parse_args(argv)

    if args.demo:
        raws = DEMO_WINLOG_EVENTS
    elif args.path:
        raws = _load_events(args.path)
    else:
        parser.error("provide a file path or --demo")
        return 2

    identity_events = winlog.map_events(raws, brute_force_threshold=args.threshold)

    print(f"Read {len(raws)} raw events -> {len(identity_events)} identity events:")
    for ev in identity_events:
        detail = ev.raw.get("service_account") or ev.raw.get("group") or ev.target or ""
        print(f"  [{ev.event_type:20}] actor={ev.actor:20} target={detail}")

    if args.dry_run:
        print("\n[dry-run] Nothing written to Neo4j.")
        return 0

    if not identity_events:
        print("\nNo security-relevant events to triage.")
        return 0

    from app.db.neo4j_client import close_driver, verify_connectivity
    from app.services import store
    from app.services.triage import triage_event

    if not verify_connectivity():
        print("\nCannot reach Neo4j. Start infra (docker compose up -d) or use --dry-run.",
              file=sys.stderr)
        return 1

    if not args.no_clear:
        from app.db.neo4j_client import run_query
        run_query("MATCH (a:Alert) DETACH DELETE a")

    print("\nTriaging + storing alerts ...")
    for ev in identity_events:
        runbook, severity, risk_score, engine = triage_event(ev)
        alert = store.create_alert_from_event(ev, severity, risk_score)
        store.save_triage(alert.id, runbook, severity, engine)
        print(f"  {alert.id}  {severity.value:8} score={risk_score:<3} "
              f"{ev.event_type} ({engine})")
    close_driver()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
