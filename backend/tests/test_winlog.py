"""Unit tests for the Windows Security event -> IdentityEvent mapping.

Pure mapping logic, no Neo4j: verifies each detection, the tolerant input-shape
normalizer, benign-event suppression, and 4625 brute-force aggregation.
"""

from __future__ import annotations

from app.collectors import winlog
from app.collectors.winlog_ingest import DEMO_WINLOG_EVENTS


def _group_add(member="CN=e-newadmin,OU=Admins,DC=corp,DC=local",
               group="Tier0-Admins", subject="a-jvance", event_id=4728):
    return {
        "EventID": event_id,
        "EventData": {
            "MemberName": member,
            "TargetUserName": group,
            "SubjectUserName": subject,
        },
    }


# --- normalizer shape tolerance ----------------------------------------------
def test_normalize_winlogbeat_shape():
    ev = winlog.normalize_raw({"winlog": {"event_id": 4728, "event_data": {"x": 1},
                                          "computer_name": "DC01"}})
    assert ev.event_id == 4728
    assert ev.data == {"x": 1}
    assert ev.computer == "DC01"


def test_normalize_raw_eventdata_shape():
    ev = winlog.normalize_raw({"EventID": "4769", "EventData": {"ServiceName": "svc"}})
    assert ev.event_id == 4769
    assert ev.data["ServiceName"] == "svc"


def test_normalize_missing_event_id():
    ev = winlog.normalize_raw({"nothing": True})
    assert ev.event_id is None
    assert ev.data == {}


# --- 4728/4732/4756 group add -> privilege_escalation ------------------------
def test_group_add_maps_privilege_escalation():
    ev = winlog.map_event(_group_add())
    assert ev is not None
    assert ev.event_type == "privilege_escalation"
    assert ev.actor == "e-newadmin"          # member DN -> sAMAccountName
    assert ev.target == "Tier0-Admins"
    assert ev.raw["changed_by"] == "a-jvance"


def test_group_add_all_three_ids():
    for eid in (4728, 4732, 4756):
        ev = winlog.map_event(_group_add(event_id=eid))
        assert ev is not None and ev.event_type == "privilege_escalation"


def test_group_add_without_group_is_ignored():
    raw = {"EventID": 4728, "EventData": {"MemberName": "CN=x", "TargetUserName": ""}}
    assert winlog.map_event(raw) is None


# --- 4662 -> dcsync -----------------------------------------------------------
def test_dcsync_detected_from_replication_guid():
    raw = {
        "EventID": 4662,
        "Computer": "DC01",
        "EventData": {
            "SubjectUserName": "svc-epic-bkp",
            "Properties": ["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"],
        },
    }
    ev = winlog.map_event(raw)
    assert ev is not None
    assert ev.event_type == "dcsync"
    assert ev.actor == "svc-epic-bkp"


def test_dcsync_ignored_without_replication_guid():
    raw = {"EventID": 4662, "EventData": {"SubjectUserName": "user",
                                          "Properties": ["some-other-guid"]}}
    assert winlog.map_event(raw) is None


def test_dcsync_ignores_machine_account():
    raw = {"EventID": 4662, "EventData": {
        "SubjectUserName": "DC01$",
        "Properties": ["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"]}}
    assert winlog.map_event(raw) is None


# --- 4769 -> kerberoasting ----------------------------------------------------
def test_kerberoast_detected_on_rc4():
    raw = {"EventID": 4769, "EventData": {
        "TargetUserName": "t-trader@corp.local", "ServiceName": "svc-swift",
        "TicketEncryptionType": "0x17"}}
    ev = winlog.map_event(raw)
    assert ev is not None
    assert ev.event_type == "kerberoasting"
    assert ev.actor == "t-trader"
    assert ev.target == "svc-swift"


def test_kerberoast_ignored_on_aes():
    raw = {"EventID": 4769, "EventData": {
        "TargetUserName": "p-nurse", "ServiceName": "svc-x",
        "TicketEncryptionType": "0x12"}}
    assert winlog.map_event(raw) is None


def test_kerberoast_ignores_machine_and_krbtgt():
    for svc in ("EPIC-DB01$", "krbtgt"):
        raw = {"EventID": 4769, "EventData": {
            "TargetUserName": "u", "ServiceName": svc, "TicketEncryptionType": "0x17"}}
        assert winlog.map_event(raw) is None


# --- 4625 brute-force aggregation --------------------------------------------
def test_brute_force_aggregates_over_threshold():
    raws = [{"EventID": 4625, "EventData": {"TargetUserName": "t-trader",
                                            "IpAddress": "45.83.12.9"}}
            for _ in range(6)]
    events = winlog.map_events(raws, brute_force_threshold=5)
    assert len(events) == 1
    ev = events[0]
    assert ev.event_type == "brute_force"
    assert ev.actor == "t-trader"
    assert ev.raw["failed_attempts"] == 6
    assert ev.raw["sources"] == ["45.83.12.9"]


def test_brute_force_below_threshold_suppressed():
    raws = [{"EventID": 4625, "EventData": {"TargetUserName": "t-trader"}}
            for _ in range(3)]
    assert winlog.map_events(raws, brute_force_threshold=5) == []


def test_single_4625_not_mapped_directly():
    raw = {"EventID": 4625, "EventData": {"TargetUserName": "t-trader"}}
    assert winlog.map_event(raw) is None


# --- batch + demo -------------------------------------------------------------
def test_map_events_mixed_batch():
    raws = [
        _group_add(),
        {"EventID": 4769, "EventData": {"TargetUserName": "u", "ServiceName": "svc-a",
                                        "TicketEncryptionType": "0x17"}},
        {"EventID": 9999, "EventData": {}},  # irrelevant
    ]
    events = winlog.map_events(raws)
    kinds = sorted(e.event_type for e in events)
    assert kinds == ["kerberoasting", "privilege_escalation"]


def test_demo_batch_produces_expected_detections():
    events = winlog.map_events(DEMO_WINLOG_EVENTS)
    kinds = sorted(e.event_type for e in events)
    # privilege_escalation, dcsync, kerberoasting (RC4 only), brute_force.
    assert kinds == ["brute_force", "dcsync", "kerberoasting", "privilege_escalation"]
