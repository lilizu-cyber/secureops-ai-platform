"""Event ingestion — the entry point a collector agent would POST to."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Body

from app.collectors import winlog
from app.models import Alert, IdentityEvent
from app.services import store
from app.services.triage import triage_event

router = APIRouter(prefix="/ingest", tags=["ingest"])


def _triage_and_store(event: IdentityEvent) -> Alert:
    runbook, severity, risk_score, engine = triage_event(event)
    alert = store.create_alert_from_event(event, severity, risk_score)
    return store.save_triage(alert.id, runbook, severity, engine)


@router.post("", response_model=Alert)
def ingest_event(event: IdentityEvent) -> Alert:
    """Accept a raw identity event, score it, and create an alert.

    We triage immediately on ingest so the alert arrives demo-ready.
    """
    return _triage_and_store(event)


@router.post("/winlog", response_model=list[Alert])
def ingest_winlog(
    events: list[dict[str, Any]] = Body(
        ..., description="Raw Windows Security events (winlogbeat / EVTX / raw JSON)"
    ),
    brute_force_threshold: int = 5,
) -> list[Alert]:
    """Map raw Windows Security events to identity events, then score + triage.

    Irrelevant events are dropped; 4625 failures are aggregated per account into a
    single brute-force alert once the threshold is crossed. Returns the alerts
    created (empty list if nothing in the batch was security-relevant).
    """
    identity_events = winlog.map_events(events, brute_force_threshold=brute_force_threshold)
    return [_triage_and_store(ev) for ev in identity_events]
