"""Alert feed and on-demand triage."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.models import Alert
from app.services import store
from app.services.triage import triage_event

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.get("", response_model=list[Alert])
def list_alerts() -> list[Alert]:
    return store.list_alerts()


@router.get("/{alert_id}", response_model=Alert)
def get_alert(alert_id: str) -> Alert:
    alert = store.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.post("/{alert_id}/triage", response_model=Alert)
def triage_alert(alert_id: str) -> Alert:
    event = store.get_event_for_alert(alert_id)
    if event is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    runbook, severity, _risk, engine = triage_event(event)
    updated = store.save_triage(alert_id, runbook, severity, engine)
    if updated is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return updated
