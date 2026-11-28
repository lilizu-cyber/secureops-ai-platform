"""Timeline and drift endpoints (Wave 2)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.models import DriftReport, GraphSnapshot, PrincipalTimeline, SnapshotDetail
from app.services import snapshot as snapshot_service

router = APIRouter(prefix="/timeline", tags=["timeline"])


@router.get("/snapshots", response_model=list[GraphSnapshot])
def list_snapshots(limit: int = Query(50, ge=1, le=200)) -> list[GraphSnapshot]:
    return snapshot_service.list_snapshots(limit=limit)


@router.get("/snapshots/{snapshot_id}", response_model=SnapshotDetail)
def get_snapshot(snapshot_id: str) -> SnapshotDetail:
    detail = snapshot_service.get_snapshot(snapshot_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    return detail


@router.get("/drift", response_model=DriftReport)
def drift(
    from_id: str | None = Query(None, alias="from"),
    to_id: str | None = Query(None, alias="to"),
) -> DriftReport:
    """Compare two snapshots (default: two most recent)."""
    report = snapshot_service.drift_between(from_id=from_id, to_id=to_id)
    if report is None:
        raise HTTPException(
            status_code=404,
            detail="Need at least two snapshots. Run a collector load or seed_timeline.",
        )
    return report


@router.post("/snapshots/capture", response_model=GraphSnapshot)
def capture_snapshot(
    source: str = Query("manual", description="Provenance label, e.g. ldap, offline_demo"),
    label: str | None = Query(None, description="Optional human label"),
) -> GraphSnapshot:
    """Capture the current graph membership state (read-only)."""
    return snapshot_service.capture(source=source, label=label)


@router.get("/principals/{name}", response_model=PrincipalTimeline)
def principal_timeline(
    name: str,
    limit: int = Query(20, ge=1, le=100),
) -> PrincipalTimeline:
    return snapshot_service.principal_timeline(name, limit=limit)
