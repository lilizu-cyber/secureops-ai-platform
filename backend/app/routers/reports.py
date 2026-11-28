"""Exportable evidence reports (Wave 2 — read-only)."""

from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import PlainTextResponse, Response

from app.services import reports as reports_service

router = APIRouter(prefix="/reports", tags=["reports"])


def _json_response(payload: object, filename: str) -> Response:
    body = json.dumps(
        payload.model_dump() if hasattr(payload, "model_dump") else payload,
        indent=2,
        default=str,
    )
    return Response(
        content=body,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/risk-posture")
def risk_posture(format: str = Query("json", pattern="^(json)$")):
    report = reports_service.risk_posture_report()
    return _json_response(report, "risk-posture.json")


@router.get("/inventory")
def inventory_report(format: str = Query("json", pattern="^(json)$")):
    report = reports_service.inventory_report()
    return _json_response(report, "inventory.json")


@router.get("/attack-paths")
def attack_paths_report(limit: int = Query(200, ge=1, le=500)):
    report = reports_service.attack_paths_report(limit=limit)
    return _json_response(report, "attack-paths.json")


@router.get("/full")
def full_report(format: str = Query("json", pattern="^(json|text)$")):
    report = reports_service.full_evidence_report()
    if format == "text":
        return PlainTextResponse(
            reports_service.render_text_summary(report),
            headers={"Content-Disposition": 'attachment; filename="evidence-report.txt"'},
        )
    return _json_response(report, "evidence-report.json")


@router.get("/summary")
def summary_text() -> PlainTextResponse:
    """Plain-text executive summary for print-to-PDF workflows."""
    report = reports_service.full_evidence_report()
    if report.risk_posture.total_principals == 0:
        raise HTTPException(status_code=404, detail="Identity graph is empty — seed or collect first.")
    return PlainTextResponse(reports_service.render_text_summary(report))
