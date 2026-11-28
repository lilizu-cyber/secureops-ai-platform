"""Health & status endpoints."""

from __future__ import annotations

from fastapi import APIRouter

from app.config import settings
from app.db.neo4j_client import verify_connectivity

router = APIRouter(tags=["system"])


@router.get("/health")
def health() -> dict:
    return {
        "status": "ok",
        "mvp_mode": settings.mvp_mode,
        "neo4j_connected": verify_connectivity(),
        "triage_engine": settings.active_llm_provider,
        "version": "0.1.0",
        "features": settings.features_public,
    }
