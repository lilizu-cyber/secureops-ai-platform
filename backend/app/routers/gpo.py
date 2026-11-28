"""GPO exposure endpoints (Wave 2)."""

from __future__ import annotations

from fastapi import APIRouter

from app.models import AdSyncState, GpoExposure, GpoLinkSummary
from app.services import gpo as gpo_service
from app.collectors import usn_sync

router = APIRouter(prefix="/gpo", tags=["gpo"])


@router.get("/links", response_model=list[GpoLinkSummary])
def list_links() -> list[GpoLinkSummary]:
    return gpo_service.list_gpo_links()


@router.get("/exposure", response_model=list[GpoExposure])
def exposure() -> list[GpoExposure]:
    """OU/domain GPO links with affected user and computer counts."""
    return gpo_service.gpo_exposure()


@router.get("/sync-state", response_model=AdSyncState | None)
def sync_state() -> AdSyncState | None:
    """Last USN delta sync watermark (null until first LDAP collect)."""
    state = usn_sync.get_sync_state()
    if not state:
        return None
    return AdSyncState(
        last_usn=state["last_usn"],
        domain=state["domain"],
        highest_usn=state.get("highest_usn"),
        updated_at=state.get("updated_at"),
    )
