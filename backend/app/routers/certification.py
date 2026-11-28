"""Access certification endpoints (Wave 4+ — deferred)."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from app.agents import certification as cert
from app.models import (
    CertCampaign,
    CertCampaignCreate,
    CertDecision,
    CertItem,
    ComplianceControl,
)

router = APIRouter(prefix="/certification", tags=["certification"])


@router.get("/campaigns", response_model=list[CertCampaign])
def list_campaigns() -> list[CertCampaign]:
    return cert.list_campaigns()


@router.post("/campaigns", response_model=CertCampaign)
def create_campaign(body: CertCampaignCreate) -> CertCampaign:
    return cert.create_campaign(body.name)


@router.get("/campaigns/{campaign_id}", response_model=CertCampaign)
def get_campaign(campaign_id: str) -> CertCampaign:
    campaign = cert.get_campaign(campaign_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return campaign


@router.get("/campaigns/{campaign_id}/items", response_model=list[CertItem])
def list_items(campaign_id: str) -> list[CertItem]:
    if cert.get_campaign(campaign_id) is None:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return cert.list_items(campaign_id)


@router.post("/campaigns/{campaign_id}/items/{item_id}/decision", response_model=CertItem)
def decide(campaign_id: str, item_id: str, body: CertDecision) -> CertItem:
    item = cert.decide_item(campaign_id, item_id, body.reviewer, body.approve, body.note)
    if item is None:
        raise HTTPException(status_code=404, detail="Review item not found")
    return item


@router.get("/campaigns/{campaign_id}/evidence", response_model=list[ComplianceControl])
def evidence(campaign_id: str) -> list[ComplianceControl]:
    if cert.get_campaign(campaign_id) is None:
        raise HTTPException(status_code=404, detail="Campaign not found")
    return cert.compliance_evidence(campaign_id)
