"""Threat intelligence lookup.

A pure reputation lookup against the configured provider chain — does not
persist or mutate anything. Compare with `/api/v1/iocs/enrich`, which stores
enriched IOCs.
"""

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api.deps import require_soc_l1
from app.models.user import User
from app.services.threat_intel import ThreatIntelReport, ThreatIntelResult, ThreatIntelService

router = APIRouter(prefix="/api/v1/intelligence", tags=["Intelligence"])

VALID_TYPES = {"IP", "DOMAIN", "URL", "EMAIL", "HASH_MD5", "HASH_SHA1", "HASH_SHA256"}


def _check_type(type: str) -> None:
    if type.upper() not in VALID_TYPES:
        raise HTTPException(status_code=422, detail=f"Unsupported IOC type: {type}")


@router.get("/lookup", response_model=ThreatIntelResult | None)
async def intelligence_lookup(
    type: str = Query(..., description="IOC type"),
    value: str = Query(..., min_length=1, max_length=500),
    _: User = Depends(require_soc_l1),
):
    _check_type(type)
    service = ThreatIntelService()
    result = await service.enrich(type.upper(), value)
    if result is None:
        raise HTTPException(status_code=404, detail="No provider has an opinion on this indicator")
    return result


@router.get("/report", response_model=ThreatIntelReport)
async def intelligence_report(
    type: str = Query(..., description="IOC type"),
    value: str = Query(..., min_length=1, max_length=500),
    _: User = Depends(require_soc_l1),
):
    _check_type(type)
    return await ThreatIntelService().analyze(type.upper(), value)