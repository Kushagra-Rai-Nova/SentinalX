"""AI-assisted investigation API (Phase 8).

Endpoints generate AND STORE an AI analysis. All output is data only; nothing
here executes an action or mutates infrastructure.
"""

import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_soc_l1
from app.models.ai_analysis import AiAnalysis
from app.models.alert import Alert
from app.models.incident import Incident
from app.models.user import User
from app.schemas.ai import AiAnalysisResponse, AiAnalysisResult, EvidenceRef
from app.services.ai_investigation import AIInvestigationService

router = APIRouter(prefix="/api/v1/ai", tags=["AI"])


def get_ai_service() -> AIInvestigationService:
    return AIInvestigationService()


async def _get_incident_or_404(db: AsyncSession, incident_id: uuid.UUID) -> Incident:
    incident = (
        await db.execute(select(Incident).where(Incident.id == incident_id))
    ).scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


async def _get_alert_or_404(db: AsyncSession, alert_id: uuid.UUID) -> Alert:
    alert = (
        await db.execute(select(Alert).where(Alert.id == alert_id))
    ).scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


def _response(row: AiAnalysis) -> AiAnalysisResponse:
    return AiAnalysisResponse(
        id=row.id,
        analysis_type=row.analysis_type,
        incident_id=row.incident_id,
        alert_id=row.alert_id,
        provider=row.provider,
        model=row.model,
        confidence=row.confidence,
        generated_at=row.generated_at,
        result=AiAnalysisResult.model_validate(row.result or {}),
        evidence_refs=[EvidenceRef(**r) for r in (row.evidence_refs or [])],
        fallback=row.fallback,
        created_by=row.created_by,
        created_at=row.created_at,
    )


async def _finalize(db: AsyncSession, row: AiAnalysis) -> AiAnalysisResponse:
    await db.flush()
    await db.refresh(row)
    return _response(row)


@router.post("/investigate/{incident_id}", response_model=AiAnalysisResponse)
async def ai_investigate(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_soc_l1),
    service: AIInvestigationService = Depends(get_ai_service),
):
    incident = await _get_incident_or_404(db, incident_id)
    row = await service.investigate(db, incident, user)
    return await _finalize(db, row)


@router.post("/explain-alert/{alert_id}", response_model=AiAnalysisResponse)
async def ai_explain_alert(
    alert_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_soc_l1),
    service: AIInvestigationService = Depends(get_ai_service),
):
    alert = await _get_alert_or_404(db, alert_id)
    row = await service.explain_alert(db, alert, user)
    return await _finalize(db, row)


@router.post("/hunt-suggestions", response_model=AiAnalysisResponse)
async def ai_hunt_suggestions(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_soc_l1),
    service: AIInvestigationService = Depends(get_ai_service),
):
    row = await service.hunt_suggestions(db, user)
    return await _finalize(db, row)
