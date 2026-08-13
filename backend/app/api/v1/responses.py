"""Controlled response automation API (Phase 9).

RBAC: SOC_L1 requests standard actions, SOC_L2 requests advanced actions,
SOC manager approves / rejects, SOC_L2+ executes. ADMIN has full access.
Every transition is audited. Simulation is the default execution mode.
"""

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_soc_l1, require_soc_l2, require_soc_manager, require_viewer
from app.models.response import AuditLog, ResponseAction
from app.models.user import User
from app.schemas.response import (
    ActionReject,
    AuditLogResponse,
    ResponseActionCreate,
    ResponseActionList,
    ResponseActionResponse,
)
from app.services.response_service import ResponseActionService

router = APIRouter(prefix="/api/v1/response", tags=["Response"])


def get_response_service() -> ResponseActionService:
    return ResponseActionService()


def _action_response(row: ResponseAction) -> ResponseActionResponse:
    return ResponseActionResponse(
        id=row.id,
        incident_id=row.incident_id,
        action_type=row.action_type,
        target=row.target,
        parameters=row.parameters,
        status=row.status,
        requested_by=row.requested_by,
        approved_by=row.approved_by,
        created_at=row.created_at,
        executed_at=row.executed_at,
        result=row.result,
        simulation_mode=row.simulation_mode,
    )


async def _finalize(db: AsyncSession, row: ResponseAction) -> ResponseActionResponse:
    await db.flush()
    await db.refresh(row)
    return _action_response(row)


@router.get("/actions", response_model=ResponseActionList)
async def list_actions(
    incident_id: uuid.UUID | None = Query(default=None),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_viewer),
):
    query = select(ResponseAction)
    if incident_id:
        query = query.where(ResponseAction.incident_id == incident_id)
    total = (await db.execute(select(func.count()).select_from(query.subquery()))).scalar_one()
    rows = (await db.execute(query.order_by(ResponseAction.created_at.desc()))).scalars().all()
    return ResponseActionList(items=[_action_response(r) for r in rows], total=total)


@router.post("/actions", response_model=ResponseActionResponse, status_code=201)
async def create_action(
    payload: ResponseActionCreate,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_soc_l1),
    service: ResponseActionService = Depends(get_response_service),
):
    row = await service.request_action(
        db,
        user,
        incident_id=payload.incident_id,
        action_type=payload.action_type,
        target=payload.target,
        parameters=payload.parameters,
        simulation_mode=payload.simulation_mode,
    )
    return await _finalize(db, row)


@router.post("/actions/{action_id}/approve", response_model=ResponseActionResponse)
async def approve_action(
    action_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_soc_manager),
    service: ResponseActionService = Depends(get_response_service),
):
    action = await service.get_action_or_404(db, action_id)
    await service.approve_action(db, action, user)
    return await _finalize(db, action)


@router.post("/actions/{action_id}/reject", response_model=ResponseActionResponse)
async def reject_action(
    action_id: uuid.UUID,
    payload: ActionReject,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_soc_manager),
    service: ResponseActionService = Depends(get_response_service),
):
    action = await service.get_action_or_404(db, action_id)
    await service.reject_action(db, action, user, reason=payload.reason)
    return await _finalize(db, action)


@router.post("/actions/{action_id}/execute", response_model=ResponseActionResponse)
async def execute_action(
    action_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_soc_l2),
    service: ResponseActionService = Depends(get_response_service),
):
    action = await service.get_action_or_404(db, action_id)
    await service.execute_action(db, action, user)
    return await _finalize(db, action)


@router.get("/audit", response_model=list[AuditLogResponse])
async def list_audit(
    incident_id: uuid.UUID | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_viewer),
):
    query = select(AuditLog)
    if incident_id:
        query = query.where(AuditLog.incident_id == incident_id)
    rows = (
        await db.execute(query.order_by(AuditLog.created_at.desc()).limit(limit))
    ).scalars().all()
    return [AuditLogResponse.model_validate(r) for r in rows]
