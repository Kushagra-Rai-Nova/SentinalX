import uuid

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_soc_l1, require_soc_manager
from app.models.alert import Alert
from app.models.user import User
from app.schemas.alert import (
    AlertAssign,
    AlertEscalate,
    AlertListResponse,
    AlertResponse,
    AlertUpdate,
)

logger = structlog.get_logger()

router = APIRouter(prefix="/api/v1/alerts", tags=["Alerts"])


@router.get("/", response_model=AlertListResponse)
async def list_alerts(
    status: str | None = Query(None),
    severity: str | None = Query(None),
    rule_id: str | None = Query(None),
    assigned_to: uuid.UUID | None = Query(None),
    page: int = Query(1, ge=1),
    size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    stmt = select(Alert).order_by(Alert.created_at.desc())
    count_stmt = select(func.count(Alert.id))

    if status:
        stmt = stmt.where(Alert.status == status)
        count_stmt = count_stmt.where(Alert.status == status)
    if severity:
        stmt = stmt.where(Alert.severity == severity)
        count_stmt = count_stmt.where(Alert.severity == severity)
    if rule_id:
        stmt = stmt.where(Alert.rule_id == rule_id)
        count_stmt = count_stmt.where(Alert.rule_id == rule_id)
    if assigned_to:
        stmt = stmt.where(Alert.assigned_to == assigned_to)
        count_stmt = count_stmt.where(Alert.assigned_to == assigned_to)

    total_result = await db.execute(count_stmt)
    total = total_result.scalar() or 0
    stmt = stmt.offset((page - 1) * size).limit(size)
    result = await db.execute(stmt)
    items = result.scalars().all()

    return AlertListResponse(items=list(items), total=total, page=page, size=size)


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(
    alert_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


@router.patch("/{alert_id}", response_model=AlertResponse)
async def update_alert(
    alert_id: uuid.UUID,
    body: AlertUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    update_data = body.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(alert, key, value)
    await db.flush()
    await db.refresh(alert)
    return alert


@router.post("/{alert_id}/assign", response_model=AlertResponse)
async def assign_alert(
    alert_id: uuid.UUID,
    body: AlertAssign,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert.assigned_to = body.assigned_to
    await db.flush()
    await db.refresh(alert)
    return alert


@router.post("/{alert_id}/escalate", response_model=AlertResponse)
async def escalate_alert(
    alert_id: uuid.UUID,
    body: AlertEscalate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_manager),
):
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert.status = "escalated"
    await db.flush()
    await db.refresh(alert)
    return alert
