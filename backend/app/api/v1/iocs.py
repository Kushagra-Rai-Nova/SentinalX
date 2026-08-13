import uuid
from datetime import datetime, timezone

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_soc_l1
from app.models.alert import Alert
from app.models.incident import Incident, IncidentAlert
from app.models.ioc import Ioc, IocEvidence
from app.models.user import User
from app.schemas.ioc import (
    IocCreate,
    IocDetailResponse,
    IocEnrichRequest,
    IocListResponse,
    IocResponse,
    IocTimelineEntry,
    RelatedAlertRef,
    RelatedIncidentRef,
)
from app.services.enrichment_service import enrich_ioc, upsert_ioc

logger = structlog.get_logger()

router = APIRouter(prefix="/api/v1/iocs", tags=["IOCs"])


def _invalid(message: str) -> HTTPException:
    return HTTPException(status_code=422, detail=message)


async def _get_ioc_or_404(db: AsyncSession, ioc_id: uuid.UUID) -> Ioc:
    result = await db.execute(select(Ioc).where(Ioc.id == ioc_id))
    ioc = result.scalar_one_or_none()
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC not found")
    return ioc


@router.get("/", response_model=IocListResponse)
async def list_iocs(
    type: str | None = Query(None),
    severity: str | None = Query(None),
    is_malicious: bool | None = Query(None),
    q: str | None = Query(None),
    page: int = Query(1, ge=1),
    size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    stmt = select(Ioc).order_by(Ioc.last_seen.desc())
    count_stmt = select(func.count(Ioc.id))
    if type:
        stmt = stmt.where(Ioc.type == type)
        count_stmt = count_stmt.where(Ioc.type == type)
    if severity:
        stmt = stmt.where(Ioc.severity == severity)
        count_stmt = count_stmt.where(Ioc.severity == severity)
    if is_malicious is not None:
        stmt = stmt.where(Ioc.is_malicious.is_(is_malicious))
        count_stmt = count_stmt.where(Ioc.is_malicious.is_(is_malicious))
    if q:
        like = f"%{q}%"
        stmt = stmt.where(Ioc.value.ilike(like) | Ioc.source.ilike(like))
        count_stmt = count_stmt.where(Ioc.value.ilike(like) | Ioc.source.ilike(like))

    total = (await db.execute(count_stmt)).scalar() or 0
    result = await db.execute(stmt.offset((page - 1) * size).limit(size))
    items = result.scalars().all()
    return IocListResponse(
        items=[IocResponse.model_validate(i) for i in items],
        total=total, page=page, size=size,
    )


@router.post("/", response_model=IocResponse, status_code=201)
async def create_ioc(
    body: IocCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    try:
        body.validate_type()
    except ValueError as e:
        raise _invalid(str(e))
    result = await db.execute(select(Ioc).where(Ioc.type == body.type, Ioc.value == body.value))
    existing = result.scalar_one_or_none()
    if existing:
        existing.last_seen = datetime.now(timezone.utc)
        return IocResponse.model_validate(existing)
    ioc = Ioc(
        type=body.type,
        value=body.value,
        source=body.source,
        confidence=body.confidence,
        severity=body.severity,
        malware_family=body.malware_family,
        threat_actor=body.threat_actor,
        tags=body.tags,
        description=body.description,
        is_malicious=body.is_malicious,
    )
    db.add(ioc)
    await db.flush()
    return IocResponse.model_validate(ioc)


@router.post("/enrich", response_model=IocResponse)
async def enrich_endpoint(
    body: IocEnrichRequest,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    try:
        body.validate_type()
    except ValueError as e:
        raise _invalid(str(e))
    ioc = await upsert_ioc(db, body.type, body.value)
    await enrich_ioc(db, ioc)
    await db.refresh(ioc)
    return IocResponse.model_validate(ioc)


@router.get("/{ioc_id}", response_model=IocDetailResponse)
async def get_ioc(
    ioc_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    ioc = await _get_ioc_or_404(db, ioc_id)

    evidence = (await db.execute(
        select(IocEvidence).where(IocEvidence.ioc_id == ioc_id).order_by(IocEvidence.created_at)
    )).scalars().all()

    alert_ids = [e.alert_id for e in evidence if e.alert_id]
    alerts = []
    if alert_ids:
        alerts = (await db.execute(
            select(Alert).where(Alert.id.in_(alert_ids)).order_by(Alert.created_at)
        )).scalars().all()
    alert_by_id = {a.id: a for a in alerts}

    related_alerts = [RelatedAlertRef(
        id=a.id, title=a.title, rule_id=a.rule_id, severity=a.severity,
        risk_score=a.risk_score, hostname=a.hostname, username=a.username,
        created_at=a.created_at,
    ) for a in alerts]

    related_hosts = sorted({a.hostname for a in alerts if a.hostname})

    incident_ids = {e.incident_id for e in evidence if e.incident_id}
    if alert_ids:
        linked = (await db.execute(
            select(IncidentAlert.incident_id).where(IncidentAlert.alert_id.in_(alert_ids))
        )).scalars().all()
        incident_ids.update(linked)
    related_incidents = []
    if incident_ids:
        incidents = (await db.execute(
            select(Incident).where(Incident.id.in_(incident_ids))
        )).scalars().all()
        related_incidents = [RelatedIncidentRef(
            id=i.id, incident_number=i.incident_number, title=i.title,
            risk_score=i.risk_score, status=i.status,
        ) for i in incidents]

    timeline = [IocTimelineEntry(
        ts=ioc.created_at,
        kind="ioc",
        title=f"IOC {ioc.type} {ioc.value} first seen",
        detail=f"source: {ioc.source}",
    )]
    for e in evidence:
        alert = alert_by_id.get(e.alert_id)
        timeline.append(IocTimelineEntry(
            ts=e.created_at,
            kind="evidence",
            title=f"Sighted in {alert.title if alert else 'event'}",
            detail=e.detail,
            alert_id=e.alert_id,
            incident_id=e.incident_id,
            source=e.source,
        ))
    timeline.sort(key=lambda t: t.ts)

    return IocDetailResponse(
        **IocResponse.model_validate(ioc).model_dump(),
        related_alerts=related_alerts,
        related_incidents=related_incidents,
        related_hosts=related_hosts,
        timeline=timeline,
    )
