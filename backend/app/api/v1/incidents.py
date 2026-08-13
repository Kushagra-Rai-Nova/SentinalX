import uuid

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_soc_l1, require_soc_manager
from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.incident import Incident, IncidentAlert
from app.models.user import User
from app.schemas.incident import (
    AttackGraphEdge,
    AttackGraphNode,
    AttackGraphResponse,
    IncidentAssign,
    IncidentClose,
    IncidentCreate,
    IncidentListResponse,
    IncidentResponse,
    IncidentUpdate,
    TimelineEntry,
    TimelineResponse,
)
from app.services.incident_service import attach_alert, next_incident_number
from app.services.mitre_service import incident_mitre_techniques
from app.services.risk_scorer import risk_class

logger = structlog.get_logger()

router = APIRouter(prefix="/api/v1/incidents", tags=["Incidents"])


def _to_response(
    incident: Incident, alert_count: int = 0, mitre: list[dict] | None = None
) -> IncidentResponse:
    return IncidentResponse(
        id=incident.id,
        incident_number=incident.incident_number,
        title=incident.title,
        description=incident.description,
        severity=incident.severity,
        risk_score=incident.risk_score,
        risk_class=risk_class(incident.risk_score),
        risk_factors=incident.risk_factors,
        status=incident.status,
        category=incident.category,
        assigned_to=incident.assigned_to,
        source=incident.source,
        confidence=incident.confidence,
        containment_status=incident.containment_status,
        eradication_status=incident.eradication_status,
        recovery_status=incident.recovery_status,
        alert_count=alert_count,
        mitre_techniques=mitre or [],
        created_at=incident.created_at,
        updated_at=incident.updated_at,
        resolved_at=incident.resolved_at,
    )


async def _get_incident_or_404(db: AsyncSession, incident_id: uuid.UUID) -> Incident:
    result = await db.execute(select(Incident).where(Incident.id == incident_id))
    incident = result.scalar_one_or_none()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


async def _detail_response(
    db: AsyncSession, incident: Incident, alert_count: int
) -> IncidentResponse:
    mitre = await incident_mitre_techniques(db, incident.id)
    return _to_response(incident, alert_count, mitre)


@router.get("/", response_model=IncidentListResponse)
async def list_incidents(
    status: str | None = Query(None),
    severity: str | None = Query(None),
    page: int = Query(1, ge=1),
    size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    stmt = select(Incident).order_by(Incident.created_at.desc())
    count_stmt = select(func.count(Incident.id))
    if status:
        stmt = stmt.where(Incident.status == status)
        count_stmt = count_stmt.where(Incident.status == status)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
        count_stmt = count_stmt.where(Incident.severity == severity)

    total = (await db.execute(count_stmt)).scalar() or 0
    result = await db.execute(stmt.offset((page - 1) * size).limit(size))
    incidents = result.scalars().all()

    counts = {}
    if incidents:
        rows = await db.execute(
            select(IncidentAlert.incident_id, func.count(IncidentAlert.id))
            .where(IncidentAlert.incident_id.in_([i.id for i in incidents]))
            .group_by(IncidentAlert.incident_id)
        )
        counts = {inc_id: n for inc_id, n in rows.all()}

    items = [_to_response(i, counts.get(i.id, 0)) for i in incidents]
    return IncidentListResponse(items=items, total=total, page=page, size=size)


@router.post("/", response_model=IncidentResponse, status_code=201)
async def create_incident(
    body: IncidentCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    incident = Incident(
        incident_number=await next_incident_number(db),
        title=body.title,
        description=body.description,
        severity=body.severity,
        status=body.status,
        category=body.category,
        assigned_to=body.assigned_to,
        source=body.source,
        confidence=body.confidence,
    )
    db.add(incident)
    await db.flush()

    alert_count = 0
    for alert_id in body.alert_ids:
        alert = (await db.execute(select(Alert).where(Alert.id == alert_id))).scalar_one_or_none()
        if alert and await attach_alert(db, incident, alert, relationship_type="RELATED"):
            alert_count += 1

    await db.refresh(incident)
    return await _detail_response(db, incident, alert_count)


@router.get("/{incident_id}", response_model=IncidentResponse)
async def get_incident(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    incident = await _get_incident_or_404(db, incident_id)
    count = (
        await db.execute(
            select(func.count(IncidentAlert.id)).where(IncidentAlert.incident_id == incident_id)
        )
    ).scalar() or 0
    return await _detail_response(db, incident, count)


@router.patch("/{incident_id}", response_model=IncidentResponse)
async def update_incident(
    incident_id: uuid.UUID,
    body: IncidentUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    incident = await _get_incident_or_404(db, incident_id)
    data = body.model_dump(exclude_unset=True)
    for key, value in data.items():
        setattr(incident, key, value)
    if "status" in data and data["status"] in ("CLOSED", "FALSE_POSITIVE"):
        from datetime import datetime, timezone

        incident.resolved_at = datetime.now(timezone.utc)
    await db.flush()
    await db.refresh(incident)
    count = (
        await db.execute(
            select(func.count(IncidentAlert.id)).where(IncidentAlert.incident_id == incident_id)
        )
    ).scalar() or 0
    return await _detail_response(db, incident, count)


@router.post("/{incident_id}/assign", response_model=IncidentResponse)
async def assign_incident(
    incident_id: uuid.UUID,
    body: IncidentAssign,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    incident = await _get_incident_or_404(db, incident_id)
    incident.assigned_to = body.assigned_to
    await db.flush()
    await db.refresh(incident)
    count = (
        await db.execute(
            select(func.count(IncidentAlert.id)).where(IncidentAlert.incident_id == incident_id)
        )
    ).scalar() or 0
    return await _detail_response(db, incident, count)


@router.post("/{incident_id}/close", response_model=IncidentResponse)
async def close_incident(
    incident_id: uuid.UUID,
    body: IncidentClose,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_manager),
):
    incident = await _get_incident_or_404(db, incident_id)
    incident.status = body.status
    from datetime import datetime, timezone

    incident.resolved_at = datetime.now(timezone.utc)
    await db.flush()
    await db.refresh(incident)
    count = (
        await db.execute(
            select(func.count(IncidentAlert.id)).where(IncidentAlert.incident_id == incident_id)
        )
    ).scalar() or 0
    return await _detail_response(db, incident, count)


@router.get("/{incident_id}/timeline", response_model=TimelineResponse)
async def incident_timeline(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    await _get_incident_or_404(db, incident_id)
    alerts = (await db.execute(
        select(Alert)
        .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
        .where(IncidentAlert.incident_id == incident_id)
    )).scalars().all()

    events_by_id = {}
    if alerts:
        rows = await db.execute(
            select(SecurityEvent).where(SecurityEvent.id.in_([a.event_id for a in alerts]))
        )
        events_by_id = {e.id: e for e in rows.scalars()}

    entries = []
    for alert in alerts:
        event = events_by_id.get(alert.event_id)
        ts = event.timestamp if event and event.timestamp else alert.created_at
        entries.append(TimelineEntry(
            ts=ts,
            kind="alert",
            title=alert.title,
            detail=f"{alert.rule_id} | {alert.severity} | risk {alert.risk_score}",
            alert_id=alert.id,
            event_id=alert.event_id,
        ))
    for event in events_by_id.values():
        detail = " | ".join(x for x in (event.source, event.action, event.status) if x)
        entries.append(TimelineEntry(
            ts=event.timestamp or event.created_at,
            kind="event",
            title=event.event_type,
            detail=detail,
            event_id=event.id,
        ))

    entries.sort(key=lambda e: e.ts)
    return TimelineResponse(items=entries)


@router.get("/{incident_id}/attack-graph", response_model=AttackGraphResponse)
async def incident_attack_graph(
    incident_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    incident = await _get_incident_or_404(db, incident_id)
    alerts = (await db.execute(
        select(Alert)
        .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
        .where(IncidentAlert.incident_id == incident_id)
    )).scalars().all()

    events_by_id = {}
    if alerts:
        rows = await db.execute(
            select(SecurityEvent).where(SecurityEvent.id.in_([a.event_id for a in alerts]))
        )
        events_by_id = {e.id: e for e in rows.scalars()}

    nodes = [AttackGraphNode(id=str(incident.id), type="incident", label=incident.title)]
    edges = []
    seen = {"incident": {str(incident.id)}}
    alert_ids = set()

    def add_node(node_type: str, node_id: str, label: str):
        bucket = seen.setdefault(node_type, set())
        if node_id not in bucket:
            bucket.add(node_id)
            nodes.append(AttackGraphNode(id=node_id, type=node_type, label=label))

    for alert in alerts:
        aid = str(alert.id)
        alert_ids.add(aid)
        add_node("alert", aid, alert.title)
        edges.append(AttackGraphEdge(source=str(incident.id), target=aid, relationship="CONTAINS"))
        if alert.username:
            add_node("user", f"user:{alert.username}", alert.username)
            edges.append(AttackGraphEdge(
                source=aid, target=f"user:{alert.username}", relationship="INVOLVES"
            ))
        if alert.hostname:
            add_node("host", f"host:{alert.hostname}", alert.hostname)
            edges.append(AttackGraphEdge(
                source=aid, target=f"host:{alert.hostname}", relationship="INVOLVES"
            ))
        if alert.source_ip:
            add_node("ip", f"ip:{alert.source_ip}", alert.source_ip)
            edges.append(AttackGraphEdge(
                source=aid, target=f"ip:{alert.source_ip}", relationship="CONNECTS"
            ))
        if alert.destination_ip:
            add_node("ip", f"ip:{alert.destination_ip}", alert.destination_ip)
            edges.append(AttackGraphEdge(
                source=aid, target=f"ip:{alert.destination_ip}", relationship="CONNECTS"
            ))
        event = events_by_id.get(alert.event_id)
        if event and event.process_name:
            add_node("process", f"process:{event.process_name}", event.process_name)
            edges.append(AttackGraphEdge(
                source=aid, target=f"process:{event.process_name}", relationship="EXECUTED"
            ))

    return AttackGraphResponse(nodes=nodes, edges=edges)
