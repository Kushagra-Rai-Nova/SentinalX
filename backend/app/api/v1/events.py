import uuid
from datetime import datetime, timezone

import structlog
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_soc_l1, require_viewer
from app.engines.detection_engine import process_event
from app.engines.normalizer import normalizer
from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.user import User
from app.schemas.event import EventCreate, EventListResponse, EventResponse
from app.services.elasticsearch import es_service
from app.services.enrichment_service import enrich_event_iocs
from app.services.incident_service import correlate_alert

logger = structlog.get_logger()

router = APIRouter(prefix="/api/v1/events", tags=["Events"])


@router.post("/", response_model=EventResponse, status_code=status.HTTP_201_CREATED)
async def create_event(
    body: EventCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    payload = body.model_dump(mode="json", exclude_unset=True, exclude_none=True)
    normalized = normalizer.normalize(payload)
    event = SecurityEvent(
        timestamp=normalized.timestamp or body.timestamp or datetime.now(timezone.utc),
        event_type=normalized.event_type,
        source=normalized.source,
        hostname=normalized.hostname,
        source_ip=normalized.source_ip,
        destination_ip=normalized.destination_ip,
        source_port=normalized.source_port,
        destination_port=normalized.destination_port,
        username=normalized.username,
        process_name=normalized.process_name,
        process_command_line=normalized.process_command_line,
        parent_process=normalized.parent_process,
        file_hash=normalized.file_hash,
        domain=normalized.domain,
        url=normalized.url,
        action=normalized.action,
        status=normalized.status,
        severity=normalized.severity,
        raw_event=normalized.raw_event or body.model_dump_json(exclude_unset=True),
        normalized_event=normalized.metadata if normalized.metadata else None,
        is_simulated=normalized.is_simulated,
        event_metadata=body.event_metadata,
    )
    db.add(event)
    await db.flush()
    await db.refresh(event)

    try:
        event_dict = {
            "id": str(event.id),
            "timestamp": event.timestamp.isoformat(),
            "event_type": event.event_type,
            "source": event.source,
            "hostname": event.hostname,
            "source_ip": event.source_ip,
            "destination_ip": event.destination_ip,
            "source_port": event.source_port,
            "destination_port": event.destination_port,
            "username": event.username,
            "process_name": event.process_name,
            "process_command_line": event.process_command_line,
            "parent_process": event.parent_process,
            "file_hash": event.file_hash,
            "domain": event.domain,
            "url": event.url,
            "severity": event.severity,
            "action": event.action,
            "status": event.status,
            "is_simulated": event.is_simulated,
            "metadata": event.event_metadata,
        }
        await es_service.index_event(str(event.id), event_dict)
    except Exception as e:
        logger.warning("es_index_failed", event_id=str(event.id), error=str(e))

    created_alerts = await _run_detection_engine(event, db)
    for alert in created_alerts:
        await correlate_alert(db, alert)
    await enrich_event_iocs(db, event, created_alerts)

    return event


async def _run_detection_engine(event: SecurityEvent, db: AsyncSession) -> list[Alert]:
    try:
        import yaml
        from sqlalchemy import select as sa_select

        from app.models.detection import DetectionRule

        result = await db.execute(sa_select(DetectionRule).where(DetectionRule.enabled.is_(True)))
        rules = result.scalars().all()
        if not rules:
            return []

        parsed_rules = []
        for rule in rules:
            if rule.yaml_content:
                try:
                    parsed = yaml.safe_load(rule.yaml_content)
                    if parsed:
                        parsed_rules.append(parsed)
                except Exception:
                    continue

        if not parsed_rules:
            return []

        alerts_data = process_event(event, parsed_rules)
        created = []
        for alert_data in alerts_data:
            alert = Alert(**alert_data)
            db.add(alert)
            created.append(alert)
        await db.flush()
        return created
    except Exception as e:
        logger.warning("detection_engine_error", event_id=str(event.id), error=str(e))
        return []


@router.post("/bulk", status_code=status.HTTP_201_CREATED)
async def create_events_bulk(
    body: list[EventCreate],
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    events = []
    es_docs = []
    for item in body:
        payload = item.model_dump(mode="json", exclude_unset=True, exclude_none=True)
        normalized = normalizer.normalize(payload)
        event = SecurityEvent(
            timestamp=normalized.timestamp or item.timestamp or datetime.now(timezone.utc),
            event_type=normalized.event_type,
            source=normalized.source,
            hostname=normalized.hostname,
            source_ip=normalized.source_ip,
            destination_ip=normalized.destination_ip,
            source_port=normalized.source_port,
            destination_port=normalized.destination_port,
            username=normalized.username,
            process_name=normalized.process_name,
            process_command_line=normalized.process_command_line,
            parent_process=normalized.parent_process,
            file_hash=normalized.file_hash,
            domain=normalized.domain,
            url=normalized.url,
            action=normalized.action,
            status=normalized.status,
            severity=normalized.severity,
            raw_event=normalized.raw_event or item.model_dump_json(exclude_unset=True),
            normalized_event=normalized.metadata if normalized.metadata else None,
            is_simulated=normalized.is_simulated,
            event_metadata=item.event_metadata,
        )
        events.append(event)

    db.add_all(events)
    await db.flush()

    for event in events:
        es_docs.append((
            str(event.id),
            {
                "id": str(event.id),
                "timestamp": event.timestamp.isoformat(),
                "event_type": event.event_type,
                "source": event.source,
                "hostname": event.hostname,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip,
                "source_port": event.source_port,
                "destination_port": event.destination_port,
                "username": event.username,
                "process_name": event.process_name,
                "process_command_line": event.process_command_line,
                "parent_process": event.parent_process,
                "file_hash": event.file_hash,
                "domain": event.domain,
                "url": event.url,
                "severity": event.severity,
                "action": event.action,
                "status": event.status,
                "is_simulated": event.is_simulated,
                "metadata": event.event_metadata,
            },
        ))

    try:
        await es_service.index_events_bulk(es_docs)
    except Exception as e:
        logger.warning("es_bulk_index_failed", count=len(es_docs), error=str(e))

    for event in events:
        created_alerts = await _run_detection_engine(event, db)
        for alert in created_alerts:
            await correlate_alert(db, alert)
        await enrich_event_iocs(db, event, created_alerts)

    return {"ingested": len(events)}


@router.get("/", response_model=EventListResponse)
async def list_events(
    query: str | None = Query(None),
    event_type: str | None = Query(None),
    hostname: str | None = Query(None),
    username: str | None = Query(None),
    source_ip: str | None = Query(None),
    severity: str | None = Query(None),
    date_from: str | None = Query(None),
    date_to: str | None = Query(None),
    page: int = Query(1, ge=1),
    size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
):
    try:
        result = await es_service.search(
            query=query,
            event_type=event_type,
            hostname=hostname,
            username=username,
            source_ip=source_ip,
            severity=severity,
            date_from=date_from,
            date_to=date_to,
            page=page,
            size=size,
        )
        return EventListResponse(
            items=result["items"],
            total=result["total"],
            page=result["page"],
            size=result["size"],
        )
    except Exception as e:
        logger.warning("es_search_fallback_to_db", error=str(e))
        stmt = select(SecurityEvent).order_by(SecurityEvent.timestamp.desc())
        count_stmt = select(func.count(SecurityEvent.id))
        if query:
            like = f"%{query}%"
            stmt = stmt.where(
                SecurityEvent.hostname.ilike(like)
                | SecurityEvent.username.ilike(like)
                | SecurityEvent.source_ip.ilike(like)
            )
            count_stmt = count_stmt.where(
                SecurityEvent.hostname.ilike(like)
                | SecurityEvent.username.ilike(like)
                | SecurityEvent.source_ip.ilike(like)
            )
        if event_type:
            stmt = stmt.where(SecurityEvent.event_type == event_type)
            count_stmt = count_stmt.where(SecurityEvent.event_type == event_type)
        if hostname:
            stmt = stmt.where(SecurityEvent.hostname == hostname)
            count_stmt = count_stmt.where(SecurityEvent.hostname == hostname)
        if username:
            stmt = stmt.where(SecurityEvent.username == username)
            count_stmt = count_stmt.where(SecurityEvent.username == username)
        if source_ip:
            stmt = stmt.where(SecurityEvent.source_ip == source_ip)
            count_stmt = count_stmt.where(SecurityEvent.source_ip == source_ip)
        if severity:
            stmt = stmt.where(SecurityEvent.severity == severity)
            count_stmt = count_stmt.where(SecurityEvent.severity == severity)

        total_result = await db.execute(count_stmt)
        total = total_result.scalar() or 0
        stmt = stmt.offset((page - 1) * size).limit(size)
        result = await db.execute(stmt)
        items = result.scalars().all()
        return EventListResponse(
            items=[EventResponse.model_validate(e) for e in items],
            total=total,
            page=page,
            size=size,
        )


@router.get("/{event_id}", response_model=EventResponse)
async def get_event(
    event_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
):
    try:
        es_result = await es_service.get_event(str(event_id))
        if es_result:
            return es_result
    except Exception:
        pass

    result = await db.execute(select(SecurityEvent).where(SecurityEvent.id == event_id))
    event = result.scalar_one_or_none()
    if not event:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Event not found",
        )
    return event
