"""IOC enrichment pipeline.

Event -> IOC extraction -> IOC database -> cache -> provider (if configured)
-> normalized result -> confidence -> risk update.

Drives the ThreatIntelService on extracted IOCs, persists verdicts back onto
the IOC row, records a sighting (evidence) against the alerts the event
produced, and - for confirmed-malicious IOCs - bumps alert risk and
recomputes any linked incident's risk score.
"""

from datetime import datetime, timezone

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.engines.ioc_extractor import extract_event_iocs
from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.incident import Incident, IncidentAlert
from app.models.ioc import Ioc, IocEvidence
from app.services.incident_service import _recompute_risk
from app.services.threat_intel import (
    ThreatIntelResult,
    ThreatIntelService,
    build_default_providers,
)

logger = structlog.get_logger()

IOC_RISK_BUMP = 10

_threat_intel = ThreatIntelService(providers=build_default_providers())


async def upsert_ioc(db: AsyncSession, ioc_type: str, value: str) -> Ioc:
    result = await db.execute(
        select(Ioc).where(Ioc.type == ioc_type, Ioc.value == value)
    )
    ioc = result.scalar_one_or_none()
    if ioc:
        ioc.last_seen = datetime.now(timezone.utc)
        return ioc
    ioc = Ioc(type=ioc_type, value=value, source="extraction")
    db.add(ioc)
    await db.flush()
    return ioc


def apply_result(ioc: Ioc, result: ThreatIntelResult) -> None:
    if result.is_malicious is not None:
        ioc.is_malicious = result.is_malicious
    if result.confidence is not None:
        ioc.confidence = result.confidence
    if result.severity:
        ioc.severity = result.severity
    if result.malware_family:
        ioc.malware_family = result.malware_family
    if result.threat_actor:
        ioc.threat_actor = result.threat_actor
    if result.tags:
        ioc.tags = sorted(set((ioc.tags or []) + result.tags))
    if result.description:
        ioc.description = result.description
    ioc.source = result.source  # record enrichment source


async def enrich_ioc(db: AsyncSession, ioc: Ioc) -> ThreatIntelResult | None:
    result = await _threat_intel.enrich(ioc.type, ioc.value)
    if result is not None:
        apply_result(ioc, result)
        await db.flush()
    return result


async def _link_evidence(
    db: AsyncSession,
    ioc: Ioc,
    event: SecurityEvent,
    alerts: list[Alert],
    source: str,
) -> set:
    incident_ids: set = set()
    for alert in alerts:
        incident_id = (
            await db.execute(
                select(IncidentAlert.incident_id).where(IncidentAlert.alert_id == alert.id)
            )
        ).scalar_one_or_none()
        if incident_id:
            incident_ids.add(incident_id)
        db.add(IocEvidence(
            ioc_id=ioc.id,
            alert_id=alert.id,
            incident_id=incident_id,
            source=source,
            detail=f"IOC {ioc.value} observed in event {event.id}",
        ))
    return incident_ids


async def _apply_malicious(
    db: AsyncSession,
    ioc: Ioc,
    alerts: list[Alert],
    incident_ids: set,
    source: str,
) -> None:
    for alert in alerts:
        alert.risk_score = min(100, alert.risk_score + IOC_RISK_BUMP)
    for incident_id in incident_ids:
        incident = await db.get(Incident, incident_id)
        if incident and incident.status not in ("CLOSED", "FALSE_POSITIVE"):
            await _recompute_risk(db, incident)
    await db.flush()


async def enrich_event_iocs(
    db: AsyncSession,
    event: SecurityEvent,
    alerts: list[Alert],
) -> list[Ioc]:
    """Extract, store, and enrich the IOCs of an ingested event."""
    candidates = extract_event_iocs(event)
    stored: list[Ioc] = []
    for cand in candidates:
        ioc = await upsert_ioc(db, cand.type, cand.value)
        result = await enrich_ioc(db, ioc)
        source = result.source if result else "extraction"
        incident_ids = await _link_evidence(db, ioc, event, alerts, source)
        if ioc.is_malicious and result and result.is_malicious:
            await _apply_malicious(db, ioc, alerts, incident_ids, source)
        stored.append(ioc)
    await db.flush()
    return stored
