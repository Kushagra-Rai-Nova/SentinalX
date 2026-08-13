"""Incident lifecycle orchestration.

Drives the correlation engine against the DB: creates incidents from
correlated alert groups, attaches new evidence to open incidents, merges
incidents that turn out to be the same attack, and keeps risk scores fresh.
"""

from datetime import timedelta

import structlog
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.engines.correlation_engine import (
    ENTITY_KEYS,
    WINDOW_SECONDS,
    correlate,
    entity_values,
)
from app.models.alert import Alert
from app.models.incident import (
    INCIDENT_ACTIVE_STATUSES,
    Incident,
    IncidentAlert,
)
from app.models.ioc import Ioc, IocEvidence
from app.services.risk_scorer import SEVERITY_MAP, score_incident

logger = structlog.get_logger()

SCENARIO_TITLES = {
    "brute_force_then_success": "Brute Force Followed by Successful Login",
    "success_auth_execution_external": "Credential Access With Execution and External Connection",
    "credential_access_privilege_escalation": "Credential Access and Privilege Escalation",
    "same_user_multiple_hosts": "Same User Accessing Multiple Hosts",
    "suspicious_process_plus_ioc": "Suspicious Process With Malicious IOC",
}


async def next_incident_number(db: AsyncSession) -> int:
    # ponytail: max+1 races under concurrent writers; fine for a single
    # ingestion worker. Move to a Postgres sequence if that ever changes.
    result = await db.execute(select(func.max(Incident.incident_number)))
    return (result.scalar() or 0) + 1


async def create_incident_from_alerts(
    db: AsyncSession, alerts: list[Alert], scenarios: list[str]
) -> Incident:
    scored = score_incident(alerts)
    severities = {a.severity for a in alerts if a.severity}
    severity = max(severities, key=lambda s: SEVERITY_MAP.get(s, 0)) if severities else "medium"
    scenario = scenarios[0] if scenarios else "correlated"
    entity = entity_values(alerts[0])[0] if alerts and entity_values(alerts[0]) else None
    title = SCENARIO_TITLES.get(scenario, scenario.replace("_", " ").title())
    if entity:
        title = f"{title} ({entity})"
    confidence = max((a.confidence or 0) for a in alerts) if alerts else 0.5

    incident = Incident(
        incident_number=await next_incident_number(db),
        title=title,
        description=(
            f"Correlated {len(alerts)} alerts matching "
            + ", ".join(SCENARIO_TITLES.get(s, s) for s in scenarios)
        ),
        severity=severity,
        risk_score=scored["risk_score"],
        risk_factors=scored["factors"],
        status="OPEN",
        source="correlation",
        confidence=confidence,
    )
    db.add(incident)
    await db.flush()
    for alert in alerts:
        db.add(IncidentAlert(
            incident_id=incident.id, alert_id=alert.id, relationship_type="CORRELATED"
        ))
    await db.flush()
    logger.info("incident_created", incident_id=str(incident.id), alerts=len(alerts))
    return incident


async def attach_alert(
    db: AsyncSession, incident: Incident, alert: Alert, relationship_type: str = "CORRELATED"
) -> bool:
    """Attach an alert to an incident unless it is already linked (dedupe)."""
    existing = await db.execute(
        select(IncidentAlert).where(IncidentAlert.alert_id == alert.id)
    )
    if existing.scalar_one_or_none():
        return False
    db.add(IncidentAlert(
        incident_id=incident.id, alert_id=alert.id, relationship_type=relationship_type
    ))
    await db.flush()
    await _recompute_risk(db, incident)
    return True


async def merge_incidents(db: AsyncSession, incidents: list[Incident]) -> Incident:
    """Merge multiple open incidents into the oldest one."""
    incidents = sorted(incidents, key=lambda i: (i.created_at, str(i.id)))
    keep = incidents[0]
    keep_alert_ids = {
        link.alert_id
        for link in (await db.execute(
            select(IncidentAlert).where(IncidentAlert.incident_id == keep.id)
        )).scalars()
    }
    for inc in incidents[1:]:
        links = (await db.execute(
            select(IncidentAlert).where(IncidentAlert.incident_id == inc.id)
        )).scalars().all()
        for link in links:
            if link.alert_id not in keep_alert_ids:
                link.incident_id = keep.id
                keep_alert_ids.add(link.alert_id)
            else:
                await db.delete(link)
        await db.delete(inc)
    await db.flush()
    await _recompute_risk(db, keep)
    logger.info("incidents_merged", kept=str(keep.id), count=len(incidents))
    return keep


async def _recompute_risk(db: AsyncSession, incident: Incident) -> None:
    alerts = (await db.execute(
        select(Alert)
        .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
        .where(IncidentAlert.incident_id == incident.id)
    )).scalars().all()
    ioc_reputation = await _evidence_ioc_reputation(db, incident)
    scored = score_incident(alerts, ioc_reputation=ioc_reputation)
    incident.risk_score = scored["risk_score"]
    incident.risk_factors = scored["factors"]
    severities = {a.severity for a in alerts if a.severity}
    if severities:
        incident.severity = max(severities, key=lambda s: SEVERITY_MAP.get(s, 0))
    await db.flush()


async def _evidence_ioc_reputation(db: AsyncSession, incident: Incident) -> int:
    """20 when any of the incident's alerts is tied to a confirmed-malicious IOC."""
    linked = await db.execute(
        select(func.count(IocEvidence.id))
        .join(Ioc, Ioc.id == IocEvidence.ioc_id)
        .join(IncidentAlert, IncidentAlert.alert_id == IocEvidence.alert_id)
        .where(
            IncidentAlert.incident_id == incident.id,
            Ioc.is_malicious.is_(True),
        )
    )
    return 20 if (linked.scalar() or 0) else 0


async def _load_links(db: AsyncSession, alert_ids: list) -> dict:
    if not alert_ids:
        return {}
    links = (await db.execute(
        select(IncidentAlert).where(IncidentAlert.alert_id.in_(alert_ids))
    )).scalars().all()
    by_alert: dict = {}
    for link in links:
        by_alert.setdefault(link.alert_id, []).append(link)
    return by_alert


async def _apply_group(db: AsyncSession, group: list[Alert], scenarios: list[str]) -> None:
    links_by_alert = await _load_links(db, [a.id for a in group])
    linked_incident_ids = {
        link.incident_id for links in links_by_alert.values() for link in links
    }
    if not linked_incident_ids:
        await create_incident_from_alerts(db, group, scenarios)
        return

    incidents = (await db.execute(
        select(Incident).where(Incident.id.in_(linked_incident_ids))
    )).scalars().all()
    active = [i for i in incidents if i.status in INCIDENT_ACTIVE_STATUSES]

    if not active:
        await create_incident_from_alerts(db, group, scenarios)
        return

    target = active[0] if len(active) == 1 else await merge_incidents(db, active)
    for alert in group:
        if alert.id not in links_by_alert:
            await attach_alert(db, target, alert)


async def correlate_alert(db: AsyncSession, alert: Alert) -> None:
    """Run correlation for a freshly persisted alert; create/merge incidents."""
    try:
        entities = entity_values(alert)
        if not entities:
            return
        cutoff = alert.created_at - timedelta(seconds=WINDOW_SECONDS)
        conds = [
            getattr(Alert, attr) == getattr(alert, attr)
            for attr in ENTITY_KEYS
            if getattr(alert, attr, None)
        ]
        result = await db.execute(
            select(Alert)
            .where(Alert.created_at >= cutoff, or_(*conds))
            .order_by(Alert.created_at.asc())
        )
        candidates = list(result.scalars().all())
        if not any(a.id == alert.id for a in candidates):
            candidates.append(alert)

        for group, scenarios in correlate(candidates, WINDOW_SECONDS):
            if any(a.id == alert.id for a in group):
                await _apply_group(db, group, scenarios)
                break
    except Exception as e:
        logger.warning("correlation_error", alert_id=str(alert.id), error=str(e))
