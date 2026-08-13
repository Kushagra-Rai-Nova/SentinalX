"""AI-assisted investigation orchestration (Phase 8).

Assembles evidence context for an incident / alert, asks the configured AI
provider for an analysis, and ALWAYS lands on a strict-schema result: if the
provider is unavailable or returns malformed output, a deterministic,
evidence-grounded analysis is generated locally (app/ai/generator.py).

Safety: this service is read-only. It never executes commands, never mutates
the database beyond writing its own analysis row, and never touches
infrastructure. All recommendations are data only.
"""

import uuid
from datetime import datetime

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.generator import (
    AI_SYSTEM_INSTRUCTION,
    OUTPUT_SCHEMA_INSTRUCTION,
    AiParseError,
    build_prompt,
    generate_deterministic_analysis,
    generate_hunt_suggestions,
    parse_ai_output,
)
from app.ai.providers import AIProvider, AIProviderError, build_provider
from app.models.ai_analysis import AiAnalysis
from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.hunt import HuntHistory
from app.models.incident import Incident, IncidentAlert
from app.models.ioc import Ioc, IocEvidence
from app.models.user import User
from app.schemas.ai import AiAnalysisResult
from app.services.mitre_service import incident_mitre_techniques, load_techniques

logger = structlog.get_logger()


def _json_safe(value):
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    return value


def _row_dict(row) -> dict:
    return {c.name: _json_safe(getattr(row, c.name)) for c in row.__table__.columns}


def _technique_name(technique_id: str) -> str:
    for t in load_techniques():
        if t["id"] == technique_id:
            return t["name"]
        for st in t.get("sub_techniques", []):
            if st["id"] == technique_id:
                return st["name"]
    return ""


def _evidence_refs(context: dict) -> list[dict]:
    refs: list[dict] = []
    seen: set = set()
    type_names = {"alerts": "alert", "events": "event", "iocs": "ioc"}
    for key, type_name in type_names.items():
        for item in context.get(key) or []:
            item_id = item.get("id")
            if item_id:
                ref = (type_name, str(item_id))
                if ref not in seen:
                    seen.add(ref)
                    refs.append({"type": type_name, "id": str(item_id)})
    incident = context.get("incident")
    if incident and incident.get("id"):
        refs.append({"type": "incident", "id": str(incident["id"])})
    return refs


class AIInvestigationService:
    def __init__(self, provider: AIProvider | None = None):
        self.provider = provider or build_provider()

    async def _generate(self, context: dict) -> tuple[AiAnalysisResult, bool]:
        """Ask the configured provider; ALWAYS return a valid, parsed result.

        Returns (result, fallback_used). Malformed output or provider failure
        falls back to the deterministic evidence-grounded generator.
        """
        if self.provider.deterministic:
            return generate_deterministic_analysis(context), True
        try:
            raw = await self.provider.complete(
                AI_SYSTEM_INSTRUCTION + OUTPUT_SCHEMA_INSTRUCTION,
                build_prompt(context),
            )
            return parse_ai_output(raw), False
        except (AIProviderError, AiParseError) as e:
            logger.warning(
                "ai_fallback_to_deterministic", provider=self.provider.name, reason=str(e)
            )
        except Exception as e:
            logger.warning(
                "ai_fallback_to_deterministic", provider=self.provider.name, reason=str(e)
            )
        return generate_deterministic_analysis(context), True

    @staticmethod
    def _store(
        db: AsyncSession,
        user: User,
        *,
        analysis_type: str,
        result: AiAnalysisResult,
        fallback: bool,
        provider_name: str,
        model: str,
        context: dict,
        incident_id=None,
        alert_id=None,
    ) -> AiAnalysis:
        row = AiAnalysis(
            analysis_type=analysis_type,
            incident_id=incident_id,
            alert_id=alert_id,
            provider=provider_name,
            model=model,
            confidence=result.confidence,
            result=result.model_dump(),
            evidence_refs=_evidence_refs(context),
            fallback=fallback,
            created_by=user.id,
        )
        db.add(row)
        return row

    async def _incident_context(self, db: AsyncSession, incident: Incident) -> dict:
        alerts = (
            await db.execute(
                select(Alert)
                .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
                .where(IncidentAlert.incident_id == incident.id)
                .order_by(Alert.created_at.asc())
            )
        ).scalars().all()
        event_ids = [a.event_id for a in alerts if a.event_id]
        events = []
        if event_ids:
            events = (
                await db.execute(
                    select(SecurityEvent).where(SecurityEvent.id.in_(event_ids))
                )
            ).scalars().all()
        iocs = (
            await db.execute(
                select(Ioc)
                .join(IocEvidence, IocEvidence.ioc_id == Ioc.id)
                .join(IncidentAlert, IncidentAlert.alert_id == IocEvidence.alert_id)
                .where(IncidentAlert.incident_id == incident.id)
            )
        ).scalars().all()
        mitre = await incident_mitre_techniques(db, incident.id)
        hosts = sorted(
            {a.hostname for a in alerts if a.hostname} | {e.hostname for e in events if e.hostname}
        )
        return {
            "incident": _row_dict(incident),
            "alerts": [_row_dict(a) for a in alerts],
            "events": [_row_dict(e) for e in events],
            "iocs": [_row_dict(i) for i in iocs],
            "mitre": mitre,
            "hosts": hosts,
        }

    async def investigate(self, db: AsyncSession, incident: Incident, user: User) -> AiAnalysis:
        context = await self._incident_context(db, incident)
        result, fallback = await self._generate(context)
        provider_name, model = (
            ("deterministic", "sentinelx-rules-v1") if fallback
            else (self.provider.name, self.provider.model)
        )
        return self._store(
            db, user,
            analysis_type="incident",
            result=result,
            fallback=fallback,
            provider_name=provider_name,
            model=model,
            context=context,
            incident_id=incident.id,
        )

    async def _alert_context(self, db: AsyncSession, alert: Alert) -> dict:
        event = None
        if alert.event_id:
            event = (
                await db.execute(select(SecurityEvent).where(SecurityEvent.id == alert.event_id))
            ).scalar_one_or_none()
        iocs = (
            await db.execute(
                select(Ioc)
                .join(IocEvidence, IocEvidence.ioc_id == Ioc.id)
                .where(IocEvidence.alert_id == alert.id)
            )
        ).scalars().all()
        mitre = []
        if alert.mitre_technique:
            mitre = [{
                "technique_id": alert.mitre_technique,
                "name": _technique_name(alert.mitre_technique),
            }]
        hosts = [alert.hostname] if alert.hostname else []
        return {
            "alerts": [_row_dict(alert)],
            "events": [_row_dict(event)] if event else [],
            "iocs": [_row_dict(i) for i in iocs],
            "mitre": mitre,
            "hosts": hosts,
        }

    async def explain_alert(self, db: AsyncSession, alert: Alert, user: User) -> AiAnalysis:
        context = await self._alert_context(db, alert)
        result, fallback = await self._generate(context)
        provider_name, model = (
            ("deterministic", "sentinelx-rules-v1") if fallback
            else (self.provider.name, self.provider.model)
        )
        return self._store(
            db, user,
            analysis_type="alert",
            result=result,
            fallback=fallback,
            provider_name=provider_name,
            model=model,
            context=context,
            alert_id=alert.id,
        )

    async def _suggestions_context(self, db: AsyncSession) -> dict:
        alerts = (
            await db.execute(select(Alert).order_by(Alert.created_at.desc()).limit(50))
        ).scalars().all()
        event_ids = [a.event_id for a in alerts if a.event_id]
        events = []
        if event_ids:
            events = (
                await db.execute(
                    select(SecurityEvent).where(SecurityEvent.id.in_(event_ids))
                )
            ).scalars().all()
        history = (
            await db.execute(select(HuntHistory).order_by(HuntHistory.created_at.desc()).limit(20))
        ).scalars().all()
        return {
            "alerts": [_row_dict(a) for a in alerts],
            "events": [_row_dict(e) for e in events],
            "hunt_history": [_row_dict(h) for h in history],
            "iocs": [],
            "mitre": [],
            "hosts": sorted(
                {a.hostname for a in alerts if a.hostname}
                | {e.hostname for e in events if e.hostname}
            ),
        }

    async def hunt_suggestions(self, db: AsyncSession, user: User) -> AiAnalysis:
        # ponytail: suggestions stay deterministic — queries are built from real
        # field values so they always parse. Routing through an LLM would need a
        # query-validator pass; add only if LLM-derived queries are requested.
        context = await self._suggestions_context(db)
        result = generate_hunt_suggestions(context)
        return self._store(
            db, user,
            analysis_type="hunt_suggestions",
            result=result,
            fallback=True,
            provider_name="deterministic",
            model="sentinelx-rules-v1",
            context=context,
        )
