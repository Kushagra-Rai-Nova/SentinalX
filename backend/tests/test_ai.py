"""Phase 8 tests: AI provider abstraction, deterministic fallback, strict
schema, evidence grounding, AI APIs and authorization."""

import json
import re
import uuid
from datetime import datetime, timezone

import httpx
import pytest
from app.ai.generator import (
    AiParseError,
    build_prompt,
    generate_deterministic_analysis,
    parse_ai_output,
)
from app.ai.providers import (
    AIProvider,
    AIProviderError,
    DeterministicFallbackProvider,
    OllamaCompatibleProvider,
    OpenAICompatibleProvider,
    build_provider,
)
from app.api.deps import get_db
from app.config import Settings
from app.main import create_app
from app.models.ai_analysis import AiAnalysis
from app.models.alert import Alert
from app.models.event import SecurityEvent
from app.models.hunt import HuntHistory
from app.models.incident import Incident, IncidentAlert
from app.models.ioc import Ioc, IocEvidence
from app.schemas.ai import AiAnalysisResult
from app.security.auth import create_access_token
from sqlalchemy import select

now = datetime.now(timezone.utc)

VALID_AI_OUTPUT = {
    "summary": "ok",
    "severity_assessment": "assessed",
    "timeline": [],
    "evidence": [{"type": "alert", "label": "ev", "classification": "OBSERVED", "description": ""}],
    "mitre_analysis": [],
    "possible_attack_path": [],
    "recommended_actions": [],
    "confidence": 0.8,
}


class _FakeProvider(AIProvider):
    deterministic = False
    name = "fake"
    model = "fake-model"

    def __init__(self, *, result="", error=None):
        self.result = result
        self.error = error

    async def complete(self, system, user):
        if self.error:
            raise self.error
        return self.result


def _auth(user) -> dict:
    return {"Authorization": f"Bearer {create_access_token({'sub': str(user.id)})}"}


def _settings(**kw) -> Settings:
    return Settings(
        DATABASE_URL="sqlite+aiosqlite://",
        JWT_SECRET="test-secret",
        REDIS_URL="redis://127.0.0.1:1/0",
        **kw,
    )


async def _seed_event(session, *, hostname="SRV-WEB-01", source_ip="10.10.10.20",
                      event_type="AUTHENTICATION", status="failure", process_name=None,
                      timestamp=None):
    event = SecurityEvent(
        timestamp=timestamp or now,
        event_type=event_type,
        source="Windows",
        hostname=hostname,
        source_ip=source_ip,
        username="jdoe",
        process_name=process_name,
        status=status,
        severity="medium",
        raw_event="{}",
        is_simulated=True,
    )
    session.add(event)
    await session.flush()
    return event


async def _seed_alert(session, event, *, title="Failed logon", rule_id="R-001",
                      severity="high", risk_score=70, mitre_technique="T1110"):
    alert = Alert(
        rule_id=rule_id,
        event_id=event.id,
        title=title,
        severity=severity,
        risk_score=risk_score,
        status="new",
        hostname=event.hostname,
        username=event.username,
        source_ip=event.source_ip,
        mitre_tactic="TA0006",
        mitre_technique=mitre_technique,
    )
    session.add(alert)
    await session.flush()
    return alert


async def _seed_incident(session, alerts, *, title="Incident", risk_score=70):
    incident = Incident(
        incident_number=1, title=title, severity="high",
        risk_score=risk_score, status="OPEN",
    )
    session.add(incident)
    await session.flush()
    for alert in alerts:
        session.add(IncidentAlert(
            incident_id=incident.id, alert_id=alert.id, relationship_type="CORRELATED"
        ))
    await session.flush()
    return incident


async def _seed_ioc(session, *, alert=None, value="evil.com", is_malicious=True):
    ioc = Ioc(type="DOMAIN", value=value, source="mock", is_malicious=is_malicious,
              severity="high")
    session.add(ioc)
    await session.flush()
    if alert:
        session.add(IocEvidence(ioc_id=ioc.id, alert_id=alert.id, source="mock"))
        await session.flush()
    return ioc


# --- Providers ---


class TestProviders:
    def test_build_provider_defaults_to_deterministic(self):
        provider = build_provider(_settings(AI_PROVIDER=""))
        assert isinstance(provider, DeterministicFallbackProvider)
        assert provider.deterministic is True
        assert provider.name == "deterministic"

    def test_build_provider_openai_without_key_builds_anyway(self):
        provider = build_provider(_settings(AI_PROVIDER="openai", AI_API_KEY="", AI_MODEL="m"))
        assert isinstance(provider, OpenAICompatibleProvider)

    @pytest.mark.asyncio
    async def test_deterministic_complete_raises(self):
        with pytest.raises(AIProviderError):
            await DeterministicFallbackProvider().complete("s", "u")

    @pytest.mark.asyncio
    async def test_openai_complete_without_key_raises(self):
        provider = OpenAICompatibleProvider("m", api_key="")
        with pytest.raises(AIProviderError):
            await provider.complete("s", "u")

    @pytest.mark.asyncio
    async def test_openai_complete_mock_success(self):
        def handler(request):
            return httpx.Response(200, json={
                "choices": [{"message": {"content": '{"summary": "hi"}'}}],
            })
        provider = OpenAICompatibleProvider(
            "m", api_key="k", client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
        )
        text = await provider.complete("s", "u")
        assert '{"summary": "hi"}' in text

    @pytest.mark.asyncio
    async def test_openai_complete_http_error_raises(self):
        def handler(request):
            return httpx.Response(500, json={})
        provider = OpenAICompatibleProvider(
            "m", api_key="k", client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
        )
        with pytest.raises(AIProviderError):
            await provider.complete("s", "u")

    @pytest.mark.asyncio
    async def test_ollama_complete_no_key_needed(self):
        def handler(request):
            assert "Authorization" in request.headers
            return httpx.Response(200, json={
                "choices": [{"message": {"content": "done"}}],
            })
        provider = OllamaCompatibleProvider(
            "m", client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
        )
        assert await provider.complete("s", "u") == "done"


# --- Output parsing / schema validation ---


class TestParsing:
    def test_parse_valid_json(self):
        result = parse_ai_output(json.dumps(VALID_AI_OUTPUT))
        assert isinstance(result, AiAnalysisResult)
        assert result.summary == "ok"

    def test_parse_json_code_block(self):
        raw = 'Here you go:\n```json\n' + json.dumps(VALID_AI_OUTPUT) + '\n```'
        assert parse_ai_output(raw).confidence == 0.8

    def test_parse_invalid_json_raises(self):
        with pytest.raises(AiParseError):
            parse_ai_output("this is not json")

    def test_parse_wrong_schema_raises(self):
        with pytest.raises(AiParseError):
            parse_ai_output(json.dumps({"summary": 123, "confidence": "high"}))

    def test_build_prompt_is_json(self):
        prompt = build_prompt({"alerts": []})
        assert '"alerts": []' in prompt
        assert json.loads(prompt.split("\n", 1)[1]) == {"alerts": []}


class TestDeterministic:
    def test_insufficient_evidence(self):
        result = generate_deterministic_analysis({})
        assert "insufficient" in result.summary.lower()
        assert result.confidence < 0.5

    async def test_missing_incident_fields(self):
        result = generate_deterministic_analysis({
            "incident": {}, "alerts": [], "events": [], "iocs": [], "mitre": []
        })
        assert "insufficient" in result.summary.lower()

    async def test_evidence_is_grounded(self, test_db):
        event = await _seed_event(test_db)
        alert = await _seed_alert(test_db, event)
        ioc = await _seed_ioc(test_db, alert=alert)
        incident = await _seed_incident(test_db, [alert])

        from app.services.ai_investigation import AIInvestigationService
        context = await AIInvestigationService()._incident_context(test_db, incident)
        result = generate_deterministic_analysis(context)

        real_ids = {str(event.id), str(alert.id), str(ioc.id)}
        for item in result.evidence:
            if item.id:
                assert item.id in real_ids, f"evidence id {item.id} not in context"
        assert result.confidence > 0.5
        assert any(m.technique == "T1110" for m in result.mitre_analysis)

    async def test_never_invents_entities(self, test_db):
        event = await _seed_event(
            test_db, hostname="SRV-UNIQUE-7", source_ip="10.9.9.9",
            event_type="AUTHENTICATION", status="failure",
        )
        alert = await _seed_alert(test_db, event)
        incident = await _seed_incident(test_db, [alert])

        from app.services.ai_investigation import AIInvestigationService
        context = await AIInvestigationService()._incident_context(test_db, incident)
        result = generate_deterministic_analysis(context)
        text = json.dumps(result.model_dump())
        ips = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text))
        assert ips <= {"10.9.9.9"}, f"unexpected invented IPs: {ips}"
        assert "SRV-UNIQUE-7" in text


# --- Service behavior ---


class TestService:
    async def test_investigate_deterministic_stores_row(self, test_db, test_user):
        event = await _seed_event(test_db)
        alert = await _seed_alert(test_db, event)
        incident = await _seed_incident(test_db, [alert])

        from app.services.ai_investigation import AIInvestigationService
        svc = AIInvestigationService()
        row = await svc.investigate(test_db, incident, test_user)
        assert row.fallback is True
        assert row.provider == "deterministic"
        assert row.analysis_type == "incident"
        assert row.incident_id == incident.id
        assert row.result["summary"]
        assert {"type": "alert", "id": str(alert.id)} in row.evidence_refs
        await test_db.flush()
        stored = (await test_db.execute(
            select(AiAnalysis).where(AiAnalysis.id == row.id)
        )).scalar_one()
        assert stored is not None

    async def test_provider_failure_falls_back(self, test_db, test_user):
        event = await _seed_event(test_db)
        alert = await _seed_alert(test_db, event)
        incident = await _seed_incident(test_db, [alert])

        from app.services.ai_investigation import AIInvestigationService
        svc = AIInvestigationService(provider=_FakeProvider(error=AIProviderError("down")))
        row = await svc.investigate(test_db, incident, test_user)
        assert row.fallback is True
        assert row.provider == "deterministic"

    async def test_malformed_output_falls_back(self, test_db, test_user):
        event = await _seed_event(test_db)
        alert = await _seed_alert(test_db, event)
        incident = await _seed_incident(test_db, [alert])

        from app.services.ai_investigation import AIInvestigationService
        svc = AIInvestigationService(provider=_FakeProvider(result="this is not json"))
        row = await svc.investigate(test_db, incident, test_user)
        assert row.fallback is True
        assert row.provider == "deterministic"

    async def test_valid_ai_output_used(self, test_db, test_user):
        event = await _seed_event(test_db)
        alert = await _seed_alert(test_db, event)
        incident = await _seed_incident(test_db, [alert])

        from app.services.ai_investigation import AIInvestigationService
        svc = AIInvestigationService(
            provider=_FakeProvider(result=json.dumps(VALID_AI_OUTPUT))
        )
        row = await svc.investigate(test_db, incident, test_user)
        assert row.fallback is False
        assert row.provider == "fake"
        assert row.model == "fake-model"
        assert row.result["summary"] == "ok"

    async def test_explain_alert_context(self, test_db, test_user):
        event = await _seed_event(test_db)
        alert = await _seed_alert(test_db, event)
        await _seed_ioc(test_db, alert=alert)

        from app.services.ai_investigation import AIInvestigationService
        svc = AIInvestigationService()
        row = await svc.explain_alert(test_db, alert, test_user)
        assert row.analysis_type == "alert"
        assert row.alert_id == alert.id
        assert row.result["evidence"]
        assert any(i["type"] == "ioc" for i in row.evidence_refs)

    async def test_hunt_suggestions_service(self, test_db, test_user):
        event = await _seed_event(test_db, event_type="PROCESS_CREATION",
                                  process_name="powershell.exe")
        await _seed_alert(test_db, event, title="PS exec")
        test_db.add(HuntHistory(query='process_name contains "powershell"',
                                result_count=4, executed_by=test_user.id))
        await test_db.flush()

        from app.services.ai_investigation import AIInvestigationService
        row = await AIInvestigationService().hunt_suggestions(test_db, test_user)
        assert row.analysis_type == "hunt_suggestions"
        actions = [a["action"] for a in row.result["recommended_actions"]]
        assert any("PROCESS_CREATION" in a for a in actions)


# --- API ---


async def _api_client(db, *, provider=None):
    from app.api.v1.ai import get_ai_service
    from app.services.ai_investigation import AIInvestigationService

    async def override_get_db():
        yield db

    app = create_app()
    app.dependency_overrides[get_db] = override_get_db

    if provider is not None:
        app.dependency_overrides[get_ai_service] = lambda: AIInvestigationService(provider=provider)
    transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(transport=transport, base_url="http://test")


class TestAPI:
    async def test_investigate_requires_auth(self, test_client):
        resp = await test_client.post(f"/api/v1/ai/investigate/{uuid.uuid4()}")
        assert resp.status_code == 401

    async def test_investigate_forbidden_viewer(self, test_client, viewer_user):
        resp = await test_client.post(
            f"/api/v1/ai/investigate/{uuid.uuid4()}", headers=_auth(viewer_user)
        )
        assert resp.status_code == 403

    async def test_investigate_not_found(self, test_db, test_user, test_client):
        resp = await test_client.post(
            f"/api/v1/ai/investigate/{uuid.uuid4()}", headers=_auth(test_user)
        )
        assert resp.status_code == 404

    async def test_investigate_success(self, test_db, test_user, test_client):
        event = await _seed_event(test_db)
        alert = await _seed_alert(test_db, event)
        incident = await _seed_incident(test_db, [alert])
        await _seed_ioc(test_db, alert=alert)

        resp = await test_client.post(
            f"/api/v1/ai/investigate/{incident.id}", headers=_auth(test_user)
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["provider"] == "deterministic"
        assert data["incident_id"] == str(incident.id)
        assert data["result"]["summary"]
        assert data["evidence_refs"]
        assert data["fallback"] is True

    async def test_explain_alert_success(self, test_db, test_user, test_client):
        event = await _seed_event(test_db)
        alert = await _seed_alert(test_db, event)
        resp = await test_client.post(
            f"/api/v1/ai/explain-alert/{alert.id}", headers=_auth(test_user)
        )
        assert resp.status_code == 200
        assert resp.json()["alert_id"] == str(alert.id)

    async def test_explain_alert_not_found(self, test_db, test_user, test_client):
        resp = await test_client.post(
            f"/api/v1/ai/explain-alert/{uuid.uuid4()}", headers=_auth(test_user)
        )
        assert resp.status_code == 404

    async def test_hunt_suggestions_api(self, test_db, test_user, test_client):
        event = await _seed_event(test_db, event_type="AUTHENTICATION", status="failure")
        await _seed_alert(test_db, event)
        test_db.add(HuntHistory(query='event_type = "AUTHENTICATION"', result_count=3,
                                executed_by=test_user.id))
        await test_db.flush()
        resp = await test_client.post("/api/v1/ai/hunt-suggestions", headers=_auth(test_user))
        assert resp.status_code == 200
        actions = [a["action"] for a in resp.json()["result"]["recommended_actions"]]
        assert any('event_type = "AUTHENTICATION"' in a for a in actions)

    async def test_investigate_malformed_provider_falls_back(self, test_db, test_user):
        event = await _seed_event(test_db)
        alert = await _seed_alert(test_db, event)
        incident = await _seed_incident(test_db, [alert])
        client = await _api_client(test_db, provider=_FakeProvider(result="garbage"))
        try:
            resp = await client.post(
                f"/api/v1/ai/investigate/{incident.id}", headers=_auth(test_user)
            )
        finally:
            await client.aclose()
        assert resp.status_code == 200
        assert resp.json()["fallback"] is True
        assert resp.json()["provider"] == "deterministic"
