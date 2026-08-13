"""Phase 5 tests: IOC extraction, threat intelligence, enrichment, IOC APIs."""

import uuid
from datetime import datetime, timezone

import pytest
from app.engines.ioc_extractor import (
    extract_event_iocs,
    extract_iocs_from_text,
    is_private_ip,
)
from app.models.detection import DetectionRule
from app.models.ioc import Ioc
from app.security.auth import create_access_token
from httpx import AsyncClient
from sqlalchemy import func, select

now = datetime.now(timezone.utc)


def _auth(user) -> dict:
    return {"Authorization": f"Bearer {create_access_token({'sub': str(user.id)})}"}


def types_of(candidates):
    return {(c.type, c.value) for c in candidates}


def get_typed(candidates, ioc_type):
    return [c.value for c in candidates if c.type == ioc_type]


# --- IOC Extraction (pure) ---

class TestExtraction:
    def test_extract_ip(self):
        cands = extract_iocs_from_text("connection from 8.8.8.8 to 10.0.0.5")
        assert ("IP", "8.8.8.8") in types_of(cands)
        assert ("IP", "10.0.0.5") in types_of(cands)

    def test_extract_domain(self):
        cands = extract_iocs_from_text("resolved evil.com and sentinelx.local")
        assert ("DOMAIN", "evil.com") in types_of(cands)
        assert ("DOMAIN", "sentinelx.local") in types_of(cands)

    def test_extract_url(self):
        cands = extract_iocs_from_text("downloaded http://evil.com/payload.ps1' now")
        assert ("URL", "http://evil.com/payload.ps1") in types_of(cands)
        assert ("DOMAIN", "evil.com") in types_of(cands)

    def test_extract_hashes(self):
        text = (
            "md5=d41d8cd98f00b204e9800998ecf8427e "
            "sha1=a9993e364706816aba3e25717850c26c9cd0d89d "
            "sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        cands = extract_iocs_from_text(text)
        assert ("HASH_MD5", "d41d8cd98f00b204e9800998ecf8427e") in types_of(cands)
        assert ("HASH_SHA1", "a9993e364706816aba3e25717850c26c9cd0d89d") in types_of(cands)
        assert (
            "HASH_SHA256",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ) in types_of(cands)

    def test_extract_email(self):
        cands = extract_iocs_from_text("contact attacker@evil.com please")
        assert ("EMAIL", "attacker@evil.com") in types_of(cands)

    def test_extract_file(self):
        cands = extract_iocs_from_text("ran C:\\Windows\\Temp\\payload.dll via /tmp/evil.sh")
        assert ("FILE", "payload.dll") in types_of(cands)
        assert ("FILE", "evil.sh") in types_of(cands)

    def test_extract_event_structured_fields(self):
        from types import SimpleNamespace

        event = SimpleNamespace(
            url="http://evil.com/beacon",
            domain="evil.com",
            source_ip="45.33.32.156",
            destination_ip=None,
            file_hash="d41d8cd98f00b204e9800998ecf8427e",
            process_name="powershell.exe",
            parent_process=None,
            process_command_line=None,
            raw_event='{"Computer": "SRV-WEB01", "Cmd": "run http://evil.com/a.ps1"}',
        )
        cands = extract_event_iocs(event)
        assert ("IP", "45.33.32.156") in types_of(cands)
        assert ("URL", "http://evil.com/beacon") in types_of(cands)
        assert ("DOMAIN", "evil.com") in types_of(cands)
        assert ("HASH_MD5", "d41d8cd98f00b204e9800998ecf8427e") in types_of(cands)
        assert ("URL", "http://evil.com/a.ps1") in types_of(cands)


class TestPrivateIpHandling:
    def test_is_private_ip(self):
        for ip in ("10.0.0.1", "192.168.1.1", "172.16.5.5", "127.0.0.1", "169.254.0.1"):
            assert is_private_ip(ip), ip
        for ip in ("8.8.8.8", "45.33.32.156", "185.220.101.42"):
            assert not is_private_ip(ip), ip

    def test_private_ip_extracted_but_never_malicious(self):
        from app.services.threat_intel import LocalThreatIntelProvider

        provider = LocalThreatIntelProvider()
        result = await_ok(provider.enrich("IP", "10.0.0.5"))
        assert result is not None
        assert result.is_malicious is False

    def test_local_no_opinion_on_public_ip(self):
        from app.services.threat_intel import LocalThreatIntelProvider

        provider = LocalThreatIntelProvider()
        result = await_ok(provider.enrich("IP", "8.8.8.8"))
        assert result is None


# --- ThreatIntelService ---

def await_ok(awaitable):
    import asyncio

    return asyncio.run(awaitable)


class TestThreatIntelService:
    def test_local_enrichment_benign_for_private_ip(self):
        from app.services.cache import EnrichmentCache
        from app.services.threat_intel import ThreatIntelService

        service = ThreatIntelService(cache=EnrichmentCache())
        result = await_ok(service.enrich("IP", "10.1.2.3"))
        assert result is not None
        assert result.is_malicious is False
        assert result.source == "local"

    def test_mock_marks_known_malicious(self):
        from app.services.cache import EnrichmentCache
        from app.services.threat_intel import ThreatIntelService

        service = ThreatIntelService(cache=EnrichmentCache())
        result = await_ok(service.enrich("DOMAIN", "evil.com"))
        assert result is not None
        assert result.is_malicious is True
        assert result.confidence == 0.9
        assert result.severity == "high"
        assert result.source == "mock"

    def test_provider_failure_continues_to_next(self):
        from app.services.cache import EnrichmentCache
        from app.services.threat_intel import (
            ThreatIntelProvider,
            ThreatIntelResult,
            ThreatIntelService,
        )

        class FailingProvider(ThreatIntelProvider):
            name = "failing"

            async def enrich(self, ioc_type, value):
                raise RuntimeError("provider down")

        class BenignProvider(ThreatIntelProvider):
            name = "benign"

            async def enrich(self, ioc_type, value):
                return ThreatIntelResult(source=self.name, is_malicious=False, confidence=0.8)

        service = ThreatIntelService(
            providers=[FailingProvider(), BenignProvider()], cache=EnrichmentCache()
        )
        result = await_ok(service.enrich("IP", "8.8.8.8"))
        assert result is not None
        assert result.is_malicious is False
        assert result.source == "benign"

    def test_all_providers_fail_returns_none(self):
        from app.services.cache import EnrichmentCache
        from app.services.threat_intel import (
            ThreatIntelProvider,
            ThreatIntelService,
        )

        class FailingProvider(ThreatIntelProvider):
            name = "failing"

            async def enrich(self, ioc_type, value):
                raise RuntimeError("provider down")

        service = ThreatIntelService(
            providers=[FailingProvider()], cache=EnrichmentCache()
        )
        assert await_ok(service.enrich("IP", "8.8.8.8")) is None

    def test_cache_prevents_repeat_provider_calls(self):
        from app.services.cache import EnrichmentCache
        from app.services.threat_intel import (
            ThreatIntelProvider,
            ThreatIntelResult,
            ThreatIntelService,
        )

        class CountingProvider(ThreatIntelProvider):
            name = "counting"
            calls = 0

            async def enrich(self, ioc_type, value):
                CountingProvider.calls += 1
                return ThreatIntelResult(source=self.name, is_malicious=False, confidence=0.5)

        cache = EnrichmentCache()
        service = ThreatIntelService(providers=[CountingProvider()], cache=cache)
        first = await_ok(service.enrich("IP", "8.8.8.8"))
        second = await_ok(service.enrich("IP", "8.8.8.8"))
        assert first == second
        assert CountingProvider.calls == 1


# --- IOC storage & enrichment service ---

@pytest.mark.asyncio
async def test_upsert_duplicate_iocs_single_row(test_db):
    from app.services.enrichment_service import upsert_ioc

    ioc1 = await upsert_ioc(test_db, "IP", "8.8.8.8")
    ioc2 = await upsert_ioc(test_db, "IP", "8.8.8.8")
    assert ioc1.id == ioc2.id
    count = (await test_db.execute(select(func.count()).select_from(Ioc))).scalar()
    assert count == 1


@pytest.mark.asyncio
async def test_enrich_ioc_applies_verdict(test_db):
    from app.services.enrichment_service import enrich_ioc, upsert_ioc

    ioc = await upsert_ioc(test_db, "DOMAIN", "evil.com")
    assert ioc.is_malicious is False
    result = await enrich_ioc(test_db, ioc)
    assert result is not None
    assert ioc.is_malicious is True
    assert ioc.confidence == 0.9
    assert ioc.severity == "high"
    assert ioc.source == "mock"
    assert "mock-feed" in (ioc.tags or [])


# --- IOC APIs ---

@pytest.mark.asyncio
async def test_ioc_list_api(test_client: AsyncClient, test_user):
    await test_client.post("/api/v1/iocs/", json={
        "type": "IP", "value": "8.8.8.8", "severity": "low",
    }, headers=_auth(test_user))
    resp = await test_client.get("/api/v1/iocs/", headers=_auth(test_user))
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 1
    assert body["items"][0]["type"] == "IP"
    assert body["items"][0]["value"] == "8.8.8.8"


@pytest.mark.asyncio
async def test_ioc_create_and_duplicate_dedupes(test_client: AsyncClient, test_user):
    r1 = await test_client.post("/api/v1/iocs/", json={
        "type": "DOMAIN", "value": "evil.com",
    }, headers=_auth(test_user))
    assert r1.status_code == 201
    r2 = await test_client.post("/api/v1/iocs/", json={
        "type": "DOMAIN", "value": "evil.com",
    }, headers=_auth(test_user))
    assert r2.status_code == 201
    assert r1.json()["id"] == r2.json()["id"]
    resp = await test_client.get("/api/v1/iocs/", headers=_auth(test_user))
    assert resp.json()["total"] == 1


@pytest.mark.asyncio
async def test_ioc_create_invalid_type_422(test_client: AsyncClient, test_user):
    resp = await test_client.post("/api/v1/iocs/", json={
        "type": "NOPE", "value": "x",
    }, headers=_auth(test_user))
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_ioc_get_not_found(test_client: AsyncClient, test_user):
    resp = await test_client.get(f"/api/v1/iocs/{uuid.uuid4()}", headers=_auth(test_user))
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_ioc_enrich_api_marks_malicious(test_client: AsyncClient, test_user):
    resp = await test_client.post("/api/v1/iocs/enrich", json={
        "type": "DOMAIN", "value": "evil.com",
    }, headers=_auth(test_user))
    assert resp.status_code == 200
    body = resp.json()
    assert body["is_malicious"] is True
    assert body["source"] == "mock"
    assert body["severity"] == "high"
    assert body["malware_family"] == "mockware"


@pytest.mark.asyncio
async def test_ioc_enrich_private_ip_not_malicious(test_client: AsyncClient, test_user):
    resp = await test_client.post("/api/v1/iocs/enrich", json={
        "type": "IP", "value": "10.0.0.5",
    }, headers=_auth(test_user))
    assert resp.status_code == 200
    body = resp.json()
    assert body["is_malicious"] is False
    assert body["source"] == "local"


@pytest.mark.asyncio
async def test_iocs_auth_required(test_client: AsyncClient):
    assert (await test_client.get("/api/v1/iocs/")).status_code == 401
    assert (await test_client.post("/api/v1/iocs/", json={
        "type": "IP", "value": "8.8.8.8",
    })).status_code == 401


@pytest.mark.asyncio
async def test_iocs_viewer_forbidden(test_client: AsyncClient, viewer_user):
    resp = await test_client.get("/api/v1/iocs/", headers=_auth(viewer_user))
    assert resp.status_code == 403


# --- Integration: event ingestion -> IOC extraction -> enrichment -> risk update ---

RISK_RULES = [
    {
        "rule_id": "SX-AUTH-001",
        "yaml": """id: SX-AUTH-001
title: Brute Force Detection
status: stable
severity: medium
logsource:
  category: authentication
detection:
  selection:
    event_type: AUTHENTICATION
    action: logon
    status: failure
  condition: selection
mitre:
  tactic: TA0006
  technique: T1110
""",
    },
    {
        "rule_id": "SX-AUTH-003",
        "yaml": """id: SX-AUTH-003
title: Successful Login After Repeated Failures
status: stable
severity: high
logsource:
  category: authentication
detection:
  selection:
    event_type: AUTHENTICATION
    action: logon
    status: success
  condition: selection
mitre:
  tactic: TA0006
  technique: T1110
""",
    },
]


@pytest.mark.asyncio
async def test_malicious_ioc_updates_alert_and_incident_risk(
    test_client: AsyncClient, test_user, test_db
):
    for r in RISK_RULES:
        test_db.add(DetectionRule(
            rule_id=r["rule_id"], name=r["rule_id"], severity="medium",
            status="stable", yaml_content=r["yaml"], enabled=True,
        ))
    await test_db.flush()

    ip = "45.33.32.156"  # KNOWN_MALICIOUS_IPS in mock provider
    ts = now.isoformat()
    events = []
    for _ in range(5):
        events.append({
            "source": "Windows", "EventID": 4625, "Timestamp": ts,
            "Computer": "SRV-DC01", "TargetUserName": "jdoe",
            "TargetDomainName": "sentinelx.local", "IpAddress": ip, "simulated": True,
        })
    events.append({
        "source": "Windows", "EventID": 4624, "Timestamp": ts,
        "Computer": "SRV-DC01", "TargetUserName": "jdoe",
        "TargetDomainName": "sentinelx.local", "IpAddress": ip, "simulated": True,
    })

    resp = await test_client.post("/api/v1/events/bulk", json=events, headers=_auth(test_user))
    assert resp.status_code == 201
    assert resp.json()["ingested"] == 6

    incidents = (
        await test_client.get("/api/v1/incidents/", headers=_auth(test_user))
    ).json()["items"]
    assert len(incidents) == 1
    inc = incidents[0]
    assert inc["risk_factors"]["ioc_reputation"] == 20, inc

    # alert risk was bumped by the malicious IOC (+10)
    alerts = (
        await test_client.get("/api/v1/alerts/?size=50", headers=_auth(test_user))
    ).json()["items"]
    assert len(alerts) == 6
    assert all(a["risk_score"] >= 60 for a in alerts)

    # the IOC was stored, enriched as malicious, and evidence links it to the incident
    ioc_resp = (
        await test_client.get("/api/v1/iocs/?q=45.33.32.156", headers=_auth(test_user))
    ).json()
    assert ioc_resp["total"] == 1
    ioc_id = ioc_resp["items"][0]["id"]
    detail = (await test_client.get(f"/api/v1/iocs/{ioc_id}", headers=_auth(test_user))).json()
    assert detail["is_malicious"] is True
    assert detail["source"] == "mock"
    assert len(detail["related_incidents"]) == 1
    assert len(detail["related_alerts"]) == 6
    assert detail["related_hosts"] == ["SRV-DC01"]
    assert any(e["kind"] == "evidence" for e in detail["timeline"])


@pytest.mark.asyncio
async def test_event_with_private_ip_creates_benign_ioc(
    test_client: AsyncClient, test_user
):
    resp = await test_client.post("/api/v1/events/", json={
        "source": "Firewall",
        "Timestamp": now.isoformat(),
        "hostname": "WS-USER-001",
        "source_ip": "10.0.0.5",
        "destination_ip": "10.0.0.6",
        "action": "allow",
        "status": "allowed",
        "severity": "info",
        "simulated": True,
    }, headers=_auth(test_user))
    assert resp.status_code == 201

    ioc_resp = (await test_client.get("/api/v1/iocs/?type=IP", headers=_auth(test_user))).json()
    ips = {item["value"]: item for item in ioc_resp["items"]}
    assert "10.0.0.5" in ips
    assert ips["10.0.0.5"]["is_malicious"] is False
