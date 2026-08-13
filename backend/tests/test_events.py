"""Phase 2 tests for event ingestion pipeline."""


import pytest
from app.security.auth import create_access_token
from httpx import AsyncClient


@pytest.mark.asyncio
async def test_event_creation(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.post(
        "/api/v1/events/",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "event_type": "AUTHENTICATION",
            "source": "Windows",
            "hostname": "SRV-TEST",
            "username": "jdoe",
            "action": "logon",
            "status": "success",
            "severity": "info",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["event_type"] == "AUTHENTICATION"
    assert data["hostname"] == "SRV-TEST"
    assert data["username"] == "jdoe"
    assert "id" in data


@pytest.mark.asyncio
async def test_bulk_ingestion(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    events = [
        {
            "event_type": "AUTHENTICATION",
            "source": "Windows",
            "hostname": f"SRV-{i}",
            "username": f"user{i}",
            "action": "logon",
            "status": "success",
            "severity": "info",
        }
        for i in range(10)
    ]
    resp = await test_client.post(
        "/api/v1/events/bulk",
        headers={"Authorization": f"Bearer {token}"},
        json=events,
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["ingested"] == 10


@pytest.mark.asyncio
async def test_event_validation_missing_type(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.post(
        "/api/v1/events/",
        headers={"Authorization": f"Bearer {token}"},
        json={"source": "Windows"},
    )
    assert resp.status_code == 422





@pytest.mark.asyncio
async def test_events_list(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    await test_client.post(
        "/api/v1/events/",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "event_type": "AUTHENTICATION",
            "source": "Windows",
            "hostname": "SRV-LIST",
            "username": "listuser",
            "action": "logon",
            "status": "success",
            "severity": "info",
        },
    )
    resp = await test_client.get(
        "/api/v1/events/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data
    assert "total" in data


@pytest.mark.asyncio
async def test_events_pagination(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    events = [
        {
            "event_type": "AUTHENTICATION",
            "source": "Windows",
            "hostname": f"SRV-PAGE-{i}",
            "username": f"user{i}",
            "action": "logon",
            "status": "success",
            "severity": "info",
        }
        for i in range(25)
    ]
    await test_client.post(
        "/api/v1/events/bulk",
        headers={"Authorization": f"Bearer {token}"},
        json=events,
    )
    resp = await test_client.get(
        "/api/v1/events/?page=1&size=10",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["items"]) <= 10
    assert data["page"] == 1
    assert data["size"] == 10


@pytest.mark.asyncio
async def test_normalization(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.post(
        "/api/v1/events/",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "event_type": "AUTHENTICATION",
            "source": "Windows",
            "hostname": "SRV-NORM",
            "username": "normalized_user",
            "source_ip": "10.0.0.50",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["event_type"] == "AUTHENTICATION"
    assert data["hostname"] == "SRV-NORM"
    assert data["username"] == "normalized_user"
    assert data["source_ip"] == "10.0.0.50"


@pytest.mark.asyncio
async def test_simulated_event_flag(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.post(
        "/api/v1/events/",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "event_type": "AUTHENTICATION",
            "source": "Windows",
            "hostname": "SRV-SIM",
            "is_simulated": True,
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["is_simulated"] is True


@pytest.mark.asyncio
async def test_events_authorization(test_client: AsyncClient):
    resp = await test_client.post("/api/v1/events/", json={"event_type": "AUTHENTICATION", "source": "Windows"})
    assert resp.status_code in (401, 403)


@pytest.mark.asyncio
async def test_get_single_event(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    create_resp = await test_client.post(
        "/api/v1/events/",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "event_type": "DNS_QUERY",
            "source": "DNS",
            "hostname": "SRV-GET",
            "domain": "example.com",
        },
    )
    event_id = create_resp.json()["id"]
    resp = await test_client.get(
        f"/api/v1/events/{event_id}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["id"] == event_id
    assert data["event_type"] == "DNS_QUERY"


@pytest.mark.asyncio
async def test_malformed_event(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.post(
        "/api/v1/events/",
        headers={"Authorization": f"Bearer {token}"},
        json={"bad": "data"},
    )
    assert resp.status_code == 422


@pytest.mark.asyncio
async def test_simulator_scenarios():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent.parent.parent))
    from simulator.scenarios import get_scenario
    events = get_scenario("normal", 10)
    assert len(events) == 10
    for e in events:
        assert "source" in e
        assert "simulated" in e
        assert e["simulated"] is True

    bf = get_scenario("brute-force", 10)
    assert len(bf) >= 10
    bf_events = [e for e in bf if e.get("EventID") == 4625]
    assert len(bf_events) > 0
