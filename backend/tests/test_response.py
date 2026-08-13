"""Phase 9 tests: response action workflow — RBAC, approval/rejection,
simulation, audit trail, notification failure, ticket creation, duplicate and
unauthorized execution."""

import uuid
from datetime import datetime, timezone

import httpx
from app.api.deps import get_db
from app.main import create_app
from app.models.incident import Incident
from app.models.response import AuditLog, ResponseAction
from app.models.user import User
from app.response.providers import ResponseProviderError
from app.security.auth import create_access_token, hash_password
from sqlalchemy import select

now = datetime.now(timezone.utc)

ADVANCED_TYPE = "BLOCK_IP"
STANDARD_TYPE = "CREATE_TICKET"
NOTIFY_TYPE = "SEND_NOTIFICATION"


def _auth(user) -> dict:
    return {"Authorization": f"Bearer {create_access_token({'sub': str(user.id)})}"}


async def _seed_user(db, *, role, email=None) -> User:
    uid = str(uuid.uuid4())[:8]
    user = User(
        id=uuid.uuid4(),
        email=email or f"{role.lower()}-{uid}@sentinelx.io",
        username=f"{role.lower()}-{uid}",
        hashed_password=hash_password("pw"),
        full_name=f"{role} User",
        role=role,
        is_active=True,
        created_at=now,
        updated_at=now,
    )
    db.add(user)
    await db.flush()
    return user


async def _seed_incident(db, *, incident_number=1) -> Incident:
    incident = Incident(
        incident_number=incident_number, title="Test incident", severity="high",
        risk_score=70, status="OPEN",
    )
    db.add(incident)
    await db.flush()
    return incident


async def _request_action(client, incident_id, *, role_user, action_type=STANDARD_TYPE,
                          target="host1", simulation_mode=True):
    return await client.post(
        "/api/v1/response/actions",
        json={
            "incident_id": str(incident_id),
            "action_type": action_type,
            "target": target,
            "simulation_mode": simulation_mode,
        },
        headers=_auth(role_user),
    )


async def _audit_count(db) -> int:
    return len((await db.execute(select(AuditLog))).scalars().all())


# --- RBAC ---


class TestRBAC:
    async def test_create_requires_auth(self, test_client):
        resp = await test_client.post("/api/v1/response/actions", json={})
        assert resp.status_code == 401

    async def test_viewer_cannot_request(self, test_db, test_client, viewer_user):
        incident = await _seed_incident(test_db)
        resp = await _request_action(test_client, incident.id, role_user=viewer_user)
        assert resp.status_code == 403

    async def test_soc_l1_can_request_standard(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        incident = await _seed_incident(test_db)
        resp = await _request_action(test_client, incident.id, role_user=l1)
        assert resp.status_code == 201
        assert resp.json()["status"] == "REQUESTED"
        assert resp.json()["action_type"] == STANDARD_TYPE

    async def test_soc_l1_cannot_request_advanced(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        incident = await _seed_incident(test_db)
        resp = await _request_action(test_client, incident.id, role_user=l1,
                                     action_type=ADVANCED_TYPE)
        assert resp.status_code == 403

    async def test_soc_l2_can_request_advanced(self, test_db, test_client):
        l2 = await _seed_user(test_db, role="SOC_L2")
        incident = await _seed_incident(test_db)
        resp = await _request_action(test_client, incident.id, role_user=l2,
                                     action_type=ADVANCED_TYPE)
        assert resp.status_code == 201

    async def test_invalid_action_type(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        incident = await _seed_incident(test_db)
        resp = await _request_action(test_client, incident.id, role_user=l1,
                                     action_type="SHUTDOWN_NUCLEAR_PLANT")
        assert resp.status_code == 422

    async def test_incident_not_found(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        resp = await _request_action(test_client, uuid.uuid4(), role_user=l1)
        assert resp.status_code == 404

    async def test_approve_requires_manager(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        incident = await _seed_incident(test_db)
        action = await _request_action(test_client, incident.id, role_user=l1)
        resp = await test_client.post(
            f"/api/v1/response/actions/{action.json()['id']}/approve", headers=_auth(l1)
        )
        assert resp.status_code == 403

    async def test_execute_requires_l2(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        incident = await _seed_incident(test_db)
        action = await _request_action(test_client, incident.id, role_user=l1)
        resp = await test_client.post(
            f"/api/v1/response/actions/{action.json()['id']}/execute", headers=_auth(l1)
        )
        assert resp.status_code == 403


# --- Approval workflow ---


class TestWorkflow:
    async def test_full_approve_execute_flow(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        mgr = await _seed_user(test_db, role="SOC_MANAGER")
        l2 = await _seed_user(test_db, role="SOC_L2")
        incident = await _seed_incident(test_db)

        req = await _request_action(test_client, incident.id, role_user=l1)
        action_id = req.json()["id"]
        assert req.json()["simulation_mode"] is True

        appr = await test_client.post(
            f"/api/v1/response/actions/{action_id}/approve", headers=_auth(mgr)
        )
        assert appr.status_code == 200
        assert appr.json()["status"] == "APPROVED"
        assert appr.json()["approved_by"] == str(mgr.id)

        exec_resp = await test_client.post(
            f"/api/v1/response/actions/{action_id}/execute", headers=_auth(l2)
        )
        assert exec_resp.status_code == 200
        data = exec_resp.json()
        assert data["status"] == "EXECUTED"
        assert data["executed_at"] is not None
        assert data["result"]["simulated"] is True
        assert "ticket_number" in data["result"]

    async def test_reject_flow(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        mgr = await _seed_user(test_db, role="SOC_MANAGER")
        incident = await _seed_incident(test_db)
        req = await _request_action(test_client, incident.id, role_user=l1)
        action_id = req.json()["id"]

        resp = await test_client.post(
            f"/api/v1/response/actions/{action_id}/reject",
            json={"reason": "policy"},
            headers=_auth(mgr),
        )
        assert resp.status_code == 200
        assert resp.json()["status"] == "REJECTED"

    async def test_approve_already_approved_conflicts(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        mgr = await _seed_user(test_db, role="SOC_MANAGER")
        incident = await _seed_incident(test_db)
        action_id = (await _request_action(test_client, incident.id, role_user=l1)).json()["id"]
        await test_client.post(
            f"/api/v1/response/actions/{action_id}/approve", headers=_auth(mgr)
        )
        resp = await test_client.post(
            f"/api/v1/response/actions/{action_id}/approve", headers=_auth(mgr)
        )
        assert resp.status_code == 409

    async def test_reject_already_approved_conflicts(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        mgr = await _seed_user(test_db, role="SOC_MANAGER")
        incident = await _seed_incident(test_db)
        action_id = (await _request_action(test_client, incident.id, role_user=l1)).json()["id"]
        await test_client.post(
            f"/api/v1/response/actions/{action_id}/approve", headers=_auth(mgr)
        )
        resp = await test_client.post(
            f"/api/v1/response/actions/{action_id}/reject",
            json={"reason": "late"}, headers=_auth(mgr)
        )
        assert resp.status_code == 409

    async def test_duplicate_execution_conflicts(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        mgr = await _seed_user(test_db, role="SOC_MANAGER")
        l2 = await _seed_user(test_db, role="SOC_L2")
        incident = await _seed_incident(test_db)
        action_id = (await _request_action(test_client, incident.id, role_user=l1)).json()["id"]
        await test_client.post(
            f"/api/v1/response/actions/{action_id}/approve", headers=_auth(mgr)
        )
        first = await test_client.post(
            f"/api/v1/response/actions/{action_id}/execute", headers=_auth(l2)
        )
        assert first.status_code == 200
        second = await test_client.post(
            f"/api/v1/response/actions/{action_id}/execute", headers=_auth(l2)
        )
        assert second.status_code == 409

    async def test_execute_before_approval_conflicts(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        l2 = await _seed_user(test_db, role="SOC_L2")
        incident = await _seed_incident(test_db)
        action_id = (await _request_action(test_client, incident.id, role_user=l1)).json()["id"]
        resp = await test_client.post(
            f"/api/v1/response/actions/{action_id}/execute", headers=_auth(l2)
        )
        assert resp.status_code == 409

    async def test_execute_rejected_action_conflicts(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        mgr = await _seed_user(test_db, role="SOC_MANAGER")
        l2 = await _seed_user(test_db, role="SOC_L2")
        incident = await _seed_incident(test_db)
        action_id = (await _request_action(test_client, incident.id, role_user=l1)).json()["id"]
        await test_client.post(
            f"/api/v1/response/actions/{action_id}/reject",
            json={"reason": "nope"}, headers=_auth(mgr)
        )
        resp = await test_client.post(
            f"/api/v1/response/actions/{action_id}/execute", headers=_auth(l2)
        )
        assert resp.status_code == 409

    async def test_not_found(self, test_db, test_client):
        mgr = await _seed_user(test_db, role="SOC_MANAGER")
        resp = await test_client.post(
            f"/api/v1/response/actions/{uuid.uuid4()}/approve", headers=_auth(mgr)
        )
        assert resp.status_code == 404


# --- Simulation, notification, ticket ---


class TestExecutionModes:
    async def test_simulation_flag_false_still_describes_action(self, test_db, test_client):
        l2 = await _seed_user(test_db, role="SOC_L2")
        mgr = await _seed_user(test_db, role="SOC_MANAGER")
        executor = await _seed_user(test_db, role="SOC_L2")
        incident = await _seed_incident(test_db)
        req = await _request_action(
            test_client, incident.id, role_user=l2,
            action_type=ADVANCED_TYPE, target="10.0.0.9", simulation_mode=False,
        )
        assert req.status_code == 201
        assert req.json()["simulation_mode"] is False
        action_id = req.json()["id"]
        await test_client.post(f"/api/v1/response/actions/{action_id}/approve", headers=_auth(mgr))
        exec_resp = await test_client.post(
            f"/api/v1/response/actions/{action_id}/execute", headers=_auth(executor)
        )
        assert exec_resp.status_code == 200
        result = exec_resp.json()["result"]
        assert result["simulated"] is False
        assert "SIMULATED BLOCK_IP" in result["message"]

    async def test_notification_delivered_via_console(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        mgr = await _seed_user(test_db, role="SOC_MANAGER")
        l2 = await _seed_user(test_db, role="SOC_L2")
        incident = await _seed_incident(test_db)
        action_id = (await _request_action(
            test_client, incident.id, role_user=l1,
            action_type=NOTIFY_TYPE, target="analysts",
        )).json()["id"]
        await test_client.post(f"/api/v1/response/actions/{action_id}/approve", headers=_auth(mgr))
        exec_resp = await test_client.post(
            f"/api/v1/response/actions/{action_id}/execute", headers=_auth(l2)
        )
        assert exec_resp.status_code == 200
        assert exec_resp.json()["result"]["sent"] is True
        assert exec_resp.json()["result"]["channel"] == "console"

    async def test_notification_failure_marks_failed_and_audits(self, test_db, test_user):
        incident = await _seed_incident(test_db)
        action = ResponseAction(
            incident_id=incident.id, action_type=NOTIFY_TYPE, target="analysts",
            status="APPROVED", requested_by=test_user.id, simulation_mode=True,
        )
        test_db.add(action)
        await test_db.flush()

        class _BoomNotificationProvider:
            name = "boom"

            async def send(self, action):
                raise ResponseProviderError("channel down")

        from app.api.v1.responses import get_response_service
        from app.services.response_service import ResponseActionService

        app = create_app()

        async def override_get_db():
            yield test_db

        app.dependency_overrides[get_db] = override_get_db
        app.dependency_overrides[get_response_service] = lambda: ResponseActionService(
            notification_provider=_BoomNotificationProvider()
        )
        client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")
        try:
            resp = await client.post(
                f"/api/v1/response/actions/{action.id}/execute", headers=_auth(test_user)
            )
        finally:
            await client.aclose()
        assert resp.status_code == 502
        row = (
            await test_db.execute(select(ResponseAction).where(ResponseAction.id == action.id))
        ).scalar_one()
        assert row.status == "FAILED"
        assert "error" in row.result
        audit = (await test_db.execute(select(AuditLog))).scalars().all()
        assert any(a.action == "response.failed" and a.success is False for a in audit)


# --- Audit trail ---


class TestAudit:
    async def test_every_transition_is_audited(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        mgr = await _seed_user(test_db, role="SOC_MANAGER")
        l2 = await _seed_user(test_db, role="SOC_L2")
        incident = await _seed_incident(test_db)
        before = await _audit_count(test_db)
        action_id = (await _request_action(test_client, incident.id, role_user=l1)).json()["id"]
        await test_client.post(f"/api/v1/response/actions/{action_id}/approve", headers=_auth(mgr))
        await test_client.post(f"/api/v1/response/actions/{action_id}/execute", headers=_auth(l2))
        assert await _audit_count(test_db) == before + 3

    async def test_audit_endpoint_lists_entries(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        mgr = await _seed_user(test_db, role="SOC_MANAGER")
        l2 = await _seed_user(test_db, role="SOC_L2")
        incident = await _seed_incident(test_db)
        action_id = (await _request_action(test_client, incident.id, role_user=l1)).json()["id"]
        await test_client.post(f"/api/v1/response/actions/{action_id}/approve", headers=_auth(mgr))
        await test_client.post(f"/api/v1/response/actions/{action_id}/execute", headers=_auth(l2))

        resp = await test_client.get(
            f"/api/v1/response/audit?incident_id={incident.id}", headers=_auth(mgr)
        )
        assert resp.status_code == 200
        entries = resp.json()
        assert {e["action"] for e in entries} >= {
            "response.requested", "response.approved", "response.executed",
        }
        assert all(e["entity_type"] == "response_action" for e in entries)

    async def test_audit_requires_auth(self, test_client):
        resp = await test_client.get("/api/v1/response/audit")
        assert resp.status_code == 401

    async def test_list_actions_filters_by_incident(self, test_db, test_client):
        l1 = await _seed_user(test_db, role="SOC_L1")
        incident = await _seed_incident(test_db)
        await _request_action(test_client, incident.id, role_user=l1)
        resp = await test_client.get(
            f"/api/v1/response/actions?incident_id={incident.id}", headers=_auth(l1)
        )
        assert resp.status_code == 200
        assert resp.json()["total"] == 1
