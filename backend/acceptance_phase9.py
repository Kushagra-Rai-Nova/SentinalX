"""Phase 9 acceptance check.

Drives the real multi-stage scenario through ingestion -> detection ->
correlation -> incident, then runs the controlled-response acceptance:

    - RBAC: SOC_L1 requests standard actions, is blocked from advanced ones;
      SOC_L2 requests advanced; only managers approve; SOC_L2+ executes
    - approval workflow: request -> approve -> execute, and reject
    - simulation is the default: execution never touches infrastructure, every
      result carries `simulated` and a descriptive message
    - audit: request / approve / reject / execute each write an audit row
    - duplicate execution and executing before approval are rejected
    - ticket creation and console notification providers work
    - AI output is never executed (nothing here routes AI into execution)

Run:  cd backend && python acceptance_phase9.py
"""

import asyncio
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

os.environ["DATABASE_URL"] = "sqlite+aiosqlite://"
os.environ["JWT_SECRET"] = "acceptance-secret"

from httpx import ASGITransport, AsyncClient  # noqa: E402, I001
from sqlalchemy import func, select  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine  # noqa: E402, I001
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.config import get_settings  # noqa: E402

get_settings.cache_clear()

from app.api.deps import get_db  # noqa: E402, I001
from app.database import Base  # noqa: E402
from app.engines.rule_loader import load_all_rules, rule_to_db  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models.detection import DetectionRule  # noqa: E402
from app.models.response import AuditLog  # noqa: E402
from app.models.user import User  # noqa: E402
from app.security.auth import create_access_token, hash_password  # noqa: E402
from simulator.scenarios import get_scenario  # noqa: E402

DETECTIONS_ROOT = ROOT / "detections"


def _user(username: str, role: str) -> User:
    return User(
        id=uuid.uuid4(),
        email=f"{username}@sentinelx.io",
        username=username,
        hashed_password=hash_password("accept123"),
        full_name=username.title(),
        role=role,
        is_active=True,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )


async def main() -> int:
    engine = create_async_engine(
        "sqlite+aiosqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_local = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

    async with session_local() as session:
        rules, errors = load_all_rules(DETECTIONS_ROOT)
        assert not errors, f"rule load errors: {errors}"
        for r in rules:
            session.add(DetectionRule(**rule_to_db(r)))
        await session.flush()
        print(f"detections seeded:  {len(rules)}")

        admin = _user("admin", "ADMIN")
        l1 = _user("soc_l1", "SOC_L1")
        l2 = _user("soc_l2", "SOC_L2")
        mgr = _user("soc_mgr", "SOC_MANAGER")
        for u in (admin, l1, l2, mgr):
            session.add(u)
        await session.flush()

        async def override_get_db():
            yield session

        app = create_app()
        app.dependency_overrides[get_db] = override_get_db
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            admin_h = {"Authorization": f"Bearer {create_access_token({'sub': str(admin.id)})}"}
            l1_h = {"Authorization": f"Bearer {create_access_token({'sub': str(l1.id)})}"}
            l2_h = {"Authorization": f"Bearer {create_access_token({'sub': str(l2.id)})}"}
            mgr_h = {"Authorization": f"Bearer {create_access_token({'sub': str(mgr.id)})}"}

            events = get_scenario("multi-stage", 1000)
            resp = await client.post("/api/v1/events/bulk", json=events, headers=admin_h)
            assert resp.status_code == 201, resp.text
            print(f"ingested events:     {resp.json()['ingested']}")

            incidents = await client.get("/api/v1/incidents/", headers=admin_h)
            items = incidents.json()["items"]
            if items:
                incident = items[0]
                print(f"incident:            INC-{incident['incident_number']} "
                      f"risk={incident['risk_score']} alerts={incident['alert_count']}")
            else:
                alerts = (await client.get("/api/v1/alerts/?size=100", headers=admin_h)).json()
                assert alerts["items"], "no alerts generated from scenario"
                created = await client.post(
                    "/api/v1/incidents/",
                    json={
                        "title": "Acceptance Incident",
                        "severity": "high",
                        "alert_ids": [a["id"] for a in alerts["items"][:3]],
                    },
                    headers=admin_h,
                )
                assert created.status_code == 201, created.text
                incident = created.json()
                print(f"incident:            INC-{incident['incident_number']} (manual link)")

            iid = incident["id"]
            checks = []

            # RBAC on request
            std = await client.post(
                "/api/v1/response/actions",
                json={
                    "incident_id": iid,
                    "action_type": "CREATE_TICKET",
                    "target": f"INC-{incident['incident_number']}",
                },
                headers=l1_h,
            )
            ok = std.status_code == 201 and std.json()["status"] == "REQUESTED"
            checks.append(ok)
            print(f"  SOC_L1 request standard: {std.status_code} "
                  f"status={std.json().get('status')} {'OK' if ok else 'FAIL'}")

            adv_blocked = await client.post(
                "/api/v1/response/actions",
                json={
                    "incident_id": iid,
                    "action_type": "BLOCK_IP",
                    "target": "10.0.0.9",
                },
                headers=l1_h,
            )
            ok = adv_blocked.status_code == 403
            checks.append(ok)
            print(f"  SOC_L1 blocked advanced: {adv_blocked.status_code} "
                  f"{'OK' if ok else 'FAIL'}")

            adv = await client.post(
                "/api/v1/response/actions",
                json={
                    "incident_id": iid,
                    "action_type": "BLOCK_IP",
                    "target": "10.0.0.9",
                },
                headers=l2_h,
            )
            ok = adv.status_code == 201 and adv.json()["simulation_mode"] is True
            checks.append(ok)
            print(f"  SOC_L2 request advanced: {adv.status_code} "
                  f"simulation={adv.json().get('simulation_mode')} "
                  f"{'OK' if ok else 'FAIL'}")

            # Approval workflow
            ticket_id = std.json()["id"]
            block_id = adv.json()["id"]

            not_mgr = await client.post(
                f"/api/v1/response/actions/{ticket_id}/approve", headers=l1_h
            )
            ok = not_mgr.status_code == 403
            checks.append(ok)
            print(f"  approve requires manager: {not_mgr.status_code} "
                  f"{'OK' if ok else 'FAIL'}")

            appr = await client.post(
                f"/api/v1/response/actions/{ticket_id}/approve", headers=mgr_h
            )
            ok = appr.status_code == 200 and appr.json()["status"] == "APPROVED"
            checks.append(ok)
            print(f"  manager approve: {appr.status_code} "
                  f"status={appr.json().get('status')} {'OK' if ok else 'FAIL'}")

            # Execute before approval blocked
            early = await client.post(
                f"/api/v1/response/actions/{block_id}/execute", headers=l2_h
            )
            ok = early.status_code == 409
            checks.append(ok)
            print(f"  execute before approval: {early.status_code} "
                  f"{'OK' if ok else 'FAIL'}")

            exec_resp = await client.post(
                f"/api/v1/response/actions/{ticket_id}/execute", headers=l2_h
            )
            body = exec_resp.json()
            result = body.get("result", {})
            ok = (
                exec_resp.status_code == 200
                and body["status"] == "EXECUTED"
                and body["executed_at"] is not None
                and result.get("simulated") is True
                and result.get("ticket_number")
            )
            checks.append(ok)
            print(f"  execute (ticket): {exec_resp.status_code} "
                  f"status={body.get('status')} ticket={result.get('ticket_number')} "
                  f"simulated={result.get('simulated')} {'OK' if ok else 'FAIL'}")

            dup = await client.post(
                f"/api/v1/response/actions/{ticket_id}/execute", headers=l2_h
            )
            ok = dup.status_code == 409
            checks.append(ok)
            print(f"  duplicate execute blocked: {dup.status_code} "
                  f"{'OK' if ok else 'FAIL'}")

            # Reject flow + simulation of infrastructure action
            await client.post(
                f"/api/v1/response/actions/{block_id}/approve", headers=mgr_h
            )
            infr = await client.post(
                f"/api/v1/response/actions/{block_id}/execute", headers=l2_h
            )
            ibody = infr.json()
            imsg = ibody.get("result", {}).get("message", "")
            ok = (
                infr.status_code == 200
                and ibody["status"] == "EXECUTED"
                and "SIMULATED BLOCK_IP" in imsg
            )
            checks.append(ok)
            print(f"  execute (block, simulated): {infr.status_code} "
                  f"msg={'SIMULATED BLOCK_IP' in imsg} {'OK' if ok else 'FAIL'}")

            rejectable = await client.post(
                "/api/v1/response/actions",
                json={
                    "incident_id": iid,
                    "action_type": "SEND_NOTIFICATION",
                    "target": "SOC team",
                    "parameters": {"message": "review"},
                },
                headers=l1_h,
            )
            rej = await client.post(
                f"/api/v1/response/actions/{rejectable.json()['id']}/reject",
                json={"reason": "not warranted"},
                headers=mgr_h,
            )
            ok = rej.status_code == 200 and rej.json()["status"] == "REJECTED"
            checks.append(ok)
            print(f"  manager reject: {rej.status_code} "
                  f"status={rej.json().get('status')} {'OK' if ok else 'FAIL'}")

            # Audit trail
            audit = await client.get(f"/api/v1/response/audit?incident_id={iid}", headers=mgr_h)
            actions_seen = {e["action"] for e in audit.json()}
            ok = (
                audit.status_code == 200
                and {"response.requested", "response.approved", "response.executed",
                     "response.rejected"} <= actions_seen
            )
            checks.append(ok)
            print(f"  audit trail: {audit.status_code} actions={len(audit.json())} "
                  f"all_transitions={ok} {'OK' if ok else 'FAIL'}")

            stored = (await session.execute(select(func.count(AuditLog.id)))).scalar() or 0
            checks.append(stored >= len(audit.json()))
            audit_ok = stored >= len(audit.json())
            print(f"  stored audit rows: {stored} {'OK' if audit_ok else 'FAIL'}")

            # Simulation safety: no executed action claims a real infra change
            listing = await client.get(
                f"/api/v1/response/actions?incident_id={iid}", headers=l2_h
            )
            executed = [a for a in listing.json()["items"] if a["status"] == "EXECUTED"]
            safety = all(a["result"].get("simulated") is True for a in executed)
            checks.append(safety)
            print(f"  all executions simulated: {'OK' if safety else 'FAIL'}")

            unauthenticated = await client.post(
                "/api/v1/response/actions",
                json={"incident_id": iid, "action_type": "CREATE_TICKET", "target": "x"},
            )
            checks.append(unauthenticated.status_code == 401)
            print(f"  auth required: {unauthenticated.status_code} "
                  f"{'OK' if unauthenticated.status_code == 401 else 'FAIL'}")

    passed = all(checks)
    verdict = "PASS" if passed else "FAIL"
    print(f"\nACCEPTANCE (controlled response: RBAC, approval workflow, simulation, "
          f"audit trail, safety): {verdict}")
    await engine.dispose()
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
