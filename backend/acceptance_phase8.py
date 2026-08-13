"""Phase 8 acceptance check.

Drives the real multi-stage scenario through ingestion -> detection ->
correlation -> incident, then runs the AI-assisted investigation acceptance:

    - /api/v1/ai/investigate/{incident_id} returns a strict-schema analysis
      grounded in the incident's real alerts/events/IOCs (deterministic
      fallback is active because no AI_API_KEY is configured)
    - /api/v1/ai/explain-alert/{alert_id} returns an alert-grounded analysis
    - /api/v1/ai/hunt-suggestions derives hunt queries from real data
    - results are stored (provider, model, confidence, generated_at, result,
      evidence references)
    - all output is data only (no execution / infrastructure changes)

Run:  cd backend && python acceptance_phase8.py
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
from app.models.ai_analysis import AiAnalysis  # noqa: E402
from app.models.detection import DetectionRule  # noqa: E402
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
        session.add(admin)
        await session.flush()

        async def override_get_db():
            yield session

        app = create_app()
        app.dependency_overrides[get_db] = override_get_db
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            headers = {
                "Authorization": f"Bearer {create_access_token({'sub': str(admin.id)})}"
            }

            events = get_scenario("multi-stage", 1000)
            resp = await client.post("/api/v1/events/bulk", json=events, headers=headers)
            assert resp.status_code == 201, resp.text
            print(f"ingested events:     {resp.json()['ingested']}")

            incidents = await client.get("/api/v1/incidents/", headers=headers)
            incident_items = incidents.json()["items"]
            if incident_items:
                incident = incident_items[0]
                print(f"incident:            INC-{incident['incident_number']} "
                      f"risk={incident['risk_score']} alerts={incident['alert_count']} "
                      "(correlation)")
            else:
                # Correlation is scenario-random; guarantee an incident from real alerts.
                alerts = await client.get("/api/v1/alerts/?size=100", headers=headers)
                alert_items = alerts.json()["items"]
                assert alert_items, "no alerts generated from scenario"
                created = await client.post(
                    "/api/v1/incidents/",
                    json={
                        "title": "Acceptance Incident",
                        "severity": "high",
                        "alert_ids": [a["id"] for a in alert_items[:3]],
                    },
                    headers=headers,
                )
                assert created.status_code == 201, created.text
                incident = created.json()
                print(f"incident:            INC-{incident['incident_number']} "
                      f"risk={incident['risk_score']} alerts={incident['alert_count']} "
                      "(manual link)")

            checks = []

            invest = await client.post(
                f"/api/v1/ai/investigate/{incident['id']}", headers=headers
            )
            body = invest.json()
            result = body.get("result", {})
            ok = (
                invest.status_code == 200
                and body["analysis_type"] == "incident"
                and body["fallback"] is True
                and body["provider"] == "deterministic"
                and result.get("summary")
                and len(result.get("evidence", [])) > 0
                and len(body.get("evidence_refs", [])) > 0
            )
            ref_types = {r["type"] for r in body.get("evidence_refs", [])}
            ref_ok = bool(ref_types & {"alert", "event", "ioc"})
            checks.append(ok)
            print(
                f"  investigate: {invest.status_code} provider={body.get('provider')} "
                f"confidence={body.get('confidence')} evidence={len(result.get('evidence', []))} "
                f"refs={len(body.get('evidence_refs', []))} "
                f"refs_named_alert_or_event={ref_ok} "
                f"{'OK' if ok else 'FAIL'}"
            )
            print(f"    summary: {result.get('summary')}")

            alert_id = body["evidence_refs"][0]["id"] if body["evidence_refs"] else None
            if alert_id:
                expl = await client.post(
                    f"/api/v1/ai/explain-alert/{alert_id}", headers=headers
                )
                ok2 = (
                    expl.status_code == 200
                    and expl.json()["alert_id"] == alert_id
                    and expl.json()["result"].get("summary")
                )
                checks.append(ok2)
                print(f"  explain-alert: {expl.status_code} {expl.json()['analysis_type']} "
                      f"{'OK' if ok2 else 'FAIL'}")
            else:
                checks.append(False)
                print("  explain-alert: no alert ref found FAIL")

            sugg = await client.post("/api/v1/ai/hunt-suggestions", headers=headers)
            sbody = sugg.json()
            actions = [a["action"] for a in sbody["result"].get("recommended_actions", [])]
            ok3 = (
                sugg.status_code == 200
                and sbody["analysis_type"] == "hunt_suggestions"
                and len(actions) > 0
                and all(a["classification"] == "RECOMMENDED"
                        for a in sbody["result"]["recommended_actions"])
            )
            checks.append(ok3)
            print(f"  hunt-suggestions: {sugg.status_code} queries={len(actions)} "
                  f"{'OK' if ok3 else 'FAIL'}")
            for a in actions[:4]:
                print(f"    - {a}")

            stored = (await session.execute(select(func.count(AiAnalysis.id)))).scalar() or 0
            ok4 = stored >= 3
            checks.append(ok4)
            print(f"  stored analyses: {stored} {'OK' if ok4 else 'FAIL'}")

            blocked = ("subprocess", "os.system", "exec", "delete",
                       "block", "disable", "isolate")

            def data_only(items):
                return not any(
                    rec["action"].lower().startswith(blocked)
                    for rec in items
                )

            safety = (
                data_only(sbody["result"]["recommended_actions"])
                and data_only(result.get("recommended_actions", []))
            )
            checks.append(safety)
            print(f"  data-only output: {'OK' if safety else 'FAIL'}")

            unauthenticated = await client.post(
                f"/api/v1/ai/investigate/{incident['id']}"
            )
            checks.append(unauthenticated.status_code == 401)
            print(f"  auth required: {unauthenticated.status_code} "
                  f"{'OK' if unauthenticated.status_code == 401 else 'FAIL'}")

    passed = all(checks)
    verdict = "PASS" if passed else "FAIL"
    print(f"\nACCEPTANCE (evidence-grounded AI investigation, strict schema, "
          f"deterministic fallback, storage, safety): {verdict}")
    await engine.dispose()
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
