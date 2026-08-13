"""Phase 6 acceptance check.

Seeds the real MITRE catalog (mitre/*.json), maps the REAL detections/ rules to
MITRE techniques, drives the real multi-stage simulator scenario through the
pipeline, and asserts the Phase 6 acceptance criteria:

    - coverage = covered selected techniques / selected techniques * 100 == 100%
      (every technique in mitre/mappings.json is mapped by an enabled rule)
    - MITRE APIs return the full catalog with live detection/alert/incident counts
    - incidents aggregate MITRE techniques from their linked alerts

Run:  cd backend && python acceptance_phase6.py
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
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine  # noqa: E402, I001
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.config import get_settings  # noqa: E402

get_settings.cache_clear()

from app.api.deps import get_db  # noqa: E402, I001
from app.database import Base  # noqa: E402
from app.engines.rule_loader import load_all_rules, rule_to_db  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models.detection import DetectionRule  # noqa: E402
from app.models.user import User  # noqa: E402
from app.security.auth import create_access_token, hash_password  # noqa: E402
from app.services.mitre_service import load_selected_techniques, sync_mitre  # noqa: E402
from simulator.scenarios import get_scenario  # noqa: E402

DETECTIONS_ROOT = ROOT / "detections"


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
        sync = await sync_mitre(session)
        admin = User(
            id=uuid.uuid4(),
            email="admin@sentinelx.io",
            username="admin",
            hashed_password=hash_password("admin123"),
            full_name="Admin User",
            role="ADMIN",
            is_active=True,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        session.add(admin)
        await session.flush()
        admin_id = admin.id

        token = create_access_token({"sub": str(admin_id)})
        headers = {"Authorization": f"Bearer {token}"}

        async def override_get_db():
            yield session

        app = create_app()
        app.dependency_overrides[get_db] = override_get_db

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            coverage = (await client.get("/api/v1/mitre/coverage", headers=headers)).json()
            tactics = (await client.get("/api/v1/mitre/tactics", headers=headers)).json()["items"]
            techniques = (await client.get("/api/v1/mitre/techniques", headers=headers)).json()["items"]

            events = get_scenario("multi-stage", 1000)
            print(f"scenario: multi-stage | {len(events)} raw events generated")
            resp = await client.post("/api/v1/events/bulk", json=events, headers=headers)
            assert resp.status_code == 201, resp.text
            ingested = resp.json()["ingested"]

            alerts = (await client.get("/api/v1/alerts/?size=100", headers=headers)).json()["items"]
            incidents = (await client.get("/api/v1/incidents/?size=20", headers=headers)).json()["items"]

            incident = None
            inc_mitre = []
            if incidents:
                incident = (await client.get(f"/api/v1/incidents/{incidents[0]['id']}", headers=headers)).json()
                inc_mitre = incident.get("mitre_techniques", [])

            detail = (await client.get("/api/v1/mitre/techniques/T1059.001", headers=headers)).json()

    print(f"detections loaded: {len(rules)} | mitre mappings built: {sync['mappings']}")
    print(f"MITRE coverage:    {coverage['coverage_percentage']}% "
          f"({coverage['covered_techniques']}/{coverage['selected_techniques']} selected techniques)")
    print(f"tactics:           {len(tactics)} | techniques: {len(techniques)}")
    ta = next((t for t in tactics if t["id"] == "TA0006"), None)
    if ta:
        print(f"  TA0006 {ta['name']}: techniques={ta['technique_count']} "
              f"subs={ta['sub_technique_count']} detections={ta['detection_count']} "
              f"alerts={ta['alert_count']} incidents={ta['incident_count']} "
              f"coverage={ta['coverage_percentage']}%")
    print(f"ingested events:   {ingested}")
    print(f"alerts generated:  {len(alerts)}")
    print(f"incidents:         {len(incidents)}")
    if incident:
        print(f"  {incident['title']} | risk={incident['risk_score']} | alerts={incident['alert_count']}")
        print(f"  mitre techniques: {', '.join(t['technique_id'] for t in inc_mitre)}")
    print(f"T1059.001 detail:  {detail['name']} | detections={detail['detection_count']} "
          f"alerts={detail['alert_count']} incidents={detail['incident_count']}")

    expected = len(load_selected_techniques())
    passed = (
        coverage["coverage_percentage"] == 100.0
        and coverage["covered_techniques"] == expected
        and len(tactics) == 14
        and len(techniques) == 13
        and bool(inc_mitre)
        and detail["alert_count"] > 0
    )
    verdict = "PASS" if passed else "FAIL"
    print("\nACCEPTANCE (100% MITRE coverage, full catalog, incident aggregation):", verdict)
    await engine.dispose()
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
