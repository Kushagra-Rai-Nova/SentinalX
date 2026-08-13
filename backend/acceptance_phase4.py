"""Phase 4 acceptance check.

Runs the REAL multi-stage simulator scenario end to end through the REAL
pipeline (normalizer -> detection engine with the actual detections/ rules ->
correlation engine -> incidents) against an in-memory SQLite, then asserts the
Phase 4 CRITICAL acceptance criteria:

    multiple correlated alerts -> ONE incident, risk_score > 80

Run:  cd backend && python acceptance_phase4.py
"""

import asyncio
import os
import sys
import uuid
from collections import Counter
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

        events = get_scenario("multi-stage", 1000)
        print(f"scenario: multi-stage | {len(events)} raw events generated")

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            resp = await client.post("/api/v1/events/bulk", json=events, headers=headers)
            assert resp.status_code == 201, resp.text
            ingested = resp.json()["ingested"]

            alerts_resp = await client.get("/api/v1/alerts/?size=100", headers=headers)
            if alerts_resp.status_code != 200:
                print("alerts list error:", alerts_resp.status_code, alerts_resp.text)
                alerts = []
            else:
                alerts = alerts_resp.json()["items"]
            inc_resp = await client.get("/api/v1/incidents/?size=20", headers=headers)
            if inc_resp.status_code != 200:
                print("incidents list error:", inc_resp.status_code, inc_resp.text)
                incidents = []
            else:
                incidents = inc_resp.json()["items"]

    print(f"ingested events:  {ingested}")
    print(f"alerts generated: {len(alerts)}")
    for rule_id, n in Counter(a["rule_id"] for a in alerts).most_common():
        print(f"  {rule_id}: {n}")

    print(f"incidents: {len(incidents)}")
    for inc in incidents:
        print(
            f"  {inc['id']} | {inc['title']} | risk={inc['risk_score']} "
            f"({inc['risk_class']}) | alerts={inc['alert_count']} | {inc['status']}"
        )
        if inc["risk_factors"]:
            print(f"    factors: {inc['risk_factors']}")

    passed = len(incidents) == 1 and bool(incidents) and incidents[0]["risk_score"] > 80
    verdict = "PASS" if passed else "FAIL"
    print("\nACCEPTANCE (multiple correlated alerts -> ONE incident, risk > 80):", verdict)
    await engine.dispose()
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
