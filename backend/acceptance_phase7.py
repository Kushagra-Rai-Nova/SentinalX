"""Phase 7 acceptance check.

Drives the real multi-stage simulator scenario through ingestion and runs the
threat-hunting acceptance criteria end-to-end:

    - an analyst (SOC_L1) can search events with the hunt API
    - malicious-looking query strings are REJECTED (422) — the safe parser
      never lets raw analyst input reach the datastore
    - AND/OR/NOT, contains, range and alias-field queries return real matches
    - saved hunts, execution history, CSV export and
      "create detection from query" all work

Run:  cd backend && python acceptance_phase7.py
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
from app.main import create_app  # noqa: E402
from app.models.user import User  # noqa: E402
from app.security.auth import create_access_token, hash_password  # noqa: E402
from simulator.scenarios import get_scenario  # noqa: E402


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
        admin = _user("admin", "ADMIN")
        analyst = _user("analyst", "SOC_L1")
        session.add_all([admin, analyst])
        await session.flush()

        async def override_get_db():
            yield session

        app = create_app()
        app.dependency_overrides[get_db] = override_get_db
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            admin_headers = {
                "Authorization": f"Bearer {create_access_token({'sub': str(admin.id)})}"
            }
            analyst_headers = {
                "Authorization": f"Bearer {create_access_token({'sub': str(analyst.id)})}"
            }

            events = get_scenario("multi-stage", 1000)
            resp = await client.post("/api/v1/events/bulk", json=events, headers=admin_headers)
            assert resp.status_code == 201, resp.text
            ingested = resp.json()["ingested"]
            print(f"ingested events:     {ingested}")

            checks = []

            async def run(query: str) -> dict:
                r = await client.post(
                    "/api/v1/hunt/query",
                    json={"query": query, "size": 50},
                    headers=analyst_headers,
                )
                return r

            async def expect_match(query: str, label: str):
                r = await run(query)
                total = r.json()["total"] if r.status_code == 200 else -1
                ok = r.status_code == 200 and total > 0
                checks.append(ok)
                print(f"  hunt [{label}]: {r.status_code} total={total} {'OK' if ok else 'FAIL'}")

            async def expect_reject(query: str, label: str):
                r = await run(query)
                ok = r.status_code == 422
                checks.append(ok)
                print(f"  reject [{label}]: {r.status_code} {'OK' if ok else 'FAIL'}")

            print("queries:")
            await expect_match('process_name contains "powershell"', "powershell")
            await expect_match('command contains "EncodedCommand"', "encoded command")
            await expect_match(
                'event_type = "AUTHENTICATION" AND NOT source_ip = "0.0.0.0"', "auth AND NOT"
            )
            await expect_match(
                'source_ip contains "10." OR source_ip contains "192.168."', "IP contains OR"
            )
            await expect_match('hostname != "NONEXISTENT"', "alias != field")
            await expect_match('source_port > 0', "range >")
            await expect_match('is_simulated = true', "boolean =")

            print("rejected (no raw DB access):")
            await expect_reject('event_type = "AUTHENTICATION" OR 1=1', "SQL-ish OR 1=1")
            await expect_reject('"; DROP TABLE security_events; --', "SQL injection")
            await expect_reject('event_type = "x" OR true', "bool literal field")
            await expect_reject("* OR event_type = *", "wildcard injection")
            await expect_reject(
                'event_type = "x" AND hostname = "a" OR bogus_field = 1', "unknown field"
            )

            recheck = await run('process_name contains "powershell"')
            checks.append(recheck.status_code == 200 and recheck.json()["total"] > 0)
            print(
                f"  post-injection hunt still works: {recheck.status_code} "
                f"{'OK' if checks[-1] else 'FAIL'}"
            )

            save = await client.post(
                "/api/v1/hunt/save",
                json={
                    "name": "Suspicious PowerShell",
                    "description": "hunt acceptance",
                    "query": (
                        'process_name contains "powershell" '
                        'AND command contains "EncodedCommand"'
                    ),
                },
                headers=analyst_headers,
            )
            saved = save.json()
            checks.append(save.status_code == 201 and saved["created_by"] == str(analyst.id))
            print(f"  save hunt: {save.status_code} {'OK' if checks[-1] else 'FAIL'}")

            saved_list = await client.get("/api/v1/hunt/saved", headers=analyst_headers)
            checks.append(any(h["id"] == saved["id"] for h in saved_list.json()["items"]))
            print(
                f"  saved list contains hunt: {saved_list.status_code} "
                f"{'OK' if checks[-1] else 'FAIL'}"
            )

            history = await client.get("/api/v1/hunt/history", headers=analyst_headers)
            checks.append(history.status_code == 200 and len(history.json()["items"]) > 0)
            n_hist = len(history.json()["items"])
            print(
                f"  history recorded: {history.status_code} n={n_hist} "
                f"{'OK' if checks[-1] else 'FAIL'}"
            )

            export = await client.post(
                "/api/v1/hunt/query",
                json={"query": 'process_name contains "powershell"', "format": "csv"},
                headers=analyst_headers,
            )
            csv_ok = (
                export.status_code == 200
                and export.headers["content-type"].startswith("text/csv")
                and "powershell" in export.text
            )
            checks.append(csv_ok)
            rows = export.text.count(chr(10)) - 1
            print(f"  export CSV: {export.status_code} rows={rows} {'OK' if csv_ok else 'FAIL'}")

            detection = await client.post(
                f"/api/v1/hunt/saved/{saved['id']}/create-detection",
                json={
                    "name": "Hunt Acceptance PowerShell",
                    "severity": "high",
                    "category": "execution",
                    "mitre_tactic": "TA0002",
                    "mitre_techniques": ["T1059.001"],
                },
                headers=admin_headers,
            )
            rule = detection.json()
            det_ok = (
                detection.status_code == 201
                and rule["enabled"] is False
                and rule["mitre_techniques"] == "T1059.001"
                and "process_name|contains" in rule["yaml_content"]
            )
            checks.append(det_ok)
            print(
                f"  create detection from hunt: {detection.status_code} "
                f"rule={rule.get('rule_id')} enabled={rule.get('enabled')} "
                f"{'OK' if det_ok else 'FAIL'}"
            )

            viewer_blocked = await client.post(
                "/api/v1/hunt/query",
                json={"query": 'event_type = "x"'},
                headers={
                    "Authorization": f"Bearer {create_access_token({'sub': str(analyst.id)})}"
                },
            )
            # analyst (SOC_L1) should be allowed, so the call must NOT be 403
            checks.append(viewer_blocked.status_code == 422 or viewer_blocked.status_code == 200)
            code = viewer_blocked.status_code
            print(
                f"  analyst role check: {code} (expected 200/422, not 403) "
                f"{'OK' if checks[-1] else 'FAIL'}"
            )

    passed = all(checks)
    verdict = "PASS" if passed else "FAIL"
    print(
        "\nACCEPTANCE (safe hunt query parser, hunt API/UI-ready, "
        f"saved searches, export): {verdict}"
    )
    await engine.dispose()
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
