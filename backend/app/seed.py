"""Seed development data for SentinelX."""

import asyncio
import os

os.environ["JWT_SECRET"] = "seed-secret-not-for-production"

import uuid
from datetime import datetime, timezone

from app.config import get_settings
from app.database import AsyncSessionLocal
from app.models.user import User
from app.security.auth import hash_password
from sqlalchemy import text

get_settings.cache_clear()


async def seed_users():
    async with AsyncSessionLocal() as session:
        existing = await session.get(User, uuid.UUID("00000000-0000-0000-0000-000000000001"))
        if existing:
            print("Users already seeded")
            return

        users = [
            User(
                id=uuid.UUID("00000000-0000-0000-0000-000000000001"),
                email="admin@sentinelx.io",
                username="admin",
                hashed_password=hash_password("admin123"),
                full_name="Admin User",
                role="ADMIN",
                is_active=True,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            ),
            User(
                id=uuid.UUID("00000000-0000-0000-0000-000000000002"),
                email="manager@sentinelx.io",
                username="manager",
                hashed_password=hash_password("manager123"),
                full_name="SOC Manager",
                role="SOC_MANAGER",
                is_active=True,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            ),
            User(
                id=uuid.UUID("00000000-0000-0000-0000-000000000003"),
                email="analyst2@sentinelx.io",
                username="analyst2",
                hashed_password=hash_password("analyst123"),
                full_name="SOC Analyst L2",
                role="SOC_L2",
                is_active=True,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            ),
            User(
                id=uuid.UUID("00000000-0000-0000-0000-000000000004"),
                email="analyst1@sentinelx.io",
                username="analyst1",
                hashed_password=hash_password("analyst123"),
                full_name="SOC Analyst L1",
                role="SOC_L1",
                is_active=True,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            ),
            User(
                id=uuid.UUID("00000000-0000-0000-0000-000000000005"),
                email="viewer@sentinelx.io",
                username="viewer",
                hashed_password=hash_password("viewer123"),
                full_name="Viewer User",
                role="VIEWER",
                is_active=True,
                created_at=datetime.now(timezone.utc),
                updated_at=datetime.now(timezone.utc),
            ),
        ]

        session.add_all(users)
        await session.flush()
        await session.commit()
        print(f"Seeded {len(users)} users")


async def seed_events():
    from app.engines.normalizer import normalizer
    from app.models.event import SecurityEvent
    from simulator.scenarios import generate_brute_force_events, generate_normal_events

    async with AsyncSessionLocal() as session:
        result = await session.execute(text("SELECT COUNT(*) FROM security_events"))
        count = result.scalar()
        if count and count > 0:
            print("Events already seeded")
            return

        raw_events = generate_normal_events(20) + generate_brute_force_events(10)
        events = []
        for raw in raw_events:
            normalized = normalizer.normalize(raw)
            event = SecurityEvent(
                timestamp=normalized.timestamp,
                event_type=normalized.event_type,
                source=normalized.source,
                hostname=normalized.hostname,
                source_ip=normalized.source_ip,
                destination_ip=normalized.destination_ip,
                source_port=normalized.source_port,
                destination_port=normalized.destination_port,
                username=normalized.username,
                process_name=normalized.process_name,
                process_command_line=normalized.process_command_line,
                parent_process=normalized.parent_process,
                action=normalized.action,
                status=normalized.status,
                severity=normalized.severity,
                is_simulated=True,
            )
            events.append(event)

        session.add_all(events)
        await session.commit()
        print(f"Seeded {len(events)} events")


async def main():
    await seed_users()
    await seed_events()


if __name__ == "__main__":
    asyncio.run(main())
