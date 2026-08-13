import json
from typing import Any

import redis.asyncio as aioredis
import structlog

from app.config import get_settings

logger = structlog.get_logger()


class RedisService:
    def __init__(self):
        self._client = None
        self._settings = get_settings()

    @property
    def client(self):
        if self._client is None:
            self._client = aioredis.from_url(self._settings.REDIS_URL, decode_responses=True)
        return self._client

    async def ping(self) -> bool:
        try:
            return await self.client.ping()
        except Exception:
            return False

    async def set(self, key: str, value: Any, expire: int | None = None) -> None:
        val = json.dumps(value) if not isinstance(value, str) else value
        if expire:
            await self.client.setex(key, expire, val)
        else:
            await self.client.set(key, val)

    async def get(self, key: str) -> Any | None:
        val = await self.client.get(key)
        if val is None:
            return None
        try:
            return json.loads(val)
        except (json.JSONDecodeError, TypeError):
            return val

    async def delete(self, key: str) -> None:
        await self.client.delete(key)

    async def exists(self, key: str) -> bool:
        return bool(await self.client.exists(key))

    async def increment(self, key: str) -> int:
        return await self.client.incr(key)

    async def close(self) -> None:
        await self.client.aclose()


redis_service = RedisService()
