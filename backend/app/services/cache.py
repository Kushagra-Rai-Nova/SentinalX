"""Enrichment cache backed by Redis with an in-memory fallback.

Redis is used when reachable (per the Phase 5 requirement); the fallback
keeps tests and offline runs working without any external service. The first
failed Redis attempt disables Redis for the lifetime of the process so an
unreachable server can never stall enrichment again.
"""

import json

from app.config import get_settings

CACHE_TTL_SECONDS = 3600


class EnrichmentCache:
    def __init__(self, redis_url: str | None = None, ttl: int = CACHE_TTL_SECONDS):
        self.redis_url = redis_url or get_settings().REDIS_URL
        self.ttl = ttl
        self._redis = None  # client once initialized, False once known-unavailable
        self._mem: dict[str, str] = {}

    def _client(self):
        if self._redis is None:
            try:
                import redis.asyncio as aioredis

                self._redis = aioredis.from_url(
                    self.redis_url, socket_connect_timeout=0.5, socket_timeout=0.5
                )
            except Exception:
                self._redis = False
        return self._redis or None

    def _disable(self) -> None:
        self._redis = False

    async def get(self, key: str):
        value = self._mem.get(key)
        if value is not None:
            return json.loads(value)
        client = self._client()
        if client:
            try:
                raw = await client.get(key)
                if raw:
                    self._mem[key] = raw
                    return json.loads(raw)
            except Exception:
                self._disable()
        return None

    async def set(self, key: str, value: dict) -> None:
        payload = json.dumps(value)
        self._mem[key] = payload
        client = self._client()
        if client:
            try:
                await client.set(key, payload, ex=self.ttl)
            except Exception:
                self._disable()


def cache_key(ioc_type: str, value: str) -> str:
    return f"ioc:{ioc_type}:{value.lower()}"
