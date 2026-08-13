from datetime import datetime

import structlog
from elasticsearch import AsyncElasticsearch

from app.config import get_settings

logger = structlog.get_logger()

INDEX_PREFIX = "sentinelx-events"


class ElasticsearchService:
    def __init__(self):
        self._client = None
        self._settings = get_settings()

    @property
    def client(self) -> AsyncElasticsearch:
        if self._client is None:
            self._client = AsyncElasticsearch(self._settings.ELASTICSEARCH_URL)
        return self._client

    def _index_name(self, dt: datetime | None = None) -> str:
        dt = dt or datetime.utcnow()
        return f"{INDEX_PREFIX}-{dt.strftime('%Y.%m.%d')}"

    async def ensure_index_exists(self, dt: datetime | None = None) -> str:
        index = self._index_name(dt)
        exists = await self.client.indices.exists(index=index)
        if not exists:
            mapping = {
                "mappings": {
                    "properties": {
                        "id": {"type": "keyword"},
                        "timestamp": {"type": "date"},
                        "event_type": {"type": "keyword"},
                        "source": {"type": "keyword"},
                        "hostname": {"type": "keyword"},
                        "source_ip": {"type": "ip", "fields": {"keyword": {"type": "keyword"}}},
                        "destination_ip": {
                            "type": "ip", "fields": {"keyword": {"type": "keyword"}}
                        },
                        "source_port": {"type": "integer"},
                        "destination_port": {"type": "integer"},
                        "username": {"type": "keyword"},
                        "process_name": {"type": "keyword"},
                        "process_command_line": {"type": "keyword"},
                        "parent_process": {"type": "keyword"},
                        "file_hash": {"type": "keyword"},
                        "domain": {"type": "keyword"},
                        "url": {"type": "keyword"},
                        "severity": {"type": "keyword"},
                        "is_simulated": {"type": "boolean"},
                        "action": {"type": "keyword"},
                        "status": {"type": "keyword"},
                        "metadata": {"type": "object", "enabled": False},
                    }
                }
            }
            await self.client.indices.create(index=index, body=mapping)
            logger.info("created_es_index", index=index)
        return index

    async def index_event(self, event_id: str, event_dict: dict) -> None:
        index = await self.ensure_index_exists(event_dict.get("timestamp"))
        await self.client.index(index=index, id=event_id, body=event_dict, refresh="wait_for")

    async def index_events_bulk(self, events: list[tuple[str, dict]]) -> None:
        if not events:
            return
        index = await self.ensure_index_exists()
        body = []
        for event_id, event_dict in events:
            body.append({"index": {"_index": index, "_id": event_id}})
            body.append(event_dict)
        if body:
            await self.client.bulk(body=body, refresh="wait_for")

    async def search(
        self,
        query: str | None = None,
        event_type: str | None = None,
        hostname: str | None = None,
        username: str | None = None,
        source_ip: str | None = None,
        severity: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        page: int = 1,
        size: int = 20,
    ) -> dict:
        must = []
        if query:
            must.append({"query_string": {"query": query, "default_operator": "AND"}})
        if event_type:
            must.append({"term": {"event_type": event_type}})
        if hostname:
            must.append({"term": {"hostname": hostname}})
        if username:
            must.append({"term": {"username": username}})
        if source_ip:
            must.append({"term": {"source_ip": source_ip}})
        if severity:
            must.append({"term": {"severity": severity}})
        filter_clauses = []
        if date_from or date_to:
            range_filter = {"range": {"timestamp": {}}}
            if date_from:
                range_filter["range"]["timestamp"]["gte"] = date_from
            if date_to:
                range_filter["range"]["timestamp"]["lte"] = date_to
            filter_clauses.append(range_filter)

        if must or filter_clauses:
            query_clause = {"bool": {"must": must, "filter": filter_clauses}}
        else:
            query_clause = {"match_all": {}}
        body = {
            "query": query_clause,
            "sort": [{"timestamp": {"order": "desc"}}],
            "from": (page - 1) * size,
            "size": size,
        }

        result = await self.client.search(
            index=f"{INDEX_PREFIX}-*", body=body
        )
        hits = result["hits"]["hits"]
        return {
            "items": [h["_source"] | {"id": h["_id"]} for h in hits],
            "total": result["hits"]["total"]["value"],
            "page": page,
            "size": size,
        }

    async def search_body(self, body: dict, page: int = 1, size: int = 20) -> dict:
        """Run a fully-structured query body (built from a hunt AST) over events."""
        result = await self.client.search(index=f"{INDEX_PREFIX}-*", body=body)
        hits = result["hits"]["hits"]
        return {
            "items": [h["_source"] | {"id": h["_id"]} for h in hits],
            "total": result["hits"]["total"]["value"],
            "page": page,
            "size": size,
        }

    async def get_event(self, event_id: str) -> dict | None:
        result = await self.client.search(
            index=f"{INDEX_PREFIX}-*",
            body={"query": {"term": {"_id": event_id}}},
            size=1,
        )
        hits = result["hits"]["hits"]
        if not hits:
            return None
        h = hits[0]
        return h["_source"] | {"id": h["_id"]}

    async def ping(self) -> bool:
        try:
            return await self.client.ping()
        except Exception:
            return False

    async def close(self) -> None:
        await self.client.close()


es_service = ElasticsearchService()
