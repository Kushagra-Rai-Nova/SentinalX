"""Hunt execution: safe AST -> Elasticsearch DSL with a PostgreSQL fallback."""

import csv
import io

import structlog
from sqlalchemy import and_, func, not_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.engines.hunt_parser import (
    And,
    Condition,
    HuntQueryError,
    Not,
    Or,
    ast_to_es_dsl,
    parse_query,
)
from app.models.event import SecurityEvent
from app.services.elasticsearch import es_service

logger = structlog.get_logger()

MAX_EXPORT_ROWS = 10_000  # ponytail: export capped to keep responses bounded


def ast_to_sql(node: object):
    """Translate an AST into a SQLAlchemy boolean expression (DB fallback)."""
    if isinstance(node, Condition):
        return _sql_condition(node)
    if isinstance(node, And):
        return and_(*[ast_to_sql(c) for c in node.children])
    if isinstance(node, Or):
        return or_(*[ast_to_sql(c) for c in node.children])
    if isinstance(node, Not):
        return not_(ast_to_sql(node.child))
    raise HuntQueryError(f"unsupported query node {type(node).__name__}")


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _sql_condition(cond: Condition):
    column = getattr(SecurityEvent, cond.field)
    if cond.op in ("gt", "lt", "gte", "lte"):
        op = {
            "gt": column.__gt__,
            "lt": column.__lt__,
            "gte": column.__ge__,
            "lte": column.__le__,
        }[cond.op]
        return op(cond.value_typed)
    if cond.op == "eq":
        return column == cond.value_typed
    if cond.op == "neq":
        return column != cond.value_typed
    if cond.op == "contains":
        return column.ilike(f"%{_escape_like(cond.value)}%", escape="\\")
    if cond.op == "starts_with":
        return column.ilike(f"{_escape_like(cond.value)}%", escape="\\")
    if cond.op == "ends_with":
        return column.ilike(f"%{_escape_like(cond.value)}", escape="\\")
    raise HuntQueryError(f"operator {cond.op!r} not supported for field {cond.field!r}")


def event_dict_to_hunt_result(d: dict) -> dict:
    return {
        "id": d.get("id"),
        "timestamp": d.get("timestamp"),
        "host": d.get("hostname"),
        "user": d.get("username"),
        "source_ip": d.get("source_ip"),
        "event_type": d.get("event_type"),
        "process": d.get("process_name"),
        "command": d.get("process_command_line"),
        "severity": d.get("severity"),
    }


def _db_events_to_results(events) -> list[dict]:
    return [
        event_dict_to_hunt_result(
            {c.name: getattr(event, c.name) for c in SecurityEvent.__table__.columns}
        )
        for event in events
    ]


async def run_hunt(db: AsyncSession, query: str, page: int, size: int) -> dict:
    """Run a hunt query, Elasticsearch first with a DB fallback."""
    ast = parse_query(query)

    try:
        body = {
            "query": ast_to_es_dsl(ast),
            "sort": [{"timestamp": {"order": "desc"}}],
            "from": (page - 1) * size,
            "size": size,
        }
        result = await es_service.search_body(body, page, size)
        items = [event_dict_to_hunt_result(d) for d in result["items"]]
        return {"items": items, "total": result["total"], "page": page, "size": size}
    except Exception as e:
        logger.warning("hunt_es_fallback_to_db", error=str(e))

    where = ast_to_sql(ast)
    total = (await db.execute(select(func.count(SecurityEvent.id)).where(where))).scalar() or 0
    rows = (
        await db.execute(
            select(SecurityEvent)
            .where(where)
            .order_by(SecurityEvent.timestamp.desc())
            .offset((page - 1) * size)
            .limit(size)
        )
    ).scalars().all()
    return {"items": _db_events_to_results(rows), "total": total, "page": page, "size": size}


_HUNT_RESULT_COLUMNS = [
    "id",
    "timestamp",
    "host",
    "user",
    "source_ip",
    "event_type",
    "process",
    "command",
    "severity",
]


def hunt_results_to_csv(items: list[dict]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=_HUNT_RESULT_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for item in items:
        writer.writerow({k: (str(v) if v is not None else "") for k, v in item.items()})
    return buf.getvalue()


def hunt_result_json(items: list[dict]) -> str:
    import json

    return json.dumps(items, default=str)
