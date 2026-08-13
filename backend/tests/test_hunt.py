"""Phase 7 tests: safe hunt query parser, ES DSL translation, hunt APIs."""

from datetime import datetime, timezone

import pytest
from app.engines.hunt_parser import (
    And,
    Condition,
    HuntQueryError,
    Not,
    Or,
    ast_to_es_dsl,
    parse_query,
    query_to_detection,
)
from app.models.event import SecurityEvent
from app.models.hunt import HuntHistory, SavedHunt
from app.security.auth import create_access_token
from sqlalchemy import select

now = datetime.now(timezone.utc)


def _auth(user) -> dict:
    return {"Authorization": f"Bearer {create_access_token({'sub': str(user.id)})}"}


async def _seed_event(
    session,
    *,
    event_type="AUTHENTICATION",
    source="Windows",
    hostname="SRV-WEB-01",
    source_ip="10.10.10.20",
    username="jdoe",
    process_name=None,
    process_command_line=None,
    severity="medium",
    status="failure",
    timestamp=None,
):
    event = SecurityEvent(
        timestamp=timestamp or now,
        event_type=event_type,
        source=source,
        hostname=hostname,
        source_ip=source_ip,
        destination_ip="10.0.0.9",
        source_port=5567,
        destination_port=445,
        username=username,
        process_name=process_name,
        process_command_line=process_command_line,
        parent_process="services.exe",
        file_hash=None,
        domain="sentinelx.local",
        url=None,
        action="logon",
        status=status,
        severity=severity,
        raw_event="{}",
        is_simulated=True,
    )
    session.add(event)
    await session.flush()
    return event


# --- Parser (pure) ---


class TestParser:
    def test_parse_equality(self):
        ast = parse_query('process_name = "powershell.exe"')
        assert isinstance(ast, Condition)
        assert ast.field == "process_name"
        assert ast.op == "eq"
        assert ast.value == "powershell.exe"

    def test_parse_contains_unquoted(self):
        ast = parse_query("process_name contains powershell")
        assert ast.op == "contains"
        assert ast.value == "powershell"

    def test_parse_and(self):
        ast = parse_query('event_type = "process_creation" AND process_name contains "powershell"')
        assert isinstance(ast, And)
        assert len(ast.children) == 2
        assert ast.children[0].field == "event_type"
        assert ast.children[1].field == "process_name"

    def test_parse_or(self):
        ast = parse_query('source_ip = "10.10.10.20" OR source_ip = "192.168.1.5"')
        assert isinstance(ast, Or)
        assert len(ast.children) == 2
        assert ast.children[0].op == "eq"

    def test_parse_not(self):
        ast = parse_query('NOT process_name contains "notepad"')
        assert isinstance(ast, Not)
        assert ast.child.field == "process_name"

    def test_parse_parentheses(self):
        ast = parse_query('(event_type = "a" OR event_type = "b") AND severity = "high"')
        assert isinstance(ast, And)
        assert isinstance(ast.children[0], Or)
        assert ast.children[1].field == "severity"

    def test_parse_field_aliases(self):
        assert parse_query('host = "SRV-1"').field == "hostname"
        assert parse_query('user = "jdoe"').field == "username"
        assert parse_query('process = "cmd.exe"').field == "process_name"
        assert parse_query('command contains "EncodedCommand"').field == "process_command_line"
        assert parse_query('command_line contains "EncodedCommand"').field == "process_command_line"

    def test_parse_range_operators(self):
        ast = parse_query("source_port > 1024 AND destination_port >= 445")
        assert ast.children[0].op == "gt"
        assert ast.children[0].value_typed == 1024
        assert ast.children[1].op == "gte"
        assert ast.children[1].value_typed == 445

    def test_parse_timestamp(self):
        ast = parse_query('timestamp >= "2026-01-01T00:00:00Z"')
        assert ast.op == "gte"
        assert ast.value_typed.year == 2026

    def test_parse_boolean(self):
        ast = parse_query("is_simulated = true")
        assert ast.value_typed is True
        ast = parse_query("is_simulated != false")
        assert ast.value_typed is False

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "   ",
            "process_name",
            "bogus_field = 1",
            "process_name * 2",
            "source_port contains 5",
            "severity > 5",
            "process_name > \"x\"",
            "source_port = not_a_number",
            "is_simulated = maybe",
            'process_name = "',
            "event_type = AND",
            "event_type = OR",
            '(process_name = "x"',
            "process_name = \"x\")",
        ],
    )
    def test_parse_rejects_invalid(self, bad):
        with pytest.raises(HuntQueryError):
            parse_query(bad)

    def test_complexity_limit(self):
        parts = 'event_type = "a"'
        query = " AND ".join([parts] * 60)
        with pytest.raises(HuntQueryError):
            parse_query(query)


# --- ES DSL translation (pure) ---


class TestEsTranslation:
    def test_eq_term(self):
        dsl = ast_to_es_dsl(parse_query('event_type = "process_creation"'))
        assert dsl == {"term": {"event_type": "process_creation"}}

    def test_contains_wildcard_escapes(self):
        dsl = ast_to_es_dsl(parse_query('process_name contains "po*wer?shell"'))
        assert dsl == {"wildcard": {"process_name": {"value": "*po\\*wer\\?shell*"}}}

    def test_and_filter(self):
        dsl = ast_to_es_dsl(parse_query('event_type = "a" AND severity = "high"'))
        assert dsl == {
            "bool": {
                "filter": [
                    {"term": {"event_type": "a"}},
                    {"term": {"severity": "high"}},
                ]
            }
        }

    def test_or_should(self):
        dsl = ast_to_es_dsl(parse_query('source_ip = "1.2.3.4" OR source_ip = "5.6.7.8"'))
        assert dsl["bool"]["should"] == [
            {"term": {"source_ip": "1.2.3.4"}},
            {"term": {"source_ip": "5.6.7.8"}},
        ]
        assert dsl["bool"]["minimum_should_match"] == 1

    def test_not_must_not(self):
        dsl = ast_to_es_dsl(parse_query('NOT process_name contains "notepad"'))
        assert dsl == {
            "bool": {"must_not": [{"wildcard": {"process_name": {"value": "*notepad*"}}}]}
        }

    def test_range(self):
        dsl = ast_to_es_dsl(parse_query("source_port > 1024"))
        assert dsl == {"range": {"source_port": {"gt": 1024}}}

    def test_ip_wildcard_uses_keyword_subfield(self):
        dsl = ast_to_es_dsl(parse_query('source_ip contains "10.10."'))
        assert dsl["wildcard"]["source_ip.keyword"]["value"] == "*10.10.*"

    def test_datetime_range_iso(self):
        dsl = ast_to_es_dsl(parse_query('timestamp >= "2026-01-01T00:00:00Z"'))
        assert dsl["range"]["timestamp"]["gte"].startswith("2026-01-01")


# --- Query -> detection conversion (pure) ---


class TestQueryToDetection:
    def test_single_condition(self):
        rule = query_to_detection(
            parse_query('process_name contains "powershell"'),
            rule_id="HUNT-1", title="Hunt", severity="high", category="execution",
        )
        assert rule["detection"]["selection"] == {"process_name|contains": "powershell"}
        assert rule["detection"]["condition"] == "selection"
        assert rule["logsource"] == {"category": "execution"}

    def test_and_merges_into_one_selection(self):
        rule = query_to_detection(
            parse_query('process_name contains "powershell" AND command contains "EncodedCommand"'),
            rule_id="HUNT-1", title="Hunt",
        )
        assert rule["detection"]["selection"] == {
            "process_name|contains": "powershell",
            "process_command_line|contains": "EncodedCommand",
        }

    def test_or_uses_one_of_pattern(self):
        rule = query_to_detection(
            parse_query('event_type = "a" OR event_type = "b"'),
            rule_id="HUNT-1", title="Hunt",
        )
        assert rule["detection"]["condition"] == "1 of sel*"
        assert rule["detection"]["sel"] == {"event_type": "a"}
        assert rule["detection"]["sel_1"] == {"event_type": "b"}

    def test_mitre_block(self):
        rule = query_to_detection(
            parse_query('event_type = "process_creation"'),
            rule_id="HUNT-1", title="Hunt",
            mitre_tactic="TA0002", mitre_techniques=["T1059.001"],
        )
        assert rule["mitre"] == {"tactic": "TA0002", "technique": ["T1059.001"]}

    @pytest.mark.parametrize(
        "query",
        [
            "source_port > 1024",
            'NOT process_name contains "x"',
            'event_type = "a" AND (severity = "h" OR severity = "m")',
        ],
    )
    def test_rejects_unsupported_shapes(self, query):
        with pytest.raises(HuntQueryError):
            query_to_detection(parse_query(query), rule_id="HUNT-1", title="Hunt")


# --- Hunt API ---


@pytest.fixture
def seeded_db(test_db):
    return test_db


class TestHuntApi:
    async def _seed(self, db, client):
        await _seed_event(
            db,
            process_name="powershell.exe",
            process_command_line="powershell -EncodedCommand ABC123",
            event_type="process_creation",
            source="Windows",
        )
        await _seed_event(
            db,
            process_name="cmd.exe",
            process_command_line="cmd /c whoami",
            event_type="process_creation",
            source="Linux",
        )
        await _seed_event(db, event_type="AUTHENTICATION", source_ip="10.10.10.20")
        await _seed_event(
            db,
            event_type="AUTHENTICATION",
            source_ip="172.16.5.5",
            status="success",
            severity="info",
        )
        await db.flush()

    async def test_query_matches_db_fallback(self, test_db, test_client, test_user):
        await self._seed(test_db, test_client)
        resp = await test_client.post(
            "/api/v1/hunt/query",
            json={
                "query": 'event_type = "process_creation" AND process_name contains "powershell"',
                "size": 50,
            },
            headers=_auth(test_user),
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["total"] == 1
        item = body["items"][0]
        assert item["process"] == "powershell.exe"
        assert item["command"] == "powershell -EncodedCommand ABC123"
        assert item["host"] == "SRV-WEB-01"

    async def test_query_or_and_not(self, test_db, test_client, test_user):
        await self._seed(test_db, test_client)
        resp = await test_client.post(
            "/api/v1/hunt/query",
            json={
                "query": 'event_type = "AUTHENTICATION" AND NOT source_ip = "10.10.10.20"',
                "size": 50,
            },
            headers=_auth(test_user),
        )
        body = resp.json()
        assert body["total"] == 1
        assert body["items"][0]["source_ip"] == "172.16.5.5"

    async def test_query_records_history(self, test_db, test_client, test_user):
        await self._seed(test_db, test_client)
        await test_client.post(
            "/api/v1/hunt/query",
            json={"query": 'event_type = "AUTHENTICATION"', "size": 50},
            headers=_auth(test_user),
        )
        rows = (await test_db.execute(select(HuntHistory))).scalars().all()
        assert len(rows) == 1
        assert rows[0].query == 'event_type = "AUTHENTICATION"'
        assert rows[0].result_count == 2
        assert rows[0].executed_by == test_user.id

    @pytest.mark.parametrize(
        "query",
        [
            "bogus_field = 1",
            "source_port contains 5",
            'process_name = "',
            "event_type",
            "AND OR NOT",
        ],
    )
    async def test_query_invalid_422(self, test_db, test_client, test_user, query):
        resp = await test_client.post(
            "/api/v1/hunt/query", json={"query": query}, headers=_auth(test_user)
        )
        assert resp.status_code == 422
        assert not (await test_db.execute(select(HuntHistory))).scalars().all()

    async def test_save_and_list(self, test_db, test_client, test_user):
        resp = await test_client.post(
            "/api/v1/hunt/save",
            json={
                "name": "Suspicious PowerShell",
                "description": "encoded",
                "query": 'process_name contains "powershell"',
            },
            headers=_auth(test_user),
        )
        assert resp.status_code == 201
        saved = resp.json()
        assert saved["name"] == "Suspicious PowerShell"
        assert saved["created_by"] == str(test_user.id)

        listing = await test_client.get("/api/v1/hunt/saved", headers=_auth(test_user))
        items = listing.json()["items"]
        assert len(items) == 1
        assert items[0]["id"] == saved["id"]

    async def test_save_validates_query(self, test_db, test_client, test_user):
        resp = await test_client.post(
            "/api/v1/hunt/save",
            json={"name": "Bad", "query": "bogus_field = 1"},
            headers=_auth(test_user),
        )
        assert resp.status_code == 422

    async def test_get_and_delete_saved(self, test_db, test_client, test_user):
        saved = SavedHunt(name="Hunt", query='event_type = "a"', created_by=test_user.id)
        test_db.add(saved)
        await test_db.flush()
        saved_id = str(saved.id)

        detail = await test_client.get(
            f"/api/v1/hunt/saved/{saved_id}", headers=_auth(test_user)
        )
        assert detail.status_code == 200
        assert detail.json()["query"] == 'event_type = "a"'

        missing = await test_client.get(
            "/api/v1/hunt/saved/00000000-0000-0000-0000-000000000000",
            headers=_auth(test_user),
        )
        assert missing.status_code == 404

        deleted = await test_client.delete(
            f"/api/v1/hunt/saved/{saved_id}", headers=_auth(test_user)
        )
        assert deleted.status_code == 204
        assert not (
            await test_db.execute(select(SavedHunt).where(SavedHunt.id == saved.id))
        ).scalar_one_or_none()

    async def test_history_endpoint(self, test_db, test_client, test_user):
        test_db.add(HuntHistory(query='event_type = "a"', result_count=3, executed_by=test_user.id))
        await test_db.flush()
        resp = await test_client.get("/api/v1/hunt/history", headers=_auth(test_user))
        assert resp.status_code == 200
        items = resp.json()["items"]
        assert len(items) == 1
        assert items[0]["result_count"] == 3

    async def test_export_csv(self, test_db, test_client, test_user):
        await self._seed(test_db, test_client)
        resp = await test_client.post(
            "/api/v1/hunt/query",
            json={"query": 'event_type = "AUTHENTICATION"', "format": "csv"},
            headers=_auth(test_user),
        )
        assert resp.status_code == 200
        assert resp.headers["content-type"].startswith("text/csv")
        assert "Content-Disposition" in resp.headers
        text = resp.text
        header = "id,timestamp,host,user,source_ip,event_type,process,command,severity"
        assert text.splitlines()[0].startswith(header)
        assert "10.10.10.20" in text

    async def test_create_detection_from_saved_hunt(self, test_db, test_client, test_user):
        saved = SavedHunt(
            name="PowerShell Hunt",
            query='process_name contains "powershell" AND command contains "EncodedCommand"',
            created_by=test_user.id,
        )
        test_db.add(saved)
        await test_db.flush()

        resp = await test_client.post(
            f"/api/v1/hunt/saved/{saved.id}/create-detection",
            json={
                "name": "Hunt-Derived PowerShell",
                "severity": "high",
                "category": "execution",
                "mitre_tactic": "TA0002",
                "mitre_techniques": ["T1059.001"],
            },
            headers=_auth(test_user),
        )
        assert resp.status_code == 201
        rule = resp.json()
        assert rule["name"] == "Hunt-Derived PowerShell"
        assert rule["enabled"] is False
        assert rule["severity"] == "high"
        assert rule["mitre_techniques"] == "T1059.001"
        assert "process_name|contains" in rule["yaml_content"]

    async def test_create_detection_unknown_mitre_422(self, test_db, test_client, test_user):
        saved = SavedHunt(name="Hunt", query='event_type = "a"', created_by=test_user.id)
        test_db.add(saved)
        await test_db.flush()
        resp = await test_client.post(
            f"/api/v1/hunt/saved/{saved.id}/create-detection",
            json={"mitre_tactic": "TA9999", "mitre_techniques": ["T9999"]},
            headers=_auth(test_user),
        )
        assert resp.status_code == 422

    async def test_create_detection_rejects_range_query(self, test_db, test_client, test_user):
        saved = SavedHunt(name="Hunt", query="source_port > 1024", created_by=test_user.id)
        test_db.add(saved)
        await test_db.flush()
        resp = await test_client.post(
            f"/api/v1/hunt/saved/{saved.id}/create-detection",
            json={},
            headers=_auth(test_user),
        )
        assert resp.status_code == 422

    async def test_permissions(self, test_db, test_client, test_user, viewer_user):
        no_auth = await test_client.post("/api/v1/hunt/query", json={"query": 'event_type = "a"'})
        assert no_auth.status_code == 401

        forbidden = await test_client.post(
            "/api/v1/hunt/query", json={"query": 'event_type = "a"'}, headers=_auth(viewer_user)
        )
        assert forbidden.status_code == 403

        forbidden_save = await test_client.post(
            "/api/v1/hunt/save",
            json={"name": "x", "query": 'event_type = "a"'},
            headers=_auth(viewer_user),
        )
        assert forbidden_save.status_code == 403
