"""Phase 3 tests: detection engine, parser, evaluator, APIs, alerts."""

import uuid
from pathlib import Path

import pytest
import yaml
from app.models.event import SecurityEvent
from app.security.auth import create_access_token
from httpx import AsyncClient

# --- Unit: Rule Parser ---

class TestRuleParser:
    def setup_method(self):
        from app.engines.rule_parser import RuleValidationError, parse_rule_file, validate_rule
        self.parse_rule_file = parse_rule_file
        self.validate_rule = validate_rule
        self.RuleValidationError = RuleValidationError

    def test_valid_rule(self, tmp_path):
        rule = {
            "id": "SX-TEST-001",
            "title": "Test Rule",
            "status": "stable",
            "severity": "medium",
            "author": "Test",
            "description": "A test rule",
            "logsource": {"category": "authentication"},
            "detection": {
                "selection": {"event_type": "AUTHENTICATION"},
                "condition": "selection",
            },
            "mitre": {"tactic": "TA0006", "technique": "T1110"},
        }
        f = tmp_path / "test.yaml"
        with open(f, "w") as fp:
            yaml.dump(rule, fp)
        parsed = self.parse_rule_file(str(f))
        assert parsed["id"] == "SX-TEST-001"

    def test_missing_id(self, tmp_path):
        f = tmp_path / "bad.yaml"
        with open(f, "w") as fp:
            yaml.dump({"title": "No ID"}, fp)
        with pytest.raises(Exception):
            self.parse_rule_file(str(f))

    def test_invalid_severity(self):
        from app.engines.rule_parser import RuleValidationError
        with pytest.raises(RuleValidationError, match="severity"):
            self.validate_rule({
                "id": "T", "title": "T", "status": "stable",
                "severity": "unknown", "logsource": {"category": "auth"},
                "detection": {"selection": {"a": "b"}, "condition": "selection"},
                "mitre": {"tactic": "T", "technique": "T"},
            })

    def test_missing_detection_condition(self):
        from app.engines.rule_parser import RuleValidationError
        with pytest.raises(RuleValidationError, match="condition"):
            self.validate_rule({
                "id": "T", "title": "T", "status": "stable",
                "severity": "medium", "logsource": {"category": "auth"},
                "detection": {"selection": {"a": "b"}},
                "mitre": {"tactic": "T", "technique": "T"},
            })

    def test_missing_mitre(self):
        from app.engines.rule_parser import RuleValidationError
        with pytest.raises(RuleValidationError, match="mitre"):
            self.validate_rule({
                "id": "T", "title": "T", "status": "stable",
                "severity": "medium", "logsource": {"category": "auth"},
                "detection": {"selection": {"a": "b"}, "condition": "selection"},
            })


# --- Unit: Condition Evaluator ---

class TestEvaluator:
    def setup_method(self):
        from app.engines.evaluator import evaluate
        self.evaluate = evaluate

    def test_simple_equals(self):
        rule = {
            "detection": {
                "selection": {"event_type": "AUTHENTICATION", "action": "logon"},
                "condition": "selection",
            }
        }
        assert self.evaluate({"event_type": "AUTHENTICATION", "action": "logon", "status": "success"}, rule)
        assert not self.evaluate({"event_type": "PROCESS_CREATION", "action": "logon"}, rule)

    def test_contains_modifier(self):
        rule = {
            "detection": {
                "selection": {"process_command_line|contains": "EncodedCommand"},
                "condition": "selection",
            }
        }
        assert self.evaluate({"process_command_line": "powershell -EncodedCommand SQBFAFgA"}, rule)
        assert not self.evaluate({"process_command_line": "powershell Get-Process"}, rule)

    def test_startswith_modifier(self):
        rule = {
            "detection": {
                "selection": {"username|startswith": "admin"},
                "condition": "selection",
            }
        }
        assert self.evaluate({"username": "admin_jdoe"}, rule)
        assert not self.evaluate({"username": "jdoe"}, rule)

    def test_endswith_modifier(self):
        rule = {
            "detection": {
                "selection": {"process_name|endswith": "mimikatz.exe"},
                "condition": "selection",
            }
        }
        assert self.evaluate({"process_name": "C:\\Tools\\mimikatz.exe"}, rule)
        assert not self.evaluate({"process_name": "explorer.exe"}, rule)

    def test_list_match(self):
        rule = {
            "detection": {
                "selection": {"event_type": ["AUTHENTICATION", "PROCESS_CREATION"]},
                "condition": "selection",
            }
        }
        assert self.evaluate({"event_type": "AUTHENTICATION"}, rule)
        assert self.evaluate({"event_type": "PROCESS_CREATION"}, rule)
        assert not self.evaluate({"event_type": "DNS_QUERY"}, rule)

    def test_null_value(self):
        rule = {
            "detection": {
                "selection": {"source_ip": None},
                "condition": "selection",
            }
        }
        assert self.evaluate({"event_type": "AUTHENTICATION"}, rule)
        assert not self.evaluate({"source_ip": "10.0.0.1"}, rule)

    def test_or_condition(self):
        rule = {
            "detection": {
                "sel1": {"event_type": "AUTHENTICATION"},
                "sel2": {"event_type": "PROCESS_CREATION"},
                "condition": "sel1 or sel2",
            }
        }
        assert self.evaluate({"event_type": "AUTHENTICATION"}, rule)
        assert self.evaluate({"event_type": "PROCESS_CREATION"}, rule)
        assert not self.evaluate({"event_type": "DNS_QUERY"}, rule)

    def test_and_not_condition(self):
        rule = {
            "detection": {
                "selection": {"event_type": "AUTHENTICATION"},
                "exclude": {"status": "success"},
                "condition": "selection and not exclude",
            }
        }
        assert self.evaluate({"event_type": "AUTHENTICATION", "status": "failure"}, rule)
        assert not self.evaluate({"event_type": "AUTHENTICATION", "status": "success"}, rule)

    def test_nested_field(self):
        rule = {
            "detection": {
                "selection": {"event_metadata.source": "Windows"},
                "condition": "selection",
            }
        }
        assert self.evaluate({"event_metadata": {"source": "Windows"}}, rule)
        assert not self.evaluate({"event_metadata": {"source": "Linux"}}, rule)

    def test_regex_modifier(self):
        rule = {
            "detection": {
                "selection": {"process_command_line|regex": r"-c\s+echo"},
                "condition": "selection",
            }
        }
        assert self.evaluate({"process_command_line": "cmd -c echo test"}, rule)


# --- Detection Engine Unit Tests ---

class TestDetectionEngine:
    def setup_method(self):
        from app.engines.detection_engine import _event_to_dict, process_event
        self.process_event = process_event
        self._event_to_dict = _event_to_dict

    def _make_event(self, **kwargs):
        ev = SecurityEvent()
        ev.id = uuid.uuid4()
        ev.event_type = kwargs.get("event_type", "AUTHENTICATION")
        ev.source = kwargs.get("source", "Windows")
        ev.timestamp = kwargs.get("timestamp")
        ev.hostname = kwargs.get("hostname")
        ev.username = kwargs.get("username")
        ev.source_ip = kwargs.get("source_ip")
        ev.destination_ip = kwargs.get("destination_ip")
        ev.action = kwargs.get("action")
        ev.status = kwargs.get("status")
        ev.severity = kwargs.get("severity")
        ev.process_name = kwargs.get("process_name")
        ev.process_command_line = kwargs.get("process_command_line")
        ev.parent_process = kwargs.get("parent_process")
        ev.domain = kwargs.get("domain")
        ev.url = kwargs.get("url")
        ev.raw_event = kwargs.get("raw_event")
        ev.normalized_event = kwargs.get("normalized_event")
        ev.event_metadata = kwargs.get("event_metadata")
        ev.is_simulated = kwargs.get("is_simulated", False)
        ev.source_port = kwargs.get("source_port")
        ev.destination_port = kwargs.get("destination_port")
        ev.file_hash = kwargs.get("file_hash")
        return ev

    def test_brute_force_match(self):
        rule_yaml = """
id: SX-AUTH-001
title: Brute Force Detection
status: stable
severity: medium
logsource:
  category: authentication
detection:
  selection:
    event_type: AUTHENTICATION
    action: logon
    status: failure
  condition: selection
mitre:
  tactic: TA0006
  technique: T1110
"""
        rule = yaml.safe_load(rule_yaml)
        event = self._make_event(event_type="AUTHENTICATION", action="logon", status="failure")
        alerts = self.process_event(event, [rule])
        assert len(alerts) == 1
        assert alerts[0]["rule_id"] == "SX-AUTH-001"

    def test_encoded_powershell(self):
        rule_yaml = """
id: SX-EXEC-001
title: Encoded PowerShell
status: stable
severity: high
logsource:
  category: process_creation
detection:
  selection:
    event_type: PROCESS_CREATION
    process_command_line|contains: -EncodedCommand
  condition: selection
mitre:
  tactic: TA0002
  technique: T1059.001
"""
        rule = yaml.safe_load(rule_yaml)
        event = self._make_event(
            event_type="PROCESS_CREATION",
            process_command_line="powershell -EncodedCommand SQBFAFgA",
        )
        alerts = self.process_event(event, [rule])
        assert len(alerts) == 1
        assert alerts[0]["rule_id"] == "SX-EXEC-001"

    def test_no_match(self):
        rule_yaml = """
id: SX-AUTH-001
title: Brute Force Detection
status: stable
severity: medium
logsource:
  category: authentication
detection:
  selection:
    event_type: AUTHENTICATION
    action: logon
    status: failure
  condition: selection
mitre:
  tactic: TA0006
  technique: T1110
"""
        rule = yaml.safe_load(rule_yaml)
        event = self._make_event(event_type="AUTHENTICATION", action="logon", status="success")
        alerts = self.process_event(event, [rule])
        assert len(alerts) == 0

    def test_multiple_rules_match(self):
        r1 = yaml.safe_load("""
id: SX-AUTH-001
title: Brute Force
status: stable
severity: medium
logsource:
  category: authentication
detection:
  selection:
    event_type: AUTHENTICATION
    action: logon
    status: failure
  condition: selection
mitre:
  tactic: TA0006
  technique: T1110
""")
        r2 = yaml.safe_load("""
id: SX-AUTH-004
title: Unusual Login
status: experimental
severity: low
logsource:
  category: authentication
detection:
  selection:
    event_type: AUTHENTICATION
    action: logon
    status: success
  condition: selection
mitre:
  tactic: TA0006
  technique: T1078
""")
        event = self._make_event(event_type="AUTHENTICATION", action="logon", status="failure")
        alerts = self.process_event(event, [r1, r2])
        assert len(alerts) == 1
        assert alerts[0]["rule_id"] == "SX-AUTH-001"


# --- API Tests ---

@pytest.mark.asyncio
async def test_list_detections_api(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.get(
        "/api/v1/detections/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data
    assert "total" in data


@pytest.mark.asyncio
async def test_create_detection_api(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.post(
        "/api/v1/detections/",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "rule_id": "SX-TEST-API-001",
            "name": "API Test Rule",
            "severity": "high",
            "status": "stable",
            "description": "Created via API test",
            "enabled": True,
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["rule_id"] == "SX-TEST-API-001"
    assert data["enabled"] is True


@pytest.mark.asyncio
async def test_create_detection_duplicate(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    payload = {
        "rule_id": "SX-TEST-DUP",
        "name": "Duplicate Rule",
        "severity": "medium",
        "status": "stable",
    }
    await test_client.post(
        "/api/v1/detections/",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    resp = await test_client.post(
        "/api/v1/detections/",
        headers={"Authorization": f"Bearer {token}"},
        json=payload,
    )
    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_get_detection_by_rule_id(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    await test_client.post(
        "/api/v1/detections/",
        headers={"Authorization": f"Bearer {token}"},
        json={"rule_id": "SX-TEST-GET", "name": "Get Test", "severity": "low", "status": "stable"},
    )
    resp = await test_client.get(
        "/api/v1/detections/SX-TEST-GET",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    assert resp.json()["rule_id"] == "SX-TEST-GET"


@pytest.mark.asyncio
async def test_get_detection_not_found(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.get(
        "/api/v1/detections/SX-NONEXISTENT",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_update_detection(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    await test_client.post(
        "/api/v1/detections/",
        headers={"Authorization": f"Bearer {token}"},
        json={"rule_id": "SX-TEST-UPD", "name": "Original", "severity": "low", "status": "stable"},
    )
    resp = await test_client.put(
        "/api/v1/detections/SX-TEST-UPD",
        headers={"Authorization": f"Bearer {token}"},
        json={"name": "Updated", "severity": "high"},
    )
    assert resp.status_code == 200
    assert resp.json()["name"] == "Updated"
    assert resp.json()["severity"] == "high"


@pytest.mark.asyncio
async def test_detection_status_patch(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    await test_client.post(
        "/api/v1/detections/",
        headers={"Authorization": f"Bearer {token}"},
        json={"rule_id": "SX-TEST-STATUS", "name": "Status Test", "severity": "low", "status": "stable"},
    )
    resp = await test_client.patch(
        "/api/v1/detections/SX-TEST-STATUS/status",
        headers={"Authorization": f"Bearer {token}"},
        json={"status": "testing"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "testing"


@pytest.mark.asyncio
async def test_detection_enable_disable(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    await test_client.post(
        "/api/v1/detections/",
        headers={"Authorization": f"Bearer {token}"},
        json={"rule_id": "SX-TEST-EN", "name": "Enable Test", "severity": "low", "status": "stable", "enabled": True},
    )
    resp = await test_client.put(
        "/api/v1/detections/SX-TEST-EN",
        headers={"Authorization": f"Bearer {token}"},
        json={"enabled": False},
    )
    assert resp.json()["enabled"] is False


# --- Detection Test Endpoint (runs embedded YAML tests) ---

@pytest.mark.asyncio
async def test_detection_test_endpoint(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    rule_yaml = """id: SX-TEST-RUN
title: Test Runner
status: stable
severity: medium
logsource:
  category: authentication
detection:
  selection:
    event_type: AUTHENTICATION
    status: failure
  condition: selection
mitre:
  tactic: TA0006
  technique: T1110
tests:
  - name: Positive test
    event:
      event_type: AUTHENTICATION
      status: failure
    expected: MATCH
  - name: Negative test
    event:
      event_type: AUTHENTICATION
      status: success
    expected: NO_MATCH
"""
    await test_client.post(
        "/api/v1/detections/",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "rule_id": "SX-TEST-RUN",
            "name": "Test Runner",
            "severity": "medium",
            "status": "stable",
            "yaml_content": rule_yaml,
        },
    )
    resp = await test_client.post(
        "/api/v1/detections/SX-TEST-RUN/test",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    results = resp.json()
    assert len(results) == 2
    assert all(r["passed"] for r in results)


# --- Alert API Tests ---

@pytest.mark.asyncio
async def test_list_alerts_api(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.get(
        "/api/v1/alerts/",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data
    assert "total" in data


@pytest.mark.asyncio
async def test_get_alert_not_found(test_client: AsyncClient, test_user):
    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.get(
        f"/api/v1/alerts/{uuid.uuid4()}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_create_event_generates_alert(test_client: AsyncClient, test_user, test_db):
    """Integration test: creating an event matching a rule generates an alert."""
    from app.models.detection import DetectionRule as DRModel

    rule_yaml = """id: SX-INT-TEST
title: Integration Test Rule
status: stable
severity: medium
logsource:
  category: authentication
detection:
  selection:
    event_type: AUTHENTICATION
    status: failure
  condition: selection
mitre:
  tactic: TA0006
  technique: T1110
"""
    rule = DRModel(
        rule_id="SX-INT-TEST",
        name="Integration Test",
        severity="medium",
        status="stable",
        yaml_content=rule_yaml,
        enabled=True,
    )
    test_db.add(rule)
    await test_db.flush()

    token = create_access_token({"sub": str(test_user.id)})
    resp = await test_client.post(
        "/api/v1/events/",
        headers={"Authorization": f"Bearer {token}"},
        json={"event_type": "AUTHENTICATION", "source": "Windows", "status": "failure", "action": "logon"},
    )
    assert resp.status_code == 201

    alert_resp = await test_client.get(
        "/api/v1/alerts/?rule_id=SX-INT-TEST",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert alert_resp.status_code == 200
    data = alert_resp.json()
    assert data["total"] >= 1
    assert data["items"][0]["rule_id"] == "SX-INT-TEST"


# --- Authorization Tests ---

@pytest.mark.asyncio
async def test_detections_auth_required(test_client: AsyncClient):
    resp = await test_client.get("/api/v1/detections/")
    assert resp.status_code in (401, 403)


@pytest.mark.asyncio
async def test_alerts_auth_required(test_client: AsyncClient):
    resp = await test_client.get("/api/v1/alerts/")
    assert resp.status_code in (401, 403)


@pytest.mark.asyncio
async def test_create_detection_admin_only(test_client: AsyncClient, viewer_user):
    token = create_access_token({"sub": str(viewer_user.id)})
    resp = await test_client.post(
        "/api/v1/detections/",
        headers={"Authorization": f"Bearer {token}"},
        json={"rule_id": "SX-AUTH-TEST", "name": "Auth Test", "severity": "low", "status": "stable"},
    )
    assert resp.status_code == 403


# --- Rule Loader Tests ---

@pytest.mark.asyncio
async def test_rule_loader_discovers_rules():
    from app.engines.rule_loader import discover_rule_files, load_all_rules

    detections_root = Path(__file__).parent.parent.parent / "detections"
    if not detections_root.is_dir():
        pytest.skip("detections directory not found")

    files = discover_rule_files(str(detections_root))
    assert len(files) >= 21, f"Expected at least 21 rule files, found {len(files)}"

    rules, errors = load_all_rules(str(detections_root))
    assert len(rules) >= 21
    assert len(errors) == 0, f"Load errors: {errors}"


# --- Detection Engine Against All Real Rules ---

@pytest.mark.asyncio
async def test_all_detections_have_positive_negative_tests():
    import yaml
    from app.engines.evaluator import evaluate
    from app.engines.rule_loader import discover_rule_files

    detections_root = Path(__file__).parent.parent.parent / "detections"
    if not detections_root.is_dir():
        pytest.skip("detections directory not found")

    files = discover_rule_files(str(detections_root))
    assert len(files) >= 21

    failures = []
    for path in files:
        with open(path) as f:
            rule = yaml.safe_load(f)
        tests = rule.get("tests", [])
        for test in tests:
            event = test.get("event", {})
            expected = test.get("expected", "NO_MATCH")
            actual = "MATCH" if evaluate(event, rule) else "NO_MATCH"
            if actual != expected:
                failures.append({
                    "rule": rule.get("id"),
                    "test": test.get("name"),
                    "expected": expected,
                    "actual": actual,
                })

    if failures:
        msg = "\n".join(f"  [{f['rule']}] {f['test']}: expected {f['expected']}, got {f['actual']}" for f in failures)
        pytest.fail(f"Detection test failures:\n{msg}")
