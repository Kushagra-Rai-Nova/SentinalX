"""Phase 4 tests: correlation engine, risk scoring, incidents API, integration."""

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from app.models.alert import Alert
from app.models.detection import DetectionRule
from app.models.event import SecurityEvent
from app.models.incident import Incident, IncidentAlert
from app.security.auth import create_access_token
from httpx import AsyncClient
from sqlalchemy import select

now = datetime.now(timezone.utc)


def make_alert(**kw) -> Alert:
    a = Alert()
    a.id = kw.get("id", uuid.uuid4())
    a.rule_id = kw.get("rule_id", "SX-AUTH-001")
    a.event_id = kw.get("event_id", uuid.uuid4())
    a.title = kw.get("title", "Brute Force Detection")
    a.description = kw.get("description", "")
    a.severity = kw.get("severity", "medium")
    a.risk_score = kw.get("risk_score", 50)
    a.status = "new"
    a.source = "Windows"
    a.hostname = kw.get("hostname")
    a.username = kw.get("username")
    a.source_ip = kw.get("source_ip")
    a.confidence = kw.get("confidence", 0.5)
    a.mitre_tactic = kw.get("mitre_tactic")
    a.mitre_technique = kw.get("mitre_technique")
    a.created_at = kw.get("created_at", now)
    a.updated_at = a.created_at
    return a


# --- Risk Scoring ---

class TestRiskScorer:
    def test_factor_exposure_and_clamp(self):
        from app.services.risk_scorer import score_incident

        alerts = [
            make_alert(severity="critical", hostname="SRV-DC01", username="administrator",
                       mitre_tactic="TA0006", title="Malicious IOC Connection", rule_id="SX-NET-001"),
            make_alert(severity="high", hostname="SRV-DC01", username="administrator",
                       mitre_tactic="TA0002", title="Encoded PowerShell Command", rule_id="SX-EXEC-001"),
            make_alert(severity="high", hostname="SRV-DC01", username="administrator",
                       mitre_tactic="TA0005", title="Log Clearing Detected", rule_id="SX-EVASION-002"),
            make_alert(severity="high", hostname="SRV-DC01", username="administrator",
                       mitre_tactic="TA0011", title="Malicious IOC Connection", rule_id="SX-NET-001"),
        ]
        r = score_incident(alerts)
        assert set(r["factors"]) == {
            "base_severity", "asset_criticality", "user_privilege", "ioc_reputation",
            "behavioral_anomaly", "correlation_bonus",
        }
        assert sum(r["factors"].values()) >= 100
        assert 0 <= r["risk_score"] <= 100

    def test_classification_boundaries(self):
        from app.services.risk_scorer import risk_class

        assert risk_class(0) == "LOW"
        assert risk_class(29) == "LOW"
        assert risk_class(30) == "MEDIUM"
        assert risk_class(59) == "MEDIUM"
        assert risk_class(60) == "HIGH"
        assert risk_class(79) == "HIGH"
        assert risk_class(80) == "CRITICAL"
        assert risk_class(100) == "CRITICAL"

    def test_single_low_alert_scores_low(self):
        from app.services.risk_scorer import score_incident

        r = score_incident([make_alert(severity="low", hostname="WS-USER-001", username="jdoe")])
        assert r["risk_score"] <= 29
        assert r["risk_class"] == "LOW"

    def test_empty_alerts(self):
        from app.services.risk_scorer import score_incident

        r = score_incident([])
        assert r["risk_score"] == 0
        assert r["risk_class"] == "LOW"


# --- Correlation Engine ---

class TestCorrelationEngine:
    def setup_method(self):
        from app.engines.correlation_engine import correlate
        self.correlate = correlate

    def test_shared_entity_groups_and_matches_brute_force(self):
        alerts = [
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-AUTH-001",
                       title="Brute Force Detection", created_at=now),
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-AUTH-003",
                       title="Successful Login After Repeated Failures", created_at=now + timedelta(seconds=30)),
        ]
        groups = self.correlate(alerts)
        assert len(groups) == 1
        assert len(groups[0][0]) == 2
        assert "brute_force_then_success" in groups[0][1]

    def test_window_separates_alerts(self):
        alerts = [
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-AUTH-001",
                       title="Brute Force Detection", created_at=now),
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-AUTH-003",
                       title="Successful Login After Repeated Failures", created_at=now + timedelta(minutes=10)),
        ]
        assert self.correlate(alerts) == []

    def test_no_shared_entity_no_group(self):
        alerts = [
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-AUTH-001", title="Brute Force Detection"),
            make_alert(username="asmith", hostname="WS-USER-001", rule_id="SX-AUTH-003",
                       title="Successful Login After Repeated Failures"),
        ]
        assert self.correlate(alerts) == []

    def test_no_scenario_no_group(self):
        alerts = [
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-UNREL-1", title="Info Event One"),
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-UNREL-2", title="Info Event Two"),
        ]
        assert self.correlate(alerts) == []

    def test_multi_host_scenario(self):
        alerts = [
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-AUTH-001",
                       title="Brute Force Detection"),
            make_alert(username="jdoe", hostname="WS-USER-001", rule_id="SX-AUTH-001",
                       title="Brute Force Detection"),
        ]
        groups = self.correlate(alerts)
        assert len(groups) == 1
        assert "same_user_multiple_hosts" in groups[0][1]

    def test_suspicious_process_plus_ioc(self):
        alerts = [
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-EXEC-001",
                       title="Encoded PowerShell Command"),
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-NET-001",
                       title="Malicious IOC Connection", mitre_tactic="TA0011"),
        ]
        groups = self.correlate(alerts)
        assert len(groups) == 1
        assert "suspicious_process_plus_ioc" in groups[0][1]

    def test_credential_access_plus_privilege_escalation(self):
        alerts = [
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-CRED-001",
                       title="Credential Dumping", mitre_tactic="TA0006"),
            make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-PRIV-001",
                       title="Privilege Escalation", mitre_tactic="TA0004"),
        ]
        groups = self.correlate(alerts)
        assert len(groups) == 1
        assert "credential_access_privilege_escalation" in groups[0][1]


# --- Incident Service ---

@pytest.mark.asyncio
async def test_attach_alert_dedupes(test_db):
    from app.services.incident_service import attach_alert, next_incident_number

    inc = Incident(incident_number=await next_incident_number(test_db), title="Test", status="OPEN")
    alert = make_alert(username="jdoe", hostname="SRV-DC01")
    test_db.add(inc)
    test_db.add(alert)
    await test_db.flush()

    assert await attach_alert(test_db, inc, alert) is True
    assert await attach_alert(test_db, inc, alert) is False

    links = (await test_db.execute(select(IncidentAlert))).scalars().all()
    assert len(links) == 1
    assert links[0].incident_id == inc.id
    assert links[0].relationship_type == "CORRELATED"


@pytest.mark.asyncio
async def test_merge_incidents_into_oldest(test_db):
    from app.services.incident_service import merge_incidents

    a1 = make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-AUTH-001",
                    title="Brute Force Detection", created_at=now)
    a2 = make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-AUTH-003",
                    title="Successful Login After Repeated Failures", created_at=now + timedelta(seconds=10))
    test_db.add_all([a1, a2])
    await test_db.flush()

    inc1 = Incident(incident_number=1, title="I1", status="OPEN", created_at=now)
    inc2 = Incident(incident_number=2, title="I2", status="OPEN", created_at=now + timedelta(seconds=5))
    test_db.add_all([inc1, inc2])
    await test_db.flush()
    test_db.add_all([
        IncidentAlert(incident_id=inc1.id, alert_id=a1.id),
        IncidentAlert(incident_id=inc2.id, alert_id=a2.id),
    ])
    await test_db.flush()

    kept = await merge_incidents(test_db, [inc1, inc2])
    assert kept.id == inc1.id

    links = (await test_db.execute(select(IncidentAlert))).scalars().all()
    assert len(links) == 2
    assert {link.alert_id for link in links} == {a1.id, a2.id}
    assert all(link.incident_id == inc1.id for link in links)


@pytest.mark.asyncio
async def test_correlate_alert_creates_single_incident(test_db):
    from app.services.incident_service import correlate_alert

    alerts = [
        make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-AUTH-001",
                   title="Brute Force Detection", created_at=now),
        make_alert(username="jdoe", hostname="SRV-DC01", rule_id="SX-AUTH-003",
                   title="Successful Login After Repeated Failures",
                   created_at=now + timedelta(seconds=5)),
    ]
    test_db.add_all(alerts)
    await test_db.flush()

    for a in alerts:
        await correlate_alert(test_db, a)

    incidents = (await test_db.execute(select(Incident))).scalars().all()
    assert len(incidents) == 1
    assert incidents[0].risk_score > 0
    assert incidents[0].risk_factors is not None

    links = (await test_db.execute(select(IncidentAlert))).scalars().all()
    assert len(links) == 2


# --- Incidents API ---

def _auth(user) -> dict:
    return {"Authorization": f"Bearer {create_access_token({'sub': str(user.id)})}"}


@pytest.mark.asyncio
async def test_list_incidents_api(test_client: AsyncClient, test_user):
    resp = await test_client.get("/api/v1/incidents/", headers=_auth(test_user))
    assert resp.status_code == 200
    data = resp.json()
    assert "items" in data and "total" in data


@pytest.mark.asyncio
async def test_create_incident_api(test_client: AsyncClient, test_user):
    resp = await test_client.post(
        "/api/v1/incidents/",
        headers=_auth(test_user),
        json={"title": "Manual Incident", "severity": "high", "category": "lateral-movement"},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["incident_number"] == 1
    assert data["risk_class"] in ("LOW", "MEDIUM", "HIGH", "CRITICAL")


@pytest.mark.asyncio
async def test_get_incident_not_found(test_client: AsyncClient, test_user):
    resp = await test_client.get(f"/api/v1/incidents/{uuid.uuid4()}", headers=_auth(test_user))
    assert resp.status_code == 404


@pytest.mark.asyncio
async def test_patch_and_assign_incident(test_client: AsyncClient, test_user):
    created = (await test_client.post(
        "/api/v1/incidents/", headers=_auth(test_user),
        json={"title": "To Patch"},
    )).json()

    resp = await test_client.patch(
        f"/api/v1/incidents/{created['id']}",
        headers=_auth(test_user),
        json={"severity": "critical", "status": "INVESTIGATING"},
    )
    assert resp.status_code == 200
    assert resp.json()["severity"] == "critical"
    assert resp.json()["status"] == "INVESTIGATING"

    resp = await test_client.post(
        f"/api/v1/incidents/{created['id']}/assign",
        headers=_auth(test_user),
        json={"assigned_to": str(test_user.id)},
    )
    assert resp.status_code == 200
    assert resp.json()["assigned_to"] == str(test_user.id)


@pytest.mark.asyncio
async def test_close_incident_manager_only(test_client: AsyncClient, test_user, viewer_user):
    created = (await test_client.post(
        "/api/v1/incidents/", headers=_auth(test_user),
        json={"title": "To Close"},
    )).json()

    viewer_resp = await test_client.post(
        f"/api/v1/incidents/{created['id']}/close",
        headers=_auth(viewer_user),
        json={},
    )
    assert viewer_resp.status_code == 403

    resp = await test_client.post(
        f"/api/v1/incidents/{created['id']}/close",
        headers=_auth(test_user),
        json={"reason": "contained and remediated"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"] == "CLOSED"
    assert resp.json()["resolved_at"] is not None


@pytest.mark.asyncio
async def test_viewer_forbidden_on_incidents(test_client: AsyncClient, viewer_user):
    resp = await test_client.get("/api/v1/incidents/", headers=_auth(viewer_user))
    assert resp.status_code == 403


@pytest.mark.asyncio
async def test_incidents_auth_required(test_client: AsyncClient):
    resp = await test_client.get("/api/v1/incidents/")
    assert resp.status_code in (401, 403)


@pytest.mark.asyncio
async def test_timeline_and_attack_graph(test_client: AsyncClient, test_user, test_db):
    event1 = SecurityEvent(
        timestamp=now - timedelta(minutes=1), event_type="AUTHENTICATION", source="Windows",
        hostname="SRV-DC01", username="jdoe", source_ip="10.0.0.5", action="logon",
        status="failure", severity="medium",
    )
    event2 = SecurityEvent(
        timestamp=now, event_type="AUTHENTICATION", source="Windows",
        hostname="SRV-DC01", username="jdoe", source_ip="10.0.0.5", action="logon",
        status="success", severity="high",
    )
    test_db.add_all([event1, event2])
    await test_db.flush()

    alert1 = make_alert(rule_id="SX-AUTH-001", event_id=event1.id, username="jdoe",
                        hostname="SRV-DC01", source_ip="10.0.0.5",
                        title="Brute Force Detection", created_at=now)
    alert2 = make_alert(rule_id="SX-AUTH-003", event_id=event2.id, username="jdoe",
                        hostname="SRV-DC01", source_ip="10.0.0.5",
                        title="Successful Login After Repeated Failures",
                        created_at=now + timedelta(seconds=5))
    test_db.add_all([alert1, alert2])
    await test_db.flush()

    inc = Incident(incident_number=1, title="Timeline Test", status="OPEN")
    test_db.add(inc)
    await test_db.flush()
    test_db.add_all([
        IncidentAlert(incident_id=inc.id, alert_id=alert1.id),
        IncidentAlert(incident_id=inc.id, alert_id=alert2.id),
    ])
    await test_db.flush()

    tl = (await test_client.get(f"/api/v1/incidents/{inc.id}/timeline", headers=_auth(test_user))).json()
    kinds = {e["kind"] for e in tl["items"]}
    assert "event" in kinds and "alert" in kinds
    times = [e["ts"] for e in tl["items"]]
    assert times == sorted(times)

    graph = (await test_client.get(f"/api/v1/incidents/{inc.id}/attack-graph", headers=_auth(test_user))).json()
    types = {n["type"] for n in graph["nodes"]}
    assert {"incident", "alert", "user", "host", "ip"} <= types
    assert any(e["relationship"] == "CONTAINS" for e in graph["edges"])


# --- Integration: multi-stage simulator -> one incident, risk > 80 ---

MULTI_STAGE_RULES = [
    {
        "rule_id": "SX-AUTH-001",
        "name": "Brute Force Detection",
        "severity": "medium",
        "yaml": """id: SX-AUTH-001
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
""",
    },
    {
        "rule_id": "SX-AUTH-003",
        "name": "Successful Login After Repeated Failures",
        "severity": "high",
        "yaml": """id: SX-AUTH-003
title: Successful Login After Repeated Failures
status: stable
severity: high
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
  technique: T1110
""",
    },
    {
        "rule_id": "SX-EXEC-001",
        "name": "Encoded PowerShell Command",
        "severity": "high",
        "yaml": """id: SX-EXEC-001
title: Encoded PowerShell Command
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
""",
    },
    {
        "rule_id": "SX-EVASION-002",
        "name": "Log Clearing Detected",
        "severity": "high",
        "yaml": """id: SX-EVASION-002
title: Log Clearing Detected
status: stable
severity: high
logsource:
  category: process_creation
detection:
  selection:
    event_type: LOG_CLEAR
    action: log_clear
  condition: selection
mitre:
  tactic: TA0005
  technique: T1070.001
""",
    },
]


@pytest.mark.asyncio
async def test_multi_stage_simulator_correlates_to_one_incident(
    test_client: AsyncClient, test_user, test_db
):
    """Acceptance: raw multi-stage events -> detections -> alerts -> ONE incident, risk > 80."""
    for r in MULTI_STAGE_RULES:
        test_db.add(DetectionRule(
            rule_id=r["rule_id"], name=r["name"], severity=r["severity"],
            status="stable", yaml_content=r["yaml"], enabled=True,
        ))
    await test_db.flush()

    host = "SRV-DC01"
    user = "jdoe"
    attacker_ip = "185.220.101.42"
    ts = now.isoformat()

    events = []
    for _ in range(5):
        events.append({
            "source": "Windows", "EventID": 4625, "Timestamp": ts,
            "Computer": host, "TargetUserName": user,
            "TargetDomainName": "sentinelx.local", "IpAddress": attacker_ip, "simulated": True,
        })
    events.append({
        "source": "Windows", "EventID": 4624, "Timestamp": ts,
        "Computer": host, "TargetUserName": user,
        "TargetDomainName": "sentinelx.local", "IpAddress": attacker_ip, "simulated": True,
    })
    events.append({
        "source": "Windows", "EventID": 4688, "Timestamp": ts,
        "Computer": host, "SubjectUserName": user,
        "NewProcessName": "powershell.exe",
        "CommandLine": "powershell -EncodedCommand SQBFAFgA", "simulated": True,
    })
    events.append({
        "source": "Windows", "EventID": 1102, "Timestamp": ts,
        "Computer": host, "SubjectUserName": user, "simulated": True,
    })

    resp = await test_client.post("/api/v1/events/bulk", headers=_auth(test_user), json=events)
    assert resp.status_code == 201
    assert resp.json()["ingested"] == 8

    inc_resp = await test_client.get("/api/v1/incidents/", headers=_auth(test_user))
    assert inc_resp.status_code == 200
    incidents = inc_resp.json()["items"]

    assert len(incidents) == 1, f"expected exactly one incident, got {len(incidents)}"
    inc = incidents[0]
    assert inc["risk_score"] > 80, inc
    assert inc["risk_factors"] is not None

    detail = (await test_client.get(f"/api/v1/incidents/{inc['id']}", headers=_auth(test_user))).json()
    assert detail["alert_count"] == 8

    links_resp = (await test_client.get(f"/api/v1/incidents/{inc['id']}/timeline", headers=_auth(test_user))).json()
    alert_ids = [e["alert_id"] for e in links_resp["items"] if e["kind"] == "alert"]
    assert len(alert_ids) == len(set(alert_ids)), "duplicate alert linked to incident"
