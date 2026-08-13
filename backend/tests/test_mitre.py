from app.models.detection import DetectionRule
from app.models.mitre import DetectionMapping, MitreSubTechnique, MitreTactic, MitreTechnique
from app.security.auth import create_access_token
from app.services.mitre_service import (
    compute_coverage,
    load_selected_techniques,
    load_tactics,
    load_techniques,
    rebuild_detection_mappings,
    sync_mitre,
    sync_mitre_data,
    technique_tactic_map,
)
from sqlalchemy import func, select


def _auth(user) -> dict:
    token = create_access_token({"sub": str(user.id)})
    return {"Authorization": f"Bearer {token}"}


BRUTE_FORCE_SELECTION = "    event_type: AUTHENTICATION\n    action: logon\n    status: failure"
MIMIKATZ_SELECTION = "    event_type: PROCESS_CREATION\n    process_name|endswith: mimikatz.exe"


def _rule_yaml(
    rule_id: str, tactic: str, technique: str, selection: str = BRUTE_FORCE_SELECTION
) -> str:
    return (
        f"id: {rule_id}\n"
        f"title: {rule_id}\n"
        f"status: stable\n"
        f"severity: medium\n"
        "logsource:\n"
        "  category: test\n"
        "detection:\n"
        "  selection:\n"
        f"{selection}\n"
        "  condition: selection\n"
        f"mitre:\n"
        f"  tactic: {tactic}\n"
        f"  technique: {technique}\n"
    )


async def _add_rule(
    db, rule_id: str, tactic: str, technique: str, selection: str = BRUTE_FORCE_SELECTION
) -> DetectionRule:
    rule = DetectionRule(
        rule_id=rule_id,
        name=rule_id,
        severity="medium",
        status="stable",
        yaml_content=_rule_yaml(rule_id, tactic, technique, selection),
        enabled=True,
    )
    db.add(rule)
    await db.flush()
    return rule


# ---------- data loading ----------

class TestDataLoading:
    def test_tactics_json_loads_full_catalog(self):
        tactics = load_tactics()
        assert len(tactics) == 14
        ids = {t["id"] for t in tactics}
        assert {"TA0002", "TA0003", "TA0005", "TA0006", "TA0008", "TA0011"} <= ids

    def test_techniques_json_supports_required_ids(self):
        techniques = {}
        for t in load_techniques():
            techniques[t["id"]] = t
            for st in t.get("sub_techniques", []):
                techniques[st["id"]] = st
        required = ["T1110", "T1059", "T1059.001", "T1078", "T1053.005", "T1003"]
        for tid in required:
            assert tid in techniques, f"missing {tid}"
        assert techniques["T1110"]["name"] == "Brute Force"
        assert techniques["T1059.001"]["name"] == "PowerShell"
        assert techniques["T1003.001"]["name"] == "LSASS Memory"
        assert techniques["T1053.005"]["name"] == "Scheduled Task"

    def test_technique_tactics_are_valid(self):
        tactic_ids = {t["id"] for t in load_tactics()}
        for tid, tac in technique_tactic_map().items():
            assert tac in tactic_ids, f"{tid} maps to unknown tactic {tac}"

    def test_selected_techniques_exist_in_catalog(self):
        catalog = {t["id"] for t in load_techniques()}
        for st in technique_tactic_map():
            catalog.add(st)
        selected = load_selected_techniques()
        assert len(selected) > 0
        assert set(selected) <= catalog


# ---------- catalog sync ----------

class TestCatalogSync:
    async def test_sync_mitre_data_is_idempotent(self, test_db):
        await sync_mitre_data(test_db)
        await sync_mitre_data(test_db)
        t = (await test_db.execute(select(func.count(MitreTactic.id)))).scalar()
        n = (await test_db.execute(select(func.count(MitreTechnique.id)))).scalar()
        s = (await test_db.execute(select(func.count(MitreSubTechnique.id)))).scalar()
        assert t == 14
        assert n == 13
        assert s == 9

    async def test_sync_mitre_builds_detection_mappings(self, test_db):
        await _add_rule(test_db, "SX-MT-001", "TA0006", "T1110")
        await _add_rule(test_db, "SX-MT-002", "TA0006", "T1003.001")
        await sync_mitre_data(test_db)
        result = await sync_mitre(test_db)
        assert result["mappings"] == 2

        rows = (await test_db.execute(select(DetectionMapping))).scalars().all()
        assert {m.technique_id for m in rows} == {"T1110", "T1003.001"}
        assert all(m.tactic_id == "TA0006" for m in rows)
        mapped_by_rule = {m.detection_id: m.technique_id for m in rows}
        rules = (await test_db.execute(select(DetectionRule))).scalars().all()
        assert len(mapped_by_rule) == len(rules)
        for rule in rules:
            assert rule.id in mapped_by_rule

    async def test_rebuild_mappings_skips_rules_without_yaml(self, test_db):
        db = test_db
        db.add(DetectionRule(
            rule_id="SX-MT-000", name="no yaml", severity="medium", status="stable", enabled=True
        ))
        await db.flush()
        await sync_mitre_data(db)
        await rebuild_detection_mappings(db)
        count = (await db.execute(select(func.count(DetectionMapping.id)))).scalar()
        assert count == 0


# ---------- detection inheritance ----------

class TestDetectionInheritance:
    async def test_alert_inherits_mitre_metadata(self, test_client, test_db, test_user):
        await _add_rule(test_db, "SX-MT-003", "TA0002", "T1059.001")
        await sync_mitre(test_db)

        resp = await test_client.post("/api/v1/events/", headers=_auth(test_user), json={
            "event_type": "AUTHENTICATION",
            "action": "logon",
            "status": "failure",
            "source": "Windows",
            "hostname": "SRV-TEST",
            "source_ip": "10.0.0.9",
        })
        assert resp.status_code == 201, resp.text

        alerts = (
            await test_client.get("/api/v1/alerts/?size=50", headers=_auth(test_user))
        ).json()["items"]
        mine = [a for a in alerts if a["rule_id"] == "SX-MT-003"]
        assert len(mine) == 1
        assert mine[0]["mitre_tactic"] == "TA0002"
        assert mine[0]["mitre_technique"] == "T1059.001"


# ---------- incident aggregation ----------

class TestIncidentAggregation:
    async def test_incident_aggregates_techniques(self, test_client, test_db, test_user):
        await _add_rule(test_db, "SX-MT-004", "TA0006", "T1110")
        await _add_rule(test_db, "SX-MT-005", "TA0006", "T1003.001", MIMIKATZ_SELECTION)
        await sync_mitre(test_db)

        await test_client.post("/api/v1/events/", headers=_auth(test_user), json={
            "event_type": "AUTHENTICATION", "action": "logon", "status": "failure",
            "source": "Windows", "hostname": "SRV-TEST", "source_ip": "10.0.0.9",
        })
        await test_client.post("/api/v1/events/", headers=_auth(test_user), json={
            "event_type": "PROCESS_CREATION", "process_name": "mimikatz.exe",
            "source": "Windows", "hostname": "SRV-TEST",
        })
        alerts = (
            await test_client.get("/api/v1/alerts/?size=50", headers=_auth(test_user))
        ).json()["items"]
        ids = [a["id"] for a in alerts]
        assert len(ids) == 2

        resp = await test_client.post("/api/v1/incidents/", headers=_auth(test_user), json={
            "title": "MITRE Aggregation Test", "alert_ids": ids,
        })
        assert resp.status_code == 201, resp.text
        incident = resp.json()
        techniques = {t["technique_id"]: t["name"] for t in incident["mitre_techniques"]}
        assert "T1110" in techniques
        assert techniques["T1110"] == "Brute Force"
        assert "T1003.001" in techniques
        assert techniques["T1003.001"] == "LSASS Memory"
        assert "T1003" not in techniques  # exact aggregation, no parent inference


# ---------- coverage ----------

class TestCoverage:
    def test_coverage_is_covered_over_selected(self):
        mapped = {"T1110": {"a"}, "T1003.001": {"b"}}
        coverage = compute_coverage(mapped)
        expected = 2 / len(load_selected_techniques()) * 100
        assert coverage["coverage_percentage"] == round(expected, 1)
        assert coverage["covered_techniques"] == 2
        assert coverage["selected_techniques"] == len(load_selected_techniques())

    def test_coverage_full_when_all_selected_covered(self):
        selected = load_selected_techniques()
        mapped = {tid: {"det"} for tid in selected}
        coverage = compute_coverage(mapped)
        assert coverage["coverage_percentage"] == 100.0
        assert coverage["covered_techniques"] == len(selected)

    def test_coverage_empty_is_zero(self):
        coverage = compute_coverage({})
        assert coverage["coverage_percentage"] == 0.0
        assert coverage["covered_techniques"] == 0


# ---------- API ----------

class TestMitreApi:
    async def _seed(self, test_db):
        await _add_rule(test_db, "SX-MT-010", "TA0006", "T1110")
        await _add_rule(test_db, "SX-MT-011", "TA0006", "T1003.001", MIMIKATZ_SELECTION)
        await sync_mitre(test_db)

    async def _make_alert_and_incident(self, test_client, test_user):
        await test_client.post("/api/v1/events/", headers=_auth(test_user), json={
            "event_type": "AUTHENTICATION", "action": "logon", "status": "failure",
            "source": "Windows", "hostname": "SRV-MITRE", "source_ip": "10.0.0.9",
        })
        await test_client.post("/api/v1/events/", headers=_auth(test_user), json={
            "event_type": "PROCESS_CREATION", "process_name": "mimikatz.exe",
            "source": "Windows", "hostname": "SRV-MITRE",
        })
        alerts = (
            await test_client.get("/api/v1/alerts/?size=50", headers=_auth(test_user))
        ).json()["items"]
        resp = await test_client.post("/api/v1/incidents/", headers=_auth(test_user), json={
            "title": "MITRE API Test", "alert_ids": [a["id"] for a in alerts],
        })
        assert resp.status_code == 201, resp.text

    async def test_tactics_list(self, test_client, test_db, test_user):
        await self._seed(test_db)
        await self._make_alert_and_incident(test_client, test_user)
        resp = await test_client.get("/api/v1/mitre/tactics", headers=_auth(test_user))
        assert resp.status_code == 200
        items = resp.json()["items"]
        assert len(items) == 14
        ta0006 = next(i for i in items if i["id"] == "TA0006")
        assert ta0006["technique_count"] == 3
        assert ta0006["sub_technique_count"] == 1
        assert ta0006["detection_count"] == 2
        assert ta0006["alert_count"] == 2
        assert ta0006["incident_count"] == 1
        assert ta0006["coverage_percentage"] == 50.0

    async def test_techniques_list_and_filter(self, test_client, test_db, test_user):
        await self._seed(test_db)
        resp = await test_client.get("/api/v1/mitre/techniques", headers=_auth(test_user))
        assert resp.status_code == 200
        items = resp.json()["items"]
        assert len(items) == 13
        t1003 = next(t for t in items if t["id"] == "T1003")
        assert len(t1003["sub_techniques"]) == 1
        assert t1003["sub_techniques"][0]["id"] == "T1003.001"

        filtered = await test_client.get(
            "/api/v1/mitre/techniques?tactic_id=TA0006", headers=_auth(test_user)
        )
        assert filtered.status_code == 200
        f_items = filtered.json()["items"]
        assert len(f_items) == 3
        assert all(t["tactic_id"] == "TA0006" for t in f_items)

    async def test_technique_detail(self, test_client, test_db, test_user):
        await self._seed(test_db)
        await self._make_alert_and_incident(test_client, test_user)
        resp = await test_client.get("/api/v1/mitre/techniques/T1003.001", headers=_auth(test_user))
        assert resp.status_code == 200
        detail = resp.json()
        assert detail["name"] == "LSASS Memory"
        assert detail["description"]
        assert detail["detection_count"] == 1
        assert detail["alert_count"] == 1
        assert detail["incident_count"] == 1
        assert [d["rule_id"] for d in detail["detections"]] == ["SX-MT-011"]
        assert len(detail["alerts"]) == 1
        assert len(detail["incidents"]) == 1
        assert detail["incidents"][0]["status"] == "OPEN"

    async def test_technique_detail_unknown_404(self, test_client, test_db, test_user):
        await sync_mitre_data(test_db)
        resp = await test_client.get("/api/v1/mitre/techniques/T9999", headers=_auth(test_user))
        assert resp.status_code == 404

    async def test_coverage_endpoint(self, test_client, test_db, test_user):
        await self._seed(test_db)
        resp = await test_client.get("/api/v1/mitre/coverage", headers=_auth(test_user))
        assert resp.status_code == 200
        body = resp.json()
        assert body["coverage_percentage"] == 12.5
        assert body["covered_techniques"] == 2
        assert body["selected_techniques"] == 16
        assert sorted(body["covered"]) == ["T1003.001", "T1110"]
        by_tactic = {t["tactic_id"]: t for t in body["by_tactic"]}
        assert by_tactic["TA0006"]["coverage_percentage"] == 50.0

    async def test_permissions(self, test_client, test_db, viewer_user):
        await sync_mitre_data(test_db)
        unauth = await test_client.get("/api/v1/mitre/tactics")
        assert unauth.status_code == 401
        forbidden = await test_client.get(
            "/api/v1/mitre/tactics", headers=_auth(viewer_user)
        )
        assert forbidden.status_code == 403
