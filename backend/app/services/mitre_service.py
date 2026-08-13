"""MITRE data loading, catalog seeding, detection mapping and coverage helpers.

All MITRE identifiers live in the central JSON catalog under repo root `mitre/`;
this module is the only place that reads them (no MITRE ids in app code).
"""

import json
import uuid
from collections import defaultdict
from pathlib import Path

import structlog
import yaml
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.detection import DetectionRule
from app.models.incident import IncidentAlert
from app.models.mitre import DetectionMapping, MitreSubTechnique, MitreTactic, MitreTechnique

logger = structlog.get_logger()


def _find_mitre_root() -> Path:
    for parent in Path(__file__).resolve().parents:
        if (parent / "mitre" / "tactics.json").is_file():
            return parent / "mitre"
    raise FileNotFoundError("mitre/ data directory not found (tactics.json missing)")


MITRE_ROOT = _find_mitre_root()


def _load_json(filename: str) -> dict:
    with open(MITRE_ROOT / filename) as f:
        return json.load(f)


def load_tactics() -> list[dict]:
    return _load_json("tactics.json")["tactics"]


def load_techniques() -> list[dict]:
    return _load_json("techniques.json")["techniques"]


def load_selected_techniques() -> list[str]:
    return _load_json("mappings.json")["selected_techniques"]


def technique_tactic_map() -> dict[str, str]:
    """technique/sub-technique id -> tactic id (subs inherit the parent's tactic)."""
    mapping = {}
    for t in load_techniques():
        mapping[t["id"]] = t["tactic_id"]
        for st in t.get("sub_techniques", []):
            mapping[st["id"]] = t["tactic_id"]
    return mapping


async def sync_mitre_data(db: AsyncSession) -> None:
    """Idempotently upsert the MITRE catalog (tactics/techniques/sub-techniques)."""
    for t in load_tactics():
        existing = (
            await db.execute(select(MitreTactic).where(MitreTactic.id == t["id"]))
        ).scalar_one_or_none()
        if existing:
            existing.name = t["name"]
            existing.description = t["description"]
        else:
            db.add(MitreTactic(id=t["id"], name=t["name"], description=t["description"]))
    await db.flush()

    for t in load_techniques():
        technique = (
            await db.execute(select(MitreTechnique).where(MitreTechnique.id == t["id"]))
        ).scalar_one_or_none()
        if technique:
            technique.name = t["name"]
            technique.description = t["description"]
            technique.tactic_id = t["tactic_id"]
        else:
            db.add(MitreTechnique(
                id=t["id"], name=t["name"], description=t["description"], tactic_id=t["tactic_id"]
            ))
        for st in t.get("sub_techniques", []):
            sub = (
                await db.execute(select(MitreSubTechnique).where(MitreSubTechnique.id == st["id"]))
            ).scalar_one_or_none()
            if sub:
                sub.name = st["name"]
                sub.description = st["description"]
                sub.technique_id = t["id"]
            else:
                db.add(MitreSubTechnique(
                    id=st["id"],
                    technique_id=t["id"],
                    name=st["name"],
                    description=st["description"],
                ))
    await db.flush()


async def rebuild_detection_mappings(db: AsyncSession) -> int:
    """Re-derive DetectionMapping rows from every rule's yaml `mitre` block."""
    await db.execute(delete(DetectionMapping))
    rules = (await db.execute(select(DetectionRule))).scalars().all()

    added = 0
    for rule in rules:
        if not rule.yaml_content:
            continue
        try:
            parsed = yaml.safe_load(rule.yaml_content)
        except Exception:
            continue
        if not isinstance(parsed, dict):
            continue
        mitre = parsed.get("mitre", {})
        tactic_id = mitre.get("tactic")
        techniques = mitre.get("technique", [])
        if isinstance(techniques, str):
            techniques = [techniques]
        if not tactic_id or not techniques:
            continue
        for technique_id in techniques:
            db.add(DetectionMapping(
                detection_id=rule.id, tactic_id=tactic_id, technique_id=technique_id
            ))
            added += 1
    await db.flush()
    return added


async def sync_mitre(db: AsyncSession) -> dict:
    """Seed the catalog and rebuild detection mappings in one call."""
    await sync_mitre_data(db)
    mappings = await rebuild_detection_mappings(db)
    return {"mappings": mappings}


def _technique_ids(csv_value: str | None) -> set[str]:
    if not csv_value:
        return set()
    return {t.strip() for t in csv_value.split(",") if t.strip()}


async def _mapped_detections(db: AsyncSession) -> dict[str, set[uuid.UUID]]:
    """technique_id -> set of enabled detection ids mapped to it."""
    rows = await db.execute(
        select(DetectionMapping.technique_id, DetectionMapping.detection_id)
        .join(DetectionRule, DetectionRule.id == DetectionMapping.detection_id)
        .where(DetectionRule.enabled.is_(True))
    )
    out: dict[str, set[uuid.UUID]] = defaultdict(set)
    for technique_id, detection_id in rows.all():
        out[technique_id].add(detection_id)
    return out


async def _alert_index(db: AsyncSession) -> dict:
    """Load alert technique/tactic ids and incident links once for in-memory counts."""
    alert_rows = (await db.execute(
        select(Alert.id, Alert.mitre_technique, Alert.mitre_tactic)
    )).all()
    technique_by_alert: dict[uuid.UUID, set[str]] = {}
    tactic_by_alert: dict[uuid.UUID, str] = {}
    for alert_id, technique_csv, tactic in alert_rows:
        technique_by_alert[alert_id] = _technique_ids(technique_csv)
        tactic_by_alert[alert_id] = tactic or ""
    incident_rows = (await db.execute(
        select(IncidentAlert.alert_id, IncidentAlert.incident_id)
    )).all()
    incidents_by_alert: dict[uuid.UUID, set[uuid.UUID]] = defaultdict(set)
    for alert_id, incident_id in incident_rows:
        incidents_by_alert[alert_id].add(incident_id)
    return {
        "technique_by_alert": technique_by_alert,
        "tactic_by_alert": tactic_by_alert,
        "incidents_by_alert": incidents_by_alert,
    }


def technique_counts(
    technique_id: str,
    sub_technique_ids: list[str],
    mapped: dict[str, set[uuid.UUID]],
    idx: dict,
) -> tuple[int, int, int]:
    """(detection_count, alert_count, incident_count) for a technique + its subs."""
    wanted = {technique_id, *sub_technique_ids}
    detection_ids: set[uuid.UUID] = set()
    for w in wanted:
        detection_ids |= mapped.get(w, set())
    matching_alerts = [
        aid for aid, techs in idx["technique_by_alert"].items() if techs & wanted
    ]
    incident_ids: set[uuid.UUID] = set()
    for aid in matching_alerts:
        incident_ids |= idx["incidents_by_alert"].get(aid, set())
    return len(detection_ids), len(matching_alerts), len(incident_ids)


def tactic_counts(
    tactic_id: str,
    technique_ids: list[str],
    mapped: dict[str, set[uuid.UUID]],
    idx: dict,
) -> tuple[int, int, int]:
    """(detection_count, alert_count, incident_count) for a tactic."""
    wanted = set(technique_ids)
    detection_ids: set[uuid.UUID] = set()
    for w in wanted:
        detection_ids |= mapped.get(w, set())
    matching_alerts = [
        aid for aid, tactic in idx["tactic_by_alert"].items() if tactic == tactic_id
    ]
    incident_ids: set[uuid.UUID] = set()
    for aid in matching_alerts:
        incident_ids |= idx["incidents_by_alert"].get(aid, set())
    return len(detection_ids), len(matching_alerts), len(incident_ids)


def compute_coverage(mapped: dict[str, set[uuid.UUID]]) -> dict:
    """Coverage = covered selected techniques / selected techniques * 100."""
    selected = load_selected_techniques()
    covered = sorted(tid for tid in selected if mapped.get(tid))
    pct = round(len(covered) / len(selected) * 100, 1) if selected else 0.0

    tactic_of = technique_tactic_map()
    by_tactic = {}
    for tid in selected:
        by_tactic.setdefault(tactic_of.get(tid, ""), {"selected": 0, "covered": 0})
        by_tactic[tactic_of.get(tid, "")]["selected"] += 1
        if tid in covered:
            by_tactic[tactic_of.get(tid, "")]["covered"] += 1

    tactic_names = {t["id"]: t["name"] for t in load_tactics()}
    tactic_coverage = [
        {
            "tactic_id": tid,
            "tactic_name": tactic_names.get(tid, tid),
            "selected": v["selected"],
            "covered": v["covered"],
            "coverage_percentage": round(v["covered"] / v["selected"] * 100, 1)
            if v["selected"]
            else 0.0,
        }
        for tid, v in sorted(by_tactic.items())
    ]
    return {
        "coverage_percentage": pct,
        "covered_techniques": len(covered),
        "selected_techniques": len(selected),
        "covered": covered,
        "selected": selected,
        "by_tactic": tactic_coverage,
    }


async def incident_mitre_techniques(db: AsyncSession, incident_id: uuid.UUID) -> list[dict]:
    """Aggregate distinct MITRE technique/sub-technique ids from an incident's alerts."""
    alert_rows = (
        await db.execute(
            select(Alert.mitre_technique)
            .join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
            .where(IncidentAlert.incident_id == incident_id)
        )
    ).all()
    ids: set[str] = set()
    for (csv_value,) in alert_rows:
        ids |= _technique_ids(csv_value)
    if not ids:
        return []

    technique_rows = (
        await db.execute(
            select(MitreTechnique.id, MitreTechnique.name).where(
                MitreTechnique.id.in_(ids)
            )
        )
    ).all()
    sub_rows = (
        await db.execute(
            select(MitreSubTechnique.id, MitreSubTechnique.name).where(
                MitreSubTechnique.id.in_(ids)
            )
        )
    ).all()
    names = {**{tid: name for tid, name in technique_rows},
             **{sid: name for sid, name in sub_rows}}
    return [{"technique_id": tid, "name": names.get(tid, "")} for tid in sorted(ids)]
