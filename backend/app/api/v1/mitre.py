import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_soc_l1
from app.models.alert import Alert
from app.models.detection import DetectionRule
from app.models.incident import Incident
from app.models.mitre import MitreSubTechnique, MitreTactic, MitreTechnique
from app.models.user import User
from app.schemas.mitre import (
    CoverageResponse,
    MitreAlertRef,
    MitreDetectionRef,
    MitreIncidentRef,
    MitreSubTechniqueResponse,
    MitreTacticListResponse,
    MitreTacticResponse,
    MitreTechniqueDetailResponse,
    MitreTechniqueListResponse,
    MitreTechniqueResponse,
    TacticCoverage,
)
from app.services.mitre_service import (
    _alert_index,
    _mapped_detections,
    compute_coverage,
    tactic_counts,
    technique_counts,
)

router = APIRouter(prefix="/api/v1/mitre", tags=["MITRE"])


async def _load_techniques_by_tactic(
    db: AsyncSession, tactic_id: str | None = None
) -> list[MitreTechnique]:
    stmt = select(MitreTechnique).order_by(MitreTechnique.id)
    if tactic_id:
        stmt = stmt.where(MitreTechnique.tactic_id == tactic_id)
    return (await db.execute(stmt)).scalars().all()


async def _sub_techniques_for(
    db: AsyncSession, technique_ids: list[str]
) -> dict[str, list[MitreSubTechnique]]:
    if not technique_ids:
        return {}
    rows = (
        await db.execute(
            select(MitreSubTechnique)
            .where(MitreSubTechnique.technique_id.in_(technique_ids))
            .order_by(MitreSubTechnique.id)
        )
    ).scalars().all()
    out: dict[str, list[MitreSubTechnique]] = {}
    for sub in rows:
        out.setdefault(sub.technique_id, []).append(sub)
    return out


async def _technique_response(
    technique: MitreTechnique,
    subs: list[MitreSubTechnique],
    mapped: dict[str, set[uuid.UUID]],
    idx: dict,
) -> MitreTechniqueResponse:
    det, alerts, inc = technique_counts(
        technique.id, [s.id for s in subs], mapped, idx
    )
    return MitreTechniqueResponse(
        id=technique.id,
        name=technique.name,
        description=technique.description,
        tactic_id=technique.tactic_id,
        detection_count=det,
        alert_count=alerts,
        incident_count=inc,
        sub_techniques=[
            MitreSubTechniqueResponse(
                id=s.id,
                name=s.name,
                description=s.description,
                detection_count=technique_counts(s.id, [], mapped, idx)[0],
                alert_count=technique_counts(s.id, [], mapped, idx)[1],
                incident_count=technique_counts(s.id, [], mapped, idx)[2],
            )
            for s in subs
        ],
    )


@router.get("/tactics", response_model=MitreTacticListResponse)
async def list_tactics(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    tactics = (await db.execute(select(MitreTactic).order_by(MitreTactic.id))).scalars().all()
    techniques = (await db.execute(select(MitreTechnique))).scalars().all()
    subs = (await db.execute(select(MitreSubTechnique))).scalars().all()
    mapped = await _mapped_detections(db)
    idx = await _alert_index(db)
    coverage = compute_coverage(mapped)

    by_tactic = {c["tactic_id"]: c for c in coverage["by_tactic"]}
    technique_ids_by_tactic: dict[str, list[str]] = {}
    sub_count_by_tactic: dict[str, int] = {}
    subs_by_parent: dict[str, list[MitreSubTechnique]] = {}
    for t in techniques:
        technique_ids_by_tactic.setdefault(t.tactic_id, []).append(t.id)
    for s in subs:
        subs_by_parent.setdefault(s.technique_id, []).append(s)
        parent = next((t for t in techniques if t.id == s.technique_id), None)
        tactic = parent.tactic_id if parent else ""
        sub_count_by_tactic[tactic] = sub_count_by_tactic.get(tactic, 0) + 1

    items = []
    for tactic in tactics:
        parent_ids = technique_ids_by_tactic.get(tactic.id, [])
        wanted = parent_ids + [
            s.id for p in parent_ids for s in subs_by_parent.get(p, [])
        ]
        det, alerts, inc = tactic_counts(tactic.id, wanted, mapped, idx)
        tc = by_tactic.get(tactic.id)
        items.append(MitreTacticResponse(
            id=tactic.id,
            name=tactic.name,
            description=tactic.description,
            technique_count=len(parent_ids),
            sub_technique_count=sub_count_by_tactic.get(tactic.id, 0),
            detection_count=det,
            alert_count=alerts,
            incident_count=inc,
            coverage_percentage=tc["coverage_percentage"] if tc else 0.0,
        ))
    return MitreTacticListResponse(items=items, total=len(items))


@router.get("/techniques", response_model=MitreTechniqueListResponse)
async def list_techniques(
    tactic_id: str | None = Query(None),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    techniques = await _load_techniques_by_tactic(db, tactic_id)
    subs = await _sub_techniques_for(db, [t.id for t in techniques])
    mapped = await _mapped_detections(db)
    idx = await _alert_index(db)
    items = [await _technique_response(t, subs.get(t.id, []), mapped, idx) for t in techniques]
    return MitreTechniqueListResponse(items=items, total=len(items))


@router.get("/coverage", response_model=CoverageResponse)
async def coverage(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    mapped = await _mapped_detections(db)
    data = compute_coverage(mapped)
    return CoverageResponse(
        coverage_percentage=data["coverage_percentage"],
        covered_techniques=data["covered_techniques"],
        selected_techniques=data["selected_techniques"],
        covered=data["covered"],
        selected=data["selected"],
        by_tactic=[TacticCoverage(**t) for t in data["by_tactic"]],
    )


@router.get("/techniques/{technique_id}", response_model=MitreTechniqueDetailResponse)
async def get_technique(
    technique_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    technique = (
        await db.execute(select(MitreTechnique).where(MitreTechnique.id == technique_id))
    ).scalar_one_or_none()
    sub = (
        await db.execute(select(MitreSubTechnique).where(MitreSubTechnique.id == technique_id))
    ).scalar_one_or_none()
    if not technique and not sub:
        raise HTTPException(status_code=404, detail=f"Unknown MITRE technique '{technique_id}'")

    mapped = await _mapped_detections(db)
    idx = await _alert_index(db)

    if sub:
        det, alerts, inc = technique_counts(sub.id, [], mapped, idx)
        wanted = {sub.id}
    else:
        subs = (
            await db.execute(
                select(MitreSubTechnique).where(MitreSubTechnique.technique_id == technique.id)
            )
        ).scalars().all()
        det, alerts, inc = technique_counts(technique.id, [s.id for s in subs], mapped, idx)
        wanted = {technique.id, *(s.id for s in subs)}

    detection_ids = set()
    for w in wanted:
        detection_ids |= mapped.get(w, set())
    alert_ids = [aid for aid, techs in idx["technique_by_alert"].items() if techs & wanted]
    incident_ids = set()
    for aid in alert_ids:
        incident_ids |= idx["incidents_by_alert"].get(aid, set())

    detections = []
    if detection_ids:
        rows = (
            await db.execute(
                select(DetectionRule)
                .where(DetectionRule.id.in_(detection_ids))
                .order_by(DetectionRule.rule_id)
            )
        ).scalars().all()
        detections = [
            MitreDetectionRef(
                id=r.id, rule_id=r.rule_id, name=r.name, severity=r.severity, enabled=r.enabled
            )
            for r in rows
        ]
    alert_rows = []
    if alert_ids:
        rows = (
            await db.execute(
                select(Alert)
                .where(Alert.id.in_(alert_ids))
                .order_by(Alert.created_at.desc())
                .limit(100)
            )
        ).scalars().all()
        alert_rows = [
            MitreAlertRef(
                id=a.id, title=a.title, severity=a.severity,
                risk_score=a.risk_score, created_at=a.created_at,
            )
            for a in rows
        ]
    incident_rows = []
    if incident_ids:
        rows = (
            await db.execute(
                select(Incident)
                .where(Incident.id.in_(incident_ids))
                .order_by(Incident.created_at.desc())
                .limit(100)
            )
        ).scalars().all()
        incident_rows = [
            MitreIncidentRef(
                id=i.id, incident_number=i.incident_number, title=i.title,
                risk_score=i.risk_score, status=i.status,
            )
            for i in rows
        ]

    if sub:
        return MitreTechniqueDetailResponse(
            id=sub.id,
            name=sub.name,
            description=sub.description,
            tactic_id=technique.tactic_id if technique else "",
            detection_count=det,
            alert_count=alerts,
            incident_count=inc,
            detections=detections,
            alerts=alert_rows,
            incidents=incident_rows,
        )
    sub_responses = [
        MitreSubTechniqueResponse(
            id=s.id, name=s.name, description=s.description,
            detection_count=technique_counts(s.id, [], mapped, idx)[0],
            alert_count=technique_counts(s.id, [], mapped, idx)[1],
            incident_count=technique_counts(s.id, [], mapped, idx)[2],
        )
        for s in subs
    ]
    return MitreTechniqueDetailResponse(
        id=technique.id,
        name=technique.name,
        description=technique.description,
        tactic_id=technique.tactic_id,
        detection_count=det,
        alert_count=alerts,
        incident_count=inc,
        sub_techniques=sub_responses,
        detections=detections,
        alerts=alert_rows,
        incidents=incident_rows,
    )
