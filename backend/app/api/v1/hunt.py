import uuid

import structlog
import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_admin, require_soc_l1
from app.engines.hunt_parser import HuntQueryError, parse_query, query_to_detection
from app.models.detection import DetectionRule
from app.models.hunt import HuntHistory, SavedHunt
from app.models.user import User
from app.schemas.detection import DetectionRuleResponse
from app.schemas.hunt import (
    CreateDetectionFromHuntRequest,
    HuntHistoryListResponse,
    HuntQueryRequest,
    HuntQueryResponse,
    SavedHuntCreate,
    SavedHuntListResponse,
    SavedHuntResponse,
)
from app.services.hunt_service import (
    MAX_EXPORT_ROWS,
    hunt_result_json,
    hunt_results_to_csv,
    run_hunt,
)
from app.services.mitre_service import load_tactics, sync_mitre, technique_tactic_map

logger = structlog.get_logger()

router = APIRouter(prefix="/api/v1/hunt", tags=["Hunt"])


async def _record_history(db: AsyncSession, query: str, result_count: int, user: User) -> None:
    db.add(HuntHistory(query=query, result_count=result_count, executed_by=user.id))
    await db.flush()


async def _hunt_export(body: HuntQueryRequest, db: AsyncSession, user: User) -> Response:
    try:
        result = await run_hunt(db, body.query, 1, MAX_EXPORT_ROWS)
    except HuntQueryError as e:
        raise HTTPException(status_code=422, detail=str(e))
    await _record_history(db, body.query, result["total"], user)

    if body.format == "csv":
        content = hunt_results_to_csv(result["items"])
        media_type = "text/csv"
        filename = "hunt-results.csv"
    else:
        content = hunt_result_json(result["items"])
        media_type = "application/json"
        filename = "hunt-results.json"
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/query")
async def hunt_query(
    body: HuntQueryRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_soc_l1),
):
    if body.format:
        return await _hunt_export(body, db, user)

    try:
        result = await run_hunt(db, body.query, body.page, body.size)
    except HuntQueryError as e:
        raise HTTPException(status_code=422, detail=str(e))

    await _record_history(db, body.query, result["total"], user)
    return HuntQueryResponse(query=body.query, **result)


@router.get("/history", response_model=HuntHistoryListResponse)
async def hunt_history(
    limit: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    rows = (
        await db.execute(select(HuntHistory).order_by(HuntHistory.created_at.desc()).limit(limit))
    ).scalars().all()
    return HuntHistoryListResponse(items=list(rows))


@router.post("/save", response_model=SavedHuntResponse, status_code=status.HTTP_201_CREATED)
async def save_hunt(
    body: SavedHuntCreate,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_soc_l1),
):
    try:
        parse_query(body.query)
    except HuntQueryError as e:
        raise HTTPException(status_code=422, detail=str(e))

    hunt = SavedHunt(
        name=body.name, description=body.description, query=body.query, created_by=user.id
    )
    db.add(hunt)
    await db.flush()
    await db.refresh(hunt)
    return hunt


@router.get("/saved", response_model=SavedHuntListResponse)
async def list_saved_hunts(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    rows = (
        await db.execute(select(SavedHunt).order_by(SavedHunt.updated_at.desc()))
    ).scalars().all()
    return SavedHuntListResponse(items=list(rows))


async def _get_saved_hunt_or_404(db: AsyncSession, hunt_id: uuid.UUID) -> SavedHunt:
    result = await db.execute(select(SavedHunt).where(SavedHunt.id == hunt_id))
    hunt = result.scalar_one_or_none()
    if not hunt:
        raise HTTPException(status_code=404, detail="Saved hunt not found")
    return hunt


@router.get("/saved/{hunt_id}", response_model=SavedHuntResponse)
async def get_saved_hunt(
    hunt_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    return await _get_saved_hunt_or_404(db, hunt_id)


@router.delete("/saved/{hunt_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_saved_hunt(
    hunt_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    hunt = await _get_saved_hunt_or_404(db, hunt_id)
    await db.delete(hunt)
    await db.flush()


def _validate_mitre(tactic: str | None, techniques: list[str] | None) -> None:
    if tactic and tactic not in {t["id"] for t in load_tactics()}:
        raise HTTPException(status_code=422, detail=f"Unknown MITRE tactic {tactic!r}")
    known = set(technique_tactic_map())
    for technique in techniques or []:
        if technique not in known:
            raise HTTPException(status_code=422, detail=f"Unknown MITRE technique {technique!r}")


@router.post(
    "/saved/{hunt_id}/create-detection",
    response_model=DetectionRuleResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_detection_from_hunt(
    hunt_id: uuid.UUID,
    body: CreateDetectionFromHuntRequest,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    hunt = await _get_saved_hunt_or_404(db, hunt_id)
    try:
        ast = parse_query(hunt.query)
    except HuntQueryError as e:
        raise HTTPException(status_code=422, detail=f"Saved query no longer parses: {e}")

    _validate_mitre(body.mitre_tactic, body.mitre_techniques)

    rule_id = f"HUNT-{uuid.uuid4().hex[:8]}"
    name = body.name or hunt.name
    try:
        rule_dict = query_to_detection(
            ast,
            rule_id=rule_id,
            title=name,
            severity=body.severity,
            category=body.category,
            mitre_tactic=body.mitre_tactic,
            mitre_techniques=body.mitre_techniques,
        )
    except HuntQueryError as e:
        raise HTTPException(status_code=422, detail=str(e))

    rule = DetectionRule(
        rule_id=rule_id,
        name=name,
        severity=body.severity,
        status="experimental",
        category=body.category,
        yaml_content=yaml.safe_dump(rule_dict, sort_keys=False),
        mitre_techniques=",".join(body.mitre_techniques) if body.mitre_techniques else None,
        enabled=False,
    )
    db.add(rule)
    await db.flush()
    await db.refresh(rule)
    await sync_mitre(db)
    return rule
