from pathlib import Path

import structlog
import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_admin, require_soc_l1
from app.engines.evaluator import evaluate
from app.engines.rule_loader import load_all_rules, rule_to_db
from app.models.detection import DetectionRule
from app.models.user import User
from app.schemas.detection import (
    DetectionListResponse,
    DetectionRuleCreate,
    DetectionRuleResponse,
    DetectionRuleStatusUpdate,
    DetectionRuleUpdate,
    DetectionTestResult,
)
from app.services.mitre_service import sync_mitre

logger = structlog.get_logger()

router = APIRouter(prefix="/api/v1/detections", tags=["Detections"])


@router.get("/", response_model=DetectionListResponse)
async def list_detections(
    status: str | None = Query(None),
    severity: str | None = Query(None),
    category: str | None = Query(None),
    enabled: bool | None = Query(None),
    page: int = Query(1, ge=1),
    size: int = Query(20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    stmt = select(DetectionRule).order_by(DetectionRule.rule_id)
    count_stmt = select(func.count(DetectionRule.id))

    if status:
        stmt = stmt.where(DetectionRule.status == status)
        count_stmt = count_stmt.where(DetectionRule.status == status)
    if severity:
        stmt = stmt.where(DetectionRule.severity == severity)
        count_stmt = count_stmt.where(DetectionRule.severity == severity)
    if category:
        stmt = stmt.where(DetectionRule.category == category)
        count_stmt = count_stmt.where(DetectionRule.category == category)
    if enabled is not None:
        stmt = stmt.where(DetectionRule.enabled == enabled)
        count_stmt = count_stmt.where(DetectionRule.enabled == enabled)

    total_result = await db.execute(count_stmt)
    total = total_result.scalar() or 0
    stmt = stmt.offset((page - 1) * size).limit(size)
    result = await db.execute(stmt)
    items = result.scalars().all()

    return DetectionListResponse(items=list(items), total=total, page=page, size=size)


@router.post("/", response_model=DetectionRuleResponse, status_code=status.HTTP_201_CREATED)
async def create_detection(
    body: DetectionRuleCreate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    existing = await db.execute(
        select(DetectionRule).where(DetectionRule.rule_id == body.rule_id)
    )
    if existing.scalar_one_or_none():
        raise HTTPException(status_code=409, detail=f"Rule {body.rule_id} already exists")

    rule = DetectionRule(**body.model_dump())
    db.add(rule)
    await db.flush()
    await db.refresh(rule)
    await sync_mitre(db)
    return rule


@router.get("/{rule_id}", response_model=DetectionRuleResponse)
async def get_detection(
    rule_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    result = await db.execute(
        select(DetectionRule).where(DetectionRule.rule_id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    return rule


@router.put("/{rule_id}", response_model=DetectionRuleResponse)
async def update_detection(
    rule_id: str,
    body: DetectionRuleUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    result = await db.execute(
        select(DetectionRule).where(DetectionRule.rule_id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")

    update_data = body.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        setattr(rule, key, value)
    await db.flush()
    await db.refresh(rule)
    return rule


@router.patch("/{rule_id}/status", response_model=DetectionRuleResponse)
async def update_detection_status(
    rule_id: str,
    body: DetectionRuleStatusUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    result = await db.execute(
        select(DetectionRule).where(DetectionRule.rule_id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")

    rule.status = body.status
    await db.flush()
    await db.refresh(rule)
    return rule


@router.post("/{rule_id}/test", response_model=list[DetectionTestResult])
async def test_detection(
    rule_id: str,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_soc_l1),
):
    result = await db.execute(
        select(DetectionRule).where(DetectionRule.rule_id == rule_id)
    )
    rule = result.scalar_one_or_none()
    if not rule:
        raise HTTPException(status_code=404, detail="Detection rule not found")

    if not rule.yaml_content:
        raise HTTPException(status_code=400, detail="Rule has no YAML content to test")

    parsed = yaml.safe_load(rule.yaml_content)

    tests = parsed.get("tests", [])
    if not tests:
        raise HTTPException(status_code=400, detail="Rule has no test cases defined")

    results = []
    for test in tests:
        event_data = test.get("event", {})
        expected = test.get("expected", "NO_MATCH")

        actual = "MATCH" if evaluate(event_data, parsed) else "NO_MATCH"
        passed = actual == expected

        results.append(
            DetectionTestResult(
                rule_id=rule_id,
                expected=expected,
                actual=actual,
                passed=passed,
                details=test.get("name", ""),
            )
        )

    return results


@router.post("/reload", response_model=dict)
async def reload_detections(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    detections_root = Path(__file__).parent.parent.parent.parent.parent / "detections"

    if not detections_root.is_dir():
        raise HTTPException(
            status_code=400,
            detail=f"Detections directory not found: {detections_root}",
        )

    loaded_rules, errors = load_all_rules(str(detections_root))

    count = 0
    for parsed in loaded_rules:
        db_data = rule_to_db(parsed)
        existing = await db.execute(
            select(DetectionRule).where(DetectionRule.rule_id == db_data["rule_id"])
        )
        existing_rule = existing.scalar_one_or_none()
        if existing_rule:
            for key, value in db_data.items():
                setattr(existing_rule, key, value)
        else:
            rule = DetectionRule(**db_data)
            db.add(rule)
        count += 1

    await db.flush()
    sync = await sync_mitre(db)
    return {
        "loaded": count,
        "errors": errors,
        "mitre_mappings": sync["mappings"],
    }
