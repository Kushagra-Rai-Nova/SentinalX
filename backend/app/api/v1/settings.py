"""Runtime-tunable platform settings.

Defaults are seeded from the environment config on startup (see seed.py /
main.py). These mirror the config knobs an operator actually changes day to
day; everything else stays in env/`config.py`.
"""

from sqlalchemy import select

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_db, require_admin, require_viewer
from app.models.setting import Setting
from app.models.user import User
from app.schemas.setting import SettingResponse, SettingUpdate

router = APIRouter(prefix="/api/v1/settings", tags=["Settings"])

# Keys shown/editable in the Settings UI, with their defaults.
DEFAULT_SETTINGS: dict[str, str] = {
    "SIMULATION_MODE": "true",
    "AI_PROVIDER": "deterministic",
    "AI_MODEL": "",
    "THREAT_INTEL_EXTERNAL": "false",
    "NOTIFICATION_WEBHOOK_URL": "",
}


def setting_defaults() -> dict[str, str]:
    return dict(DEFAULT_SETTINGS)


async def seed_settings(db: AsyncSession, defaults: dict[str, str] | None = None) -> None:
    """Insert any missing settings, keeping operator-edited values intact."""
    for key, value in (defaults or DEFAULT_SETTINGS).items():
        exists = (await db.execute(select(Setting).where(Setting.key == key))).scalar_one_or_none()
        if not exists:
            db.add(Setting(key=key, value=value))


@router.get("/", response_model=list[SettingResponse])
async def list_settings(
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_viewer),
):
    rows = (await db.execute(select(Setting).order_by(Setting.key))).scalars().all()
    return [
        SettingResponse(key=r.key, value=r.value, updated_at=r.updated_at)
        for r in rows
    ]


@router.put("/{key}", response_model=SettingResponse)
async def update_setting(
    key: str,
    body: SettingUpdate,
    db: AsyncSession = Depends(get_db),
    _: User = Depends(require_admin),
):
    if key not in DEFAULT_SETTINGS:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Unknown setting",
        )
    row = (await db.execute(select(Setting).where(Setting.key == key))).scalar_one_or_none()
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Setting not initialized",
        )
    row.value = body.value
    await db.flush()
    await db.refresh(row)
    return SettingResponse(key=row.key, value=row.value, updated_at=row.updated_at)