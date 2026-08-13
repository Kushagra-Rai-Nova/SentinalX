"""Audit trail for response automation (Phase 9).

Every request / approval / rejection / execution / failure writes one row to
the audit_logs table. Keep this service thin: it is the single write path so
the trail stays complete and consistent.
"""

import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.response import AuditLog


async def record_audit(
    db: AsyncSession,
    *,
    action: str,
    entity_type: str,
    entity_id: str | None = None,
    user_id: uuid.UUID | None = None,
    details: dict | None = None,
    success: bool = True,
    incident_id: uuid.UUID | None = None,
) -> AuditLog:
    row = AuditLog(
        incident_id=incident_id,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id) if entity_id else None,
        user_id=user_id,
        details=details,
        success=success,
    )
    db.add(row)
    return row
