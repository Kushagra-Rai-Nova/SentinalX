"""Response action orchestration (Phase 9).

Approval workflow: SOC analyst requests an action (SOC_L1 standard / SOC_L2
advanced) -> SOC manager approves or rejects -> approved actions execute.
Every transition writes an audit row. Execution is simulated by default; a
real ResponseProvider only runs when explicitly wired in.

Safety: this service never builds or runs a shell command. Providers map an
action onto their own safe integration calls; simulation providers do nothing
but describe the action. AI output is never routed here as an executable.
"""

import uuid
from datetime import datetime, timezone

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.incident import Incident
from app.models.response import ResponseAction
from app.models.user import User
from app.response.providers import (
    ADVANCED_ACTIONS,
    ALL_ACTIONS,
    build_notification_provider,
    build_response_provider,
    build_ticket_provider,
)
from app.services.audit_service import record_audit

EXECUTABLE_STATUSES = ["APPROVED"]


class ResponseActionService:
    def __init__(self, response_provider=None, notification_provider=None, ticket_provider=None):
        self.response_provider = response_provider or build_response_provider()
        self.notification_provider = notification_provider or build_notification_provider()
        self.ticket_provider = ticket_provider or build_ticket_provider()

    @staticmethod
    def can_request(user: User, action_type: str) -> bool:
        if user.role == "ADMIN":
            return True
        if action_type in ADVANCED_ACTIONS:
            return user.role in ("SOC_L2", "SOC_MANAGER")
        return user.role in ("SOC_L1", "SOC_L2", "SOC_MANAGER")

    @staticmethod
    async def get_action_or_404(db: AsyncSession, action_id: uuid.UUID) -> ResponseAction:
        action = (
            await db.execute(select(ResponseAction).where(ResponseAction.id == action_id))
        ).scalar_one_or_none()
        if not action:
            raise HTTPException(status_code=404, detail="Response action not found")
        return action

    async def request_action(
        self,
        db: AsyncSession,
        user: User,
        *,
        incident_id: uuid.UUID,
        action_type: str,
        target: str,
        parameters: dict | None = None,
        simulation_mode: bool = True,
    ) -> ResponseAction:
        if action_type not in ALL_ACTIONS:
            raise HTTPException(status_code=422, detail=f"Unsupported action type: {action_type}")
        if not self.can_request(user, action_type):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Role cannot request this action type",
            )
        incident = (
            await db.execute(select(Incident).where(Incident.id == incident_id))
        ).scalar_one_or_none()
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")
        action = ResponseAction(
            incident_id=incident_id,
            action_type=action_type,
            target=target,
            parameters=parameters,
            status="REQUESTED",
            requested_by=user.id,
            simulation_mode=simulation_mode,
        )
        db.add(action)
        await record_audit(
            db,
            action="response.requested",
            entity_type="response_action",
            entity_id=action.id,
            user_id=user.id,
            details={
                "action_type": action_type,
                "target": target,
                "simulation_mode": simulation_mode,
            },
            incident_id=incident_id,
        )
        return action

    async def approve_action(
        self, db: AsyncSession, action: ResponseAction, user: User
    ) -> ResponseAction:
        if action.status != "REQUESTED":
            raise HTTPException(
                status_code=409, detail=f"Cannot approve action in status {action.status}"
            )
        action.status = "APPROVED"
        action.approved_by = user.id
        await record_audit(
            db,
            action="response.approved",
            entity_type="response_action",
            entity_id=action.id,
            user_id=user.id,
            incident_id=action.incident_id,
        )
        return action

    async def reject_action(
        self, db: AsyncSession, action: ResponseAction, user: User, reason: str = ""
    ) -> ResponseAction:
        if action.status != "REQUESTED":
            raise HTTPException(
                status_code=409, detail=f"Cannot reject action in status {action.status}"
            )
        action.status = "REJECTED"
        await record_audit(
            db,
            action="response.rejected",
            entity_type="response_action",
            entity_id=action.id,
            user_id=user.id,
            details={"reason": reason},
            incident_id=action.incident_id,
        )
        return action

    async def execute_action(
        self, db: AsyncSession, action: ResponseAction, user: User
    ) -> ResponseAction:
        if action.status not in EXECUTABLE_STATUSES:
            raise HTTPException(
                status_code=409, detail=f"Cannot execute action in status {action.status}"
            )
        if action.executed_at is not None or action.status == "EXECUTED":
            raise HTTPException(status_code=409, detail="Action already executed")
        action.status = "EXECUTED"
        action.executed_at = datetime.now(timezone.utc)
        try:
            if action.action_type == "CREATE_TICKET":
                incident = (
                    await db.execute(select(Incident).where(Incident.id == action.incident_id))
                ).scalar_one_or_none()
                result = await self.ticket_provider.create_ticket(incident, action)
            elif action.action_type == "SEND_NOTIFICATION":
                result = await self.notification_provider.send(action)
            else:
                result = await self.response_provider.execute(action)
            action.result = {**result, "simulated": action.simulation_mode}
            await record_audit(
                db,
                action="response.executed",
                entity_type="response_action",
                entity_id=action.id,
                user_id=user.id,
                details={"simulated": action.simulation_mode, "result": action.result},
                incident_id=action.incident_id,
            )
        except Exception as e:
            action.status = "FAILED"
            action.result = {"simulated": action.simulation_mode, "error": str(e)}
            await record_audit(
                db,
                action="response.failed",
                entity_type="response_action",
                entity_id=action.id,
                user_id=user.id,
                details={"error": str(e)},
                success=False,
                incident_id=action.incident_id,
            )
            raise HTTPException(status_code=502, detail=f"Action execution failed: {e}")
        return action
