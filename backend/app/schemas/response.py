import uuid
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class ResponseActionCreate(BaseModel):
    incident_id: uuid.UUID
    action_type: str
    target: str
    parameters: dict = Field(default_factory=dict)
    simulation_mode: bool = True


class ResponseActionResponse(BaseModel):
    id: uuid.UUID
    incident_id: uuid.UUID
    action_type: str
    target: str
    parameters: Optional[dict] = None
    status: str
    requested_by: Optional[uuid.UUID] = None
    approved_by: Optional[uuid.UUID] = None
    created_at: datetime
    executed_at: Optional[datetime] = None
    result: Optional[dict] = None
    simulation_mode: bool

    model_config = {"from_attributes": True}


class ResponseActionList(BaseModel):
    items: list[ResponseActionResponse]
    total: int


class ActionReject(BaseModel):
    reason: str = ""


class AuditLogResponse(BaseModel):
    id: uuid.UUID
    incident_id: Optional[uuid.UUID] = None
    action: str
    entity_type: str
    entity_id: Optional[str] = None
    user_id: Optional[uuid.UUID] = None
    details: Optional[dict] = None
    success: bool
    created_at: datetime

    model_config = {"from_attributes": True}
