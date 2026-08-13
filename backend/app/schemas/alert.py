import uuid
from datetime import datetime
from typing import Optional

from pydantic import BaseModel


class AlertUpdate(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[uuid.UUID] = None


class AlertAssign(BaseModel):
    assigned_to: uuid.UUID


class AlertEscalate(BaseModel):
    reason: Optional[str] = None


class AlertResponse(BaseModel):
    id: uuid.UUID
    rule_id: str
    event_id: uuid.UUID
    title: str
    description: Optional[str] = None
    severity: str
    risk_score: int
    status: str
    source: Optional[str] = None
    hostname: Optional[str] = None
    username: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    confidence: float
    mitre_tactic: Optional[str] = None
    mitre_technique: Optional[str] = None
    assigned_to: Optional[uuid.UUID] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class AlertListResponse(BaseModel):
    items: list[AlertResponse]
    total: int
    page: int
    size: int
