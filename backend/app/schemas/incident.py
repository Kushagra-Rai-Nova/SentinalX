import uuid
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class IncidentCreate(BaseModel):
    title: str
    description: Optional[str] = None
    severity: str = Field(default="medium")
    status: str = Field(default="OPEN")
    category: Optional[str] = None
    assigned_to: Optional[uuid.UUID] = None
    source: str = Field(default="manual")
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    alert_ids: list[uuid.UUID] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = Field(default=None)
    category: Optional[str] = None
    assigned_to: Optional[uuid.UUID] = None
    containment_status: Optional[str] = None
    eradication_status: Optional[str] = None
    recovery_status: Optional[str] = None


class IncidentAssign(BaseModel):
    assigned_to: uuid.UUID


class IncidentClose(BaseModel):
    reason: Optional[str] = None
    status: str = Field(default="CLOSED")


class MitreTechniqueRef(BaseModel):
    technique_id: str
    name: str = ""


class IncidentResponse(BaseModel):
    id: uuid.UUID
    incident_number: int
    title: str
    description: Optional[str] = None
    severity: str
    risk_score: int
    risk_class: str = "LOW"
    risk_factors: Optional[dict] = None
    status: str
    category: Optional[str] = None
    assigned_to: Optional[uuid.UUID] = None
    source: str
    confidence: float
    containment_status: str
    eradication_status: str
    recovery_status: str
    alert_count: int = 0
    mitre_techniques: list[MitreTechniqueRef] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime
    resolved_at: Optional[datetime] = None

    model_config = {"from_attributes": True}


class IncidentListResponse(BaseModel):
    items: list[IncidentResponse]
    total: int
    page: int
    size: int


class IncidentAlertResponse(BaseModel):
    id: uuid.UUID
    incident_id: uuid.UUID
    alert_id: uuid.UUID
    relationship_type: str
    created_at: datetime

    model_config = {"from_attributes": True}


class TimelineEntry(BaseModel):
    ts: datetime
    kind: str
    title: str
    detail: Optional[str] = None
    alert_id: Optional[uuid.UUID] = None
    event_id: Optional[uuid.UUID] = None


class TimelineResponse(BaseModel):
    items: list[TimelineEntry]


class AttackGraphNode(BaseModel):
    id: str
    type: str
    label: str
    properties: dict = Field(default_factory=dict)


class AttackGraphEdge(BaseModel):
    source: str
    target: str
    relationship: str


class AttackGraphResponse(BaseModel):
    nodes: list[AttackGraphNode]
    edges: list[AttackGraphEdge]
