import uuid
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field

from app.models.ioc import IOC_SEVERITIES, IOC_TYPES


class IocCreate(BaseModel):
    type: str
    value: str = Field(min_length=1, max_length=1024)
    source: str = Field(default="manual", max_length=100)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    severity: str = Field(default="info")
    malware_family: Optional[str] = None
    threat_actor: Optional[str] = None
    tags: list[str] = Field(default_factory=list)
    description: Optional[str] = None
    is_malicious: bool = False

    def validate_type(self) -> None:
        if self.type not in IOC_TYPES:
            raise ValueError(f"invalid IOC type '{self.type}', expected one of {IOC_TYPES}")
        if self.severity not in IOC_SEVERITIES:
            raise ValueError(f"invalid severity '{self.severity}'")


class IocEnrichRequest(BaseModel):
    type: str
    value: str = Field(min_length=1, max_length=1024)

    def validate_type(self) -> None:
        if self.type not in IOC_TYPES:
            raise ValueError(f"invalid IOC type '{self.type}', expected one of {IOC_TYPES}")


class IocResponse(BaseModel):
    id: uuid.UUID
    type: str
    value: str
    source: str
    confidence: float
    severity: str
    first_seen: datetime
    last_seen: datetime
    malware_family: Optional[str] = None
    threat_actor: Optional[str] = None
    tags: Optional[list] = None
    description: Optional[str] = None
    is_malicious: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class IocListResponse(BaseModel):
    items: list[IocResponse]
    total: int
    page: int
    size: int


class RelatedAlertRef(BaseModel):
    id: uuid.UUID
    title: str
    rule_id: str
    severity: str
    risk_score: int
    hostname: Optional[str] = None
    username: Optional[str] = None
    created_at: datetime


class RelatedIncidentRef(BaseModel):
    id: uuid.UUID
    incident_number: int
    title: str
    risk_score: int
    status: str


class IocTimelineEntry(BaseModel):
    ts: datetime
    kind: str
    title: str
    detail: Optional[str] = None
    alert_id: Optional[uuid.UUID] = None
    incident_id: Optional[uuid.UUID] = None
    source: Optional[str] = None


class IocDetailResponse(IocResponse):
    related_alerts: list[RelatedAlertRef] = Field(default_factory=list)
    related_incidents: list[RelatedIncidentRef] = Field(default_factory=list)
    related_hosts: list[str] = Field(default_factory=list)
    timeline: list[IocTimelineEntry] = Field(default_factory=list)
