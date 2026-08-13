import uuid
from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class MitreTacticResponse(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    technique_count: int = 0
    sub_technique_count: int = 0
    detection_count: int = 0
    alert_count: int = 0
    incident_count: int = 0
    coverage_percentage: float = 0.0


class MitreTacticListResponse(BaseModel):
    items: list[MitreTacticResponse]
    total: int


class MitreSubTechniqueResponse(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    detection_count: int = 0
    alert_count: int = 0
    incident_count: int = 0


class MitreTechniqueResponse(BaseModel):
    id: str
    name: str
    description: Optional[str] = None
    tactic_id: str
    detection_count: int = 0
    alert_count: int = 0
    incident_count: int = 0
    sub_techniques: list[MitreSubTechniqueResponse] = Field(default_factory=list)


class MitreTechniqueListResponse(BaseModel):
    items: list[MitreTechniqueResponse]
    total: int


class MitreDetectionRef(BaseModel):
    id: uuid.UUID
    rule_id: str
    name: str
    severity: str
    enabled: bool


class MitreAlertRef(BaseModel):
    id: uuid.UUID
    title: str
    severity: str
    risk_score: int
    created_at: datetime


class MitreIncidentRef(BaseModel):
    id: uuid.UUID
    incident_number: int
    title: str
    risk_score: int
    status: str


class MitreTechniqueDetailResponse(MitreTechniqueResponse):
    detections: list[MitreDetectionRef] = Field(default_factory=list)
    alerts: list[MitreAlertRef] = Field(default_factory=list)
    incidents: list[MitreIncidentRef] = Field(default_factory=list)


class TacticCoverage(BaseModel):
    tactic_id: str
    tactic_name: str
    selected: int
    covered: int
    coverage_percentage: float


class CoverageResponse(BaseModel):
    coverage_percentage: float
    covered_techniques: int
    selected_techniques: int
    covered: list[str] = Field(default_factory=list)
    selected: list[str] = Field(default_factory=list)
    by_tactic: list[TacticCoverage] = Field(default_factory=list)
