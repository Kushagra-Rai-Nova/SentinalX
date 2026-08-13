"""Strict output schema for AI-assisted analyses.

The AI must distinguish OBSERVED / INFERRED / RECOMMENDED on every evidence
item, and must never add fields outside this contract. The deterministic
fallback produces the exact same shape.
"""

import uuid
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

Classification = Literal["OBSERVED", "INFERRED", "RECOMMENDED"]


class AiEvidence(BaseModel):
    type: str
    id: Optional[str] = None
    label: str
    classification: Classification = "OBSERVED"
    description: str = ""


class AiTimelineEntry(BaseModel):
    ts: Optional[str] = None
    kind: Literal["event", "alert"] = "event"
    title: str = ""
    event_id: Optional[str] = None
    alert_id: Optional[str] = None
    description: str = ""


class AiMitreFinding(BaseModel):
    tactic: str = ""
    technique: str
    name: str = ""
    classification: Literal["OBSERVED", "INFERRED"] = "OBSERVED"


class AiAttackPathStep(BaseModel):
    step: int
    description: str
    classification: Literal["OBSERVED", "INFERRED"] = "INFERRED"


class AiRecommendedAction(BaseModel):
    action: str
    classification: Literal["RECOMMENDED"] = "RECOMMENDED"


class AiAnalysisResult(BaseModel):
    summary: str
    severity_assessment: str = ""
    timeline: list[AiTimelineEntry] = Field(default_factory=list)
    evidence: list[AiEvidence] = Field(default_factory=list)
    mitre_analysis: list[AiMitreFinding] = Field(default_factory=list)
    possible_attack_path: list[AiAttackPathStep] = Field(default_factory=list)
    recommended_actions: list[AiRecommendedAction] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)


class EvidenceRef(BaseModel):
    type: str
    id: Optional[str] = None


class AiAnalysisResponse(BaseModel):
    id: uuid.UUID
    analysis_type: str
    incident_id: Optional[uuid.UUID] = None
    alert_id: Optional[uuid.UUID] = None
    provider: str
    model: str
    confidence: float
    generated_at: datetime
    result: AiAnalysisResult
    evidence_refs: list[EvidenceRef] = Field(default_factory=list)
    fallback: bool = False
    created_by: Optional[uuid.UUID] = None
    created_at: datetime
