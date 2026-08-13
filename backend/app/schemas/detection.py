import uuid
from datetime import datetime
from typing import Optional

from pydantic import BaseModel


class DetectionRuleCreate(BaseModel):
    rule_id: str
    name: str
    description: Optional[str] = None
    severity: str = "medium"
    status: str = "stable"
    author: Optional[str] = None
    version: int = 1
    category: Optional[str] = None
    yaml_content: Optional[str] = None
    mitre_techniques: Optional[str] = None
    tags: Optional[str] = None
    risk_score: Optional[int] = None
    false_positives: Optional[str] = None
    enabled: bool = True


class DetectionRuleUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    author: Optional[str] = None
    version: Optional[int] = None
    yaml_content: Optional[str] = None
    mitre_techniques: Optional[str] = None
    tags: Optional[str] = None
    risk_score: Optional[int] = None
    false_positives: Optional[str] = None
    enabled: Optional[bool] = None


class DetectionRuleStatusUpdate(BaseModel):
    status: str


class DetectionRuleResponse(BaseModel):
    id: uuid.UUID
    rule_id: str
    name: str
    description: Optional[str] = None
    severity: str
    status: str
    author: Optional[str] = None
    version: int
    category: Optional[str] = None
    yaml_content: Optional[str] = None
    mitre_techniques: Optional[str] = None
    tags: Optional[str] = None
    risk_score: Optional[int] = None
    false_positives: Optional[str] = None
    enabled: bool
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class DetectionListResponse(BaseModel):
    items: list[DetectionRuleResponse]
    total: int
    page: int
    size: int


class DetectionTestResult(BaseModel):
    rule_id: str
    expected: str
    actual: str
    passed: bool
    details: Optional[str] = None
