import uuid
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field


class HuntQueryRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=2000)
    page: int = Field(1, ge=1)
    size: int = Field(50, ge=1, le=100)
    format: Optional[Literal["json", "csv"]] = None


class HuntResult(BaseModel):
    id: Optional[uuid.UUID] = None
    timestamp: Optional[datetime] = None
    host: Optional[str] = None
    user: Optional[str] = None
    source_ip: Optional[str] = None
    event_type: Optional[str] = None
    process: Optional[str] = None
    command: Optional[str] = None
    severity: Optional[str] = None


class HuntQueryResponse(BaseModel):
    query: str
    items: list[HuntResult]
    total: int
    page: int
    size: int


class SavedHuntCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = None
    query: str = Field(..., min_length=1, max_length=2000)


class SavedHuntResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: Optional[str] = None
    query: str
    created_by: uuid.UUID
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class SavedHuntListResponse(BaseModel):
    items: list[SavedHuntResponse]


class HuntHistoryResponse(BaseModel):
    id: uuid.UUID
    query: str
    result_count: int
    executed_by: Optional[uuid.UUID] = None
    created_at: datetime

    model_config = {"from_attributes": True}


class HuntHistoryListResponse(BaseModel):
    items: list[HuntHistoryResponse]


class CreateDetectionFromHuntRequest(BaseModel):
    name: Optional[str] = Field(None, min_length=1, max_length=255)
    severity: Literal["info", "low", "medium", "high", "critical"] = "medium"
    category: Optional[str] = None
    mitre_tactic: Optional[str] = None
    mitre_techniques: Optional[list[str]] = None
