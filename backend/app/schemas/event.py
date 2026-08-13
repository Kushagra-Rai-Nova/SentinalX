import uuid
from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, model_validator


class EventType(str, Enum):
    AUTHENTICATION = "AUTHENTICATION"
    PROCESS_CREATION = "PROCESS_CREATION"
    FILE_ACTIVITY = "FILE_ACTIVITY"
    NETWORK_CONNECTION = "NETWORK_CONNECTION"
    DNS_QUERY = "DNS_QUERY"
    WEB_REQUEST = "WEB_REQUEST"
    PRIVILEGE_CHANGE = "PRIVILEGE_CHANGE"
    ACCOUNT_CHANGE = "ACCOUNT_CHANGE"
    SERVICE_CHANGE = "SERVICE_CHANGE"
    SCHEDULED_TASK = "SCHEDULED_TASK"
    LOG_CLEAR = "LOG_CLEAR"
    SECURITY_SERVICE_CHANGE = "SECURITY_SERVICE_CHANGE"


class EventCreate(BaseModel):
    # extra="allow" keeps raw vendor fields (EventID, Computer, CommandLine, ...)
    # so the normalizer adapters can map them; model_dump() returns them too.
    model_config = {"extra": "allow"}

    # event_type is derived by the normalizer (Windows adapter maps EventID);
    # defaulted so raw vendor payloads (which lack it) still validate.
    event_type: str = "AUTO"
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    source: str = "manual"
    hostname: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    username: Optional[str] = None
    process_name: Optional[str] = None
    process_command_line: Optional[str] = None
    parent_process: Optional[str] = None
    file_hash: Optional[str] = None
    domain: Optional[str] = None
    url: Optional[str] = None
    action: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    raw_event: Optional[str] = None
    normalized_event: Optional[dict] = None
    event_metadata: Optional[dict] = None
    is_simulated: bool = False

    @model_validator(mode="after")
    def _require_usable_telemetry(self):
        if self.event_type != "AUTO":
            return self
        provided = set(self.model_dump(exclude_unset=True, exclude_none=True).keys())
        if not provided & TELEMETRY_KEYS:
            raise ValueError("event_type is required unless the payload carries vendor telemetry")
        return self


# Keys that count as real telemetry, vs a payload that is just `source`.
TELEMETRY_KEYS = {
    "EventID", "CommandLine", "NewProcessName", "ParentProcessName", "Computer",
    "TargetUserName", "SubjectUserName", "IpAddress", "TargetDomainName",
    "query", "resolved_ip", "url", "status_code", "process_name", "source_ip",
    "destination_ip", "username", "hostname", "action", "status",
    "process_command_line", "file_hash", "domain",
}


class EventResponse(BaseModel):
    id: uuid.UUID
    timestamp: datetime
    event_type: str
    source: str
    hostname: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    username: Optional[str] = None
    process_name: Optional[str] = None
    process_command_line: Optional[str] = None
    parent_process: Optional[str] = None
    file_hash: Optional[str] = None
    domain: Optional[str] = None
    url: Optional[str] = None
    action: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    raw_event: Optional[str] = None
    normalized_event: Optional[dict] = None
    event_metadata: Optional[dict] = None
    is_simulated: bool = False
    created_at: datetime

    model_config = {"from_attributes": True}


class EventListResponse(BaseModel):
    items: list[EventResponse]
    total: int
    page: int
    size: int


class EventSearchParams(BaseModel):
    query: Optional[str] = None
    event_type: Optional[str] = None
    hostname: Optional[str] = None
    username: Optional[str] = None
    source_ip: Optional[str] = None
    severity: Optional[str] = None
    date_from: Optional[datetime] = None
    date_to: Optional[datetime] = None
    page: int = 1
    size: int = 20
