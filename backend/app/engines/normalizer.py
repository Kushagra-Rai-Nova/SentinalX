"""
Event normalization engine.

Converts raw security telemetry from various sources into a common schema.
"""

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field


class NormalizedEvent(BaseModel):
    timestamp: datetime
    event_type: str
    source: str
    hostname: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    username: str | None = None
    process_name: str | None = None
    process_command_line: str | None = None
    parent_process: str | None = None
    file_hash: str | None = None
    domain: str | None = None
    url: str | None = None
    action: str | None = None
    status: str | None = None
    severity: str | None = None
    raw_event: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    is_simulated: bool = False


class BaseAdapter:
    source: str = "unknown"

    def normalize(self, raw: dict) -> NormalizedEvent | None:
        raise NotImplementedError


class WindowsAdapter(BaseAdapter):
    source = "Windows"

    def normalize(self, raw: dict) -> NormalizedEvent | None:
        event_id = raw.get("EventID")
        if event_id == 4624:
            return NormalizedEvent(
                timestamp=raw.get("Timestamp", datetime.now(timezone.utc)),
                event_type="AUTHENTICATION",
                source=self.source,
                hostname=raw.get("Computer"),
                source_ip=raw.get("IpAddress"),
                username=raw.get("TargetUserName"),
                domain=raw.get("TargetDomainName"),
                action="logon",
                status="success",
                severity="info",
                metadata={k: v for k, v in raw.items() if k not in ("EventID", "Timestamp", "Computer", "IpAddress", "TargetUserName", "TargetDomainName")},
                is_simulated=raw.get("simulated", False),
            )
        if event_id == 4625:
            return NormalizedEvent(
                timestamp=raw.get("Timestamp", datetime.now(timezone.utc)),
                event_type="AUTHENTICATION",
                source=self.source,
                hostname=raw.get("Computer"),
                source_ip=raw.get("IpAddress"),
                username=raw.get("TargetUserName"),
                domain=raw.get("TargetDomainName"),
                action="logon",
                status="failure",
                severity="medium",
                metadata={k: v for k, v in raw.items() if k not in ("EventID", "Timestamp", "Computer", "IpAddress", "TargetUserName", "TargetDomainName")},
                is_simulated=raw.get("simulated", False),
            )
        if event_id == 4688:
            return NormalizedEvent(
                timestamp=raw.get("Timestamp", datetime.now(timezone.utc)),
                event_type="PROCESS_CREATION",
                source=self.source,
                hostname=raw.get("Computer"),
                username=raw.get("SubjectUserName"),
                process_name=raw.get("NewProcessName"),
                process_command_line=raw.get("CommandLine"),
                parent_process=raw.get("ParentProcessName"),
                action="process_create",
                status="success",
                severity="info",
                metadata={k: v for k, v in raw.items() if k not in ("EventID", "Timestamp", "Computer", "SubjectUserName", "NewProcessName", "CommandLine", "ParentProcessName")},
                is_simulated=raw.get("simulated", False),
            )
        if event_id == 1102:
            return NormalizedEvent(
                timestamp=raw.get("Timestamp", datetime.now(timezone.utc)),
                event_type="LOG_CLEAR",
                source=self.source,
                hostname=raw.get("Computer"),
                username=raw.get("SubjectUserName"),
                action="log_clear",
                status="success",
                severity="high",
                metadata={k: v for k, v in raw.items() if k not in ("EventID", "Timestamp", "Computer", "SubjectUserName")},
                is_simulated=raw.get("simulated", False),
            )
        return None


class LinuxAdapter(BaseAdapter):
    source = "Linux"

    def normalize(self, raw: dict) -> NormalizedEvent | None:
        action_map = {
            "USER_LOGIN": ("logon", "success"),
            "USER_LOGIN_FAILED": ("logon", "failure"),
            "USER_LOGOUT": ("logoff", "success"),
            "SUDO": ("sudo", "success"),
            "USER_CREATED": ("user_create", "success"),
            "USER_DELETED": ("user_delete", "success"),
            "PASSWORD_CHANGED": ("password_change", "success"),
        }
        action, status = action_map.get(raw.get("action"), ("unknown", "unknown"))
        sevs = {"failure": "medium", "user_delete": "high"}
        return NormalizedEvent(
            timestamp=raw.get("Timestamp", datetime.now(timezone.utc)),
            event_type="AUTHENTICATION",
            source=self.source,
            hostname=raw.get("hostname"),
            source_ip=raw.get("source_ip"),
            username=raw.get("username"),
            action=action,
            status=status,
            severity=sevs.get(action, "info"),
            metadata={k: v for k, v in raw.items() if k not in ("Timestamp", "hostname", "source_ip", "username", "action")},
            is_simulated=raw.get("simulated", False),
        )


class AuthenticationAdapter(BaseAdapter):
    source = "Authentication"

    def normalize(self, raw: dict) -> NormalizedEvent | None:
        return NormalizedEvent(
            timestamp=raw.get("Timestamp", datetime.now(timezone.utc)),
            event_type="AUTHENTICATION",
            source=self.source,
            hostname=raw.get("hostname"),
            source_ip=raw.get("source_ip"),
            username=raw.get("username"),
            domain=raw.get("domain"),
            action=raw.get("action", "logon"),
            status=raw.get("status", "unknown"),
            severity=raw.get("severity", "info"),
            metadata={k: v for k, v in raw.items() if k not in ("Timestamp", "hostname", "source_ip", "username", "domain", "action", "status", "severity")},
            is_simulated=raw.get("simulated", False),
        )


class DNSAdapter(BaseAdapter):
    source = "DNS"

    def normalize(self, raw: dict) -> NormalizedEvent | None:
        return NormalizedEvent(
            timestamp=raw.get("Timestamp", datetime.now(timezone.utc)),
            event_type="DNS_QUERY",
            source=self.source,
            hostname=raw.get("hostname"),
            source_ip=raw.get("source_ip"),
            destination_ip=raw.get("resolved_ip"),
            domain=raw.get("query"),
            action="dns_query",
            status=raw.get("status", "success"),
            severity="info",
            metadata={k: v for k, v in raw.items() if k not in ("Timestamp", "hostname", "source_ip", "resolved_ip", "query", "status")},
            is_simulated=raw.get("simulated", False),
        )


class FirewallAdapter(BaseAdapter):
    source = "Firewall"

    def normalize(self, raw: dict) -> NormalizedEvent | None:
        return NormalizedEvent(
            timestamp=raw.get("Timestamp", datetime.now(timezone.utc)),
            event_type="NETWORK_CONNECTION",
            source=self.source,
            hostname=raw.get("hostname"),
            source_ip=raw.get("source_ip"),
            destination_ip=raw.get("destination_ip"),
            source_port=raw.get("source_port"),
            destination_port=raw.get("destination_port"),
            action=raw.get("action", "block"),
            status=raw.get("status", "denied"),
            severity=raw.get("severity", "medium"),
            metadata={k: v for k, v in raw.items() if k not in ("Timestamp", "hostname", "source_ip", "destination_ip", "source_port", "destination_port", "action", "status", "severity")},
            is_simulated=raw.get("simulated", False),
        )


class WebAdapter(BaseAdapter):
    source = "Web"

    def normalize(self, raw: dict) -> NormalizedEvent | None:
        return NormalizedEvent(
            timestamp=raw.get("Timestamp", datetime.now(timezone.utc)),
            event_type="WEB_REQUEST",
            source=self.source,
            hostname=raw.get("hostname"),
            source_ip=raw.get("source_ip"),
            destination_ip=raw.get("destination_ip"),
            url=raw.get("url"),
            action=raw.get("method", "GET"),
            status=str(raw.get("status_code", 200)),
            severity=raw.get("severity", "info"),
            metadata={k: v for k, v in raw.items() if k not in ("Timestamp", "hostname", "source_ip", "destination_ip", "url", "method", "status_code", "severity")},
            is_simulated=raw.get("simulated", False),
        )


class ProcessAdapter(BaseAdapter):
    source = "Process"

    def normalize(self, raw: dict) -> NormalizedEvent | None:
        return NormalizedEvent(
            timestamp=raw.get("Timestamp", datetime.now(timezone.utc)),
            event_type="PROCESS_CREATION",
            source=self.source,
            hostname=raw.get("hostname"),
            username=raw.get("username"),
            process_name=raw.get("process_name"),
            process_command_line=raw.get("command_line"),
            parent_process=raw.get("parent_process"),
            action="process_create",
            status="success",
            severity=raw.get("severity", "info"),
            metadata={k: v for k, v in raw.items() if k not in ("Timestamp", "hostname", "username", "process_name", "command_line", "parent_process", "severity")},
            is_simulated=raw.get("simulated", False),
        )


class Normalizer:
    def __init__(self):
        self._adapters: dict[str, BaseAdapter] = {}
        for cls in BaseAdapter.__subclasses__():
            adapter = cls()
            self._adapters[adapter.source.lower()] = adapter

    def get_adapter(self, source: str) -> BaseAdapter | None:
        return self._adapters.get(source.lower())

    def normalize(self, raw: dict) -> NormalizedEvent:
        source = raw.get("source", "unknown").lower()
        adapter = self._adapters.get(source)
        if adapter:
            result = adapter.normalize(raw)
            if result:
                return result
        return NormalizedEvent(
            timestamp=raw.get("timestamp", raw.get("Timestamp", datetime.now(timezone.utc))),
            event_type=raw.get("event_type", "AUTHENTICATION"),
            source=raw.get("source", "unknown"),
            hostname=raw.get("hostname") or raw.get("Computer"),
            source_ip=raw.get("source_ip") or raw.get("IpAddress"),
            destination_ip=raw.get("destination_ip"),
            source_port=raw.get("source_port"),
            destination_port=raw.get("destination_port"),
            username=raw.get("username") or raw.get("TargetUserName"),
            process_name=raw.get("process_name") or raw.get("NewProcessName"),
            process_command_line=raw.get("command_line") or raw.get("CommandLine"),
            parent_process=raw.get("parent_process") or raw.get("ParentProcessName"),
            file_hash=raw.get("file_hash"),
            domain=raw.get("domain") or raw.get("TargetDomainName"),
            url=raw.get("url"),
            action=raw.get("action", "unknown"),
            status=raw.get("status", "unknown"),
            severity=raw.get("severity", "info"),
            raw_event=raw.get("raw_event"),
            metadata=raw.get("metadata", {}),
            is_simulated=raw.get("simulated", raw.get("is_simulated", False)),
        )


normalizer = Normalizer()
