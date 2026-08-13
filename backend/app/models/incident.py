import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.models.event import JSONType

INCIDENT_STATUSES = [
    "OPEN", "INVESTIGATING", "CONTAINED", "ERADICATED", "RECOVERED",
    "CLOSED", "FALSE_POSITIVE",
]
INCIDENT_ACTIVE_STATUSES = [
    "OPEN", "INVESTIGATING", "CONTAINED", "ERADICATED", "RECOVERED",
]
ALERT_RELATIONSHIP_TYPES = ["RELATED", "CAUSED_BY", "INDICATOR", "CORRELATED"]


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_number: Mapped[int] = mapped_column(Integer, unique=True, index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    risk_factors: Mapped[Optional[dict]] = mapped_column(JSONType, nullable=True)
    status: Mapped[str] = mapped_column(String(20), default="OPEN", index=True)
    category: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    assigned_to: Mapped[Optional[uuid.UUID]] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    source: Mapped[str] = mapped_column(String(50), default="correlation")
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    containment_status: Mapped[str] = mapped_column(String(20), default="NOT_STARTED")
    eradication_status: Mapped[str] = mapped_column(String(20), default="NOT_STARTED")
    recovery_status: Mapped[str] = mapped_column(String(20), default="NOT_STARTED")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=datetime.now(timezone.utc),
        onupdate=datetime.now(timezone.utc),
    )
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)


class IncidentAlert(Base):
    __tablename__ = "incident_alerts"
    __table_args__ = (UniqueConstraint("alert_id", name="uq_incident_alerts_alert_id"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    incident_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("incidents.id", ondelete="CASCADE"), index=True
    )
    alert_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("alerts.id", ondelete="CASCADE"), index=True
    )
    relationship_type: Mapped[str] = mapped_column(String(20), default="RELATED")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=datetime.now(timezone.utc)
    )
