import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import DateTime, ForeignKey, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


class MitreTactic(Base):
    __tablename__ = "mitre_tactics"

    id: Mapped[str] = mapped_column(String(10), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class MitreTechnique(Base):
    __tablename__ = "mitre_techniques"

    id: Mapped[str] = mapped_column(String(20), primary_key=True)
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    tactic_id: Mapped[str] = mapped_column(
        String(10), ForeignKey("mitre_tactics.id", ondelete="CASCADE"), index=True
    )


class MitreSubTechnique(Base):
    __tablename__ = "mitre_sub_techniques"

    id: Mapped[str] = mapped_column(String(30), primary_key=True)
    technique_id: Mapped[str] = mapped_column(
        String(20), ForeignKey("mitre_techniques.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class DetectionMapping(Base):
    """Links a detection rule to a MITRE tactic + technique (or sub-technique)."""

    __tablename__ = "detection_mappings"
    __table_args__ = (
        UniqueConstraint("detection_id", "technique_id", name="uq_detection_mapping"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    detection_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("detection_rules.id", ondelete="CASCADE"), index=True
    )
    tactic_id: Mapped[str] = mapped_column(
        String(10), ForeignKey("mitre_tactics.id", ondelete="CASCADE"), index=True
    )
    # ponytail: technique_id is a plain string (no FK) so a row can reference a
    # technique (Txxxx) OR a sub-technique (Txxxx.xxx); integrity is enforced by
    # the service, which only writes ids present in the mitre/ JSON catalog.
    technique_id: Mapped[str] = mapped_column(String(30), index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=datetime.now(timezone.utc)
    )
