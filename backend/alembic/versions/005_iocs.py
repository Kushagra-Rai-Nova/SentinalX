"""Create iocs and ioc_evidence tables

Revision ID: 005
Revises: 004
Create Date: 2026-07-31
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision: str = "005"
down_revision: Union[str, None] = "004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "iocs",
        sa.Column(
            "id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")
        ),
        sa.Column("type", sa.String(20), nullable=False),
        sa.Column("value", sa.String(1024), nullable=False),
        sa.Column("source", sa.String(100), nullable=False, server_default="extraction"),
        sa.Column("confidence", sa.Float, nullable=False, server_default="0.5"),
        sa.Column("severity", sa.String(20), nullable=False, server_default="info"),
        sa.Column("first_seen", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("last_seen", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("malware_family", sa.String(100), nullable=True),
        sa.Column("threat_actor", sa.String(100), nullable=True),
        sa.Column("tags", sa.JSON, nullable=True),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column("is_malicious", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("type", "value", name="uq_iocs_type_value"),
    )
    op.create_index("ix_iocs_type", "iocs", ["type"])
    op.create_index("ix_iocs_value", "iocs", ["value"])
    op.create_index("ix_iocs_is_malicious", "iocs", ["is_malicious"])

    op.create_table(
        "ioc_evidence",
        sa.Column(
            "id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")
        ),
        sa.Column("ioc_id", UUID(as_uuid=True), sa.ForeignKey("iocs.id", ondelete="CASCADE"), nullable=False),
        sa.Column("alert_id", UUID(as_uuid=True), sa.ForeignKey("alerts.id", ondelete="CASCADE"), nullable=True),
        sa.Column("incident_id", UUID(as_uuid=True), sa.ForeignKey("incidents.id", ondelete="CASCADE"), nullable=True),
        sa.Column("source", sa.String(100), nullable=False, server_default="extraction"),
        sa.Column("detail", sa.Text, nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_ioc_evidence_ioc_id", "ioc_evidence", ["ioc_id"])
    op.create_index("ix_ioc_evidence_alert_id", "ioc_evidence", ["alert_id"])
    op.create_index("ix_ioc_evidence_incident_id", "ioc_evidence", ["incident_id"])


def downgrade() -> None:
    op.drop_index("ix_ioc_evidence_incident_id")
    op.drop_index("ix_ioc_evidence_alert_id")
    op.drop_index("ix_ioc_evidence_ioc_id")
    op.drop_table("ioc_evidence")
    op.drop_index("ix_iocs_is_malicious")
    op.drop_index("ix_iocs_value")
    op.drop_index("ix_iocs_type")
    op.drop_table("iocs")
