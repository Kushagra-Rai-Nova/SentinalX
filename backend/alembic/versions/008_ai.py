"""Create AI-assisted analysis storage

Revision ID: 008
Revises: 007
Create Date: 2026-08-01
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision: str = "008"
down_revision: Union[str, None] = "007"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "ai_analyses",
        sa.Column(
            "id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")
        ),
        sa.Column("analysis_type", sa.String(30), nullable=False),
        sa.Column(
            "incident_id",
            UUID(as_uuid=True),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column(
            "alert_id",
            UUID(as_uuid=True),
            sa.ForeignKey("alerts.id", ondelete="CASCADE"),
            nullable=True,
        ),
        sa.Column("provider", sa.String(50), nullable=False),
        sa.Column("model", sa.String(100), nullable=True),
        sa.Column("confidence", sa.Float, nullable=False, server_default="0.5"),
        sa.Column("generated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("result", sa.JSON, nullable=True),
        sa.Column("evidence_refs", sa.JSON, nullable=True),
        sa.Column("fallback", sa.Boolean, nullable=False, server_default=sa.text("false")),
        sa.Column(
            "created_by",
            UUID(as_uuid=True),
            sa.ForeignKey("users.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
    )
    op.create_index("ix_ai_analyses_incident_id", "ai_analyses", ["incident_id"])
    op.create_index("ix_ai_analyses_alert_id", "ai_analyses", ["alert_id"])
    op.create_index("ix_ai_analyses_created_by", "ai_analyses", ["created_by"])


def downgrade() -> None:
    op.drop_index("ix_ai_analyses_created_by")
    op.drop_index("ix_ai_analyses_alert_id")
    op.drop_index("ix_ai_analyses_incident_id")
    op.drop_table("ai_analyses")
