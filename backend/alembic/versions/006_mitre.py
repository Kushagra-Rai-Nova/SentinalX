"""Create MITRE tactics, techniques, sub-techniques and detection mappings

Revision ID: 006
Revises: 005
Create Date: 2026-07-31
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision: str = "006"
down_revision: Union[str, None] = "005"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "mitre_tactics",
        sa.Column("id", sa.String(10), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("description", sa.Text, nullable=True),
    )

    op.create_table(
        "mitre_techniques",
        sa.Column("id", sa.String(20), primary_key=True),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text, nullable=True),
        sa.Column(
            "tactic_id", sa.String(10), sa.ForeignKey("mitre_tactics.id", ondelete="CASCADE"), nullable=False
        ),
    )
    op.create_index("ix_mitre_techniques_tactic_id", "mitre_techniques", ["tactic_id"])

    op.create_table(
        "mitre_sub_techniques",
        sa.Column("id", sa.String(30), primary_key=True),
        sa.Column(
            "technique_id", sa.String(20), sa.ForeignKey("mitre_techniques.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text, nullable=True),
    )
    op.create_index("ix_mitre_sub_techniques_technique_id", "mitre_sub_techniques", ["technique_id"])

    op.create_table(
        "detection_mappings",
        sa.Column(
            "id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")
        ),
        sa.Column(
            "detection_id",
            UUID(as_uuid=True),
            sa.ForeignKey("detection_rules.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "tactic_id", sa.String(10), sa.ForeignKey("mitre_tactics.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("technique_id", sa.String(30), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("detection_id", "technique_id", name="uq_detection_mapping"),
    )
    op.create_index("ix_detection_mappings_detection_id", "detection_mappings", ["detection_id"])
    op.create_index("ix_detection_mappings_tactic_id", "detection_mappings", ["tactic_id"])
    op.create_index("ix_detection_mappings_technique_id", "detection_mappings", ["technique_id"])


def downgrade() -> None:
    op.drop_index("ix_detection_mappings_technique_id")
    op.drop_index("ix_detection_mappings_tactic_id")
    op.drop_index("ix_detection_mappings_detection_id")
    op.drop_table("detection_mappings")
    op.drop_index("ix_mitre_sub_techniques_technique_id")
    op.drop_table("mitre_sub_techniques")
    op.drop_index("ix_mitre_techniques_tactic_id")
    op.drop_table("mitre_techniques")
    op.drop_table("mitre_tactics")
