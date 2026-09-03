"""Differential evasion probe campaigns.

Recorded when a run went silent and the probe re-ran the sample under changed
conditions, one knob at a time. The row keeps which knobs were tried, what each
produced, and which of them woke the sample - the raw trigger profile a later
stage calibrates into an evasion signal.

Keyed to the parent run it investigates and denormalised to the sample. No unique
constraint: a sample can be re-probed and each campaign is kept, so the history of
what each probe found survives.

Revision ID: 0006
Revises: 0005
Created: v12b
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SHA256_LENGTH = 64


def upgrade() -> None:
    op.create_table(
        "evasion_campaigns",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("parent_run_id", sa.Uuid(), nullable=False),
        sa.Column("sample_sha256", sa.String(length=SHA256_LENGTH), nullable=False),
        sa.Column("knobs_tried", postgresql.ARRAY(sa.String(length=32)), nullable=False),
        sa.Column("results", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("woke_under", postgresql.ARRAY(sa.String(length=32)), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("app_version", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(["parent_run_id"], ["run_records.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["sample_sha256"], ["samples.sha256"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_evasion_campaigns_parent_run_id", "evasion_campaigns", ["parent_run_id"])
    op.create_index("ix_evasion_campaigns_sample_sha256", "evasion_campaigns", ["sample_sha256"])
    op.create_index("ix_evasion_campaigns_created_at", "evasion_campaigns", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_evasion_campaigns_created_at", table_name="evasion_campaigns")
    op.drop_index("ix_evasion_campaigns_sample_sha256", table_name="evasion_campaigns")
    op.drop_index("ix_evasion_campaigns_parent_run_id", table_name="evasion_campaigns")
    op.drop_table("evasion_campaigns")
