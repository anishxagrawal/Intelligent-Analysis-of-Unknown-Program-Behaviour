"""Analysis reports - the Stage 6 verdict for a run, with its evidence.

Keyed to the run and the analysis version, insert-only. The dynamic feature
vector, the findings and the verdict are JSONB documents; ``verdict_band`` is
denormalised out of the verdict so "which runs were raised above inconclusive" is
an indexable query. Reuses the existing ``run_outcome`` enum type.

Revision ID: 0008
Revises: 0007
Created: v19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SHA256_LENGTH = 64

#: The run_outcome enum already exists (created in 0005). Referencing it with
#: create_type=False stops Alembic trying to CREATE TYPE a second time.
_RUN_OUTCOME = postgresql.ENUM(
    "completed",
    "timed_out",
    "crashed_on_launch",
    "no_activity_observed",
    "evasion_suspected",
    name="run_outcome",
    create_type=False,
)


def upgrade() -> None:
    op.create_table(
        "analysis_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("sample_sha256", sa.String(length=SHA256_LENGTH), nullable=False),
        sa.Column("analysis_version", sa.String(length=32), nullable=False),
        sa.Column("run_outcome", _RUN_OUTCOME, nullable=True),
        sa.Column("dynamic_features", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("findings", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("verdict", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("verdict_band", sa.String(length=32), nullable=False),
        sa.Column("events_analysed", sa.Integer(), nullable=False),
        sa.Column("stream_truncated", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("app_version", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["run_records.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["sample_sha256"], ["samples.sha256"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_analysis_reports_run_id", "analysis_reports", ["run_id"])
    op.create_index("ix_analysis_reports_sample_sha256", "analysis_reports", ["sample_sha256"])
    op.create_index(
        "ix_analysis_reports_analysis_version", "analysis_reports", ["analysis_version"]
    )
    op.create_index("ix_analysis_reports_run_outcome", "analysis_reports", ["run_outcome"])
    op.create_index("ix_analysis_reports_verdict_band", "analysis_reports", ["verdict_band"])
    op.create_index("ix_analysis_reports_created_at", "analysis_reports", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_analysis_reports_created_at", table_name="analysis_reports")
    op.drop_index("ix_analysis_reports_verdict_band", table_name="analysis_reports")
    op.drop_index("ix_analysis_reports_run_outcome", table_name="analysis_reports")
    op.drop_index("ix_analysis_reports_analysis_version", table_name="analysis_reports")
    op.drop_index("ix_analysis_reports_sample_sha256", table_name="analysis_reports")
    op.drop_index("ix_analysis_reports_run_id", table_name="analysis_reports")
    op.drop_table("analysis_reports")
