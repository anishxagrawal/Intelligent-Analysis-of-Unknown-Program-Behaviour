"""Telemetry traces - a run's normalised event stream, retained for replay.

Keyed to the run that produced it. Storing the normalised events means analysis
can be re-run over historical runs without a virtual machine - the replay the
pipeline is built around. A per-run JSONB document rather than typed per-event
rows: replay reads a whole run at a time.

Revision ID: 0007
Revises: 0006
Created: v18
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SHA256_LENGTH = 64


def upgrade() -> None:
    op.create_table(
        "telemetry_traces",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("run_id", sa.Uuid(), nullable=False),
        sa.Column("sample_sha256", sa.String(length=SHA256_LENGTH), nullable=False),
        sa.Column("schema_version", sa.String(length=32), nullable=False),
        sa.Column("events", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("event_count", sa.Integer(), nullable=False),
        sa.Column("duplicates_removed", sa.Integer(), nullable=False),
        sa.Column("dropped", sa.Integer(), nullable=False),
        sa.Column("truncated", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("app_version", sa.String(length=32), nullable=False),
        sa.ForeignKeyConstraint(["run_id"], ["run_records.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["sample_sha256"], ["samples.sha256"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_telemetry_traces_run_id", "telemetry_traces", ["run_id"])
    op.create_index("ix_telemetry_traces_sample_sha256", "telemetry_traces", ["sample_sha256"])
    op.create_index("ix_telemetry_traces_created_at", "telemetry_traces", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_telemetry_traces_created_at", table_name="telemetry_traces")
    op.drop_index("ix_telemetry_traces_sample_sha256", table_name="telemetry_traces")
    op.drop_index("ix_telemetry_traces_run_id", table_name="telemetry_traces")
    op.drop_table("telemetry_traces")
