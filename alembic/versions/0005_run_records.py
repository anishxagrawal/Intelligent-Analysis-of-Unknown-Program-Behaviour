"""Detonation run records.

The first table belonging to Stage 3. It records one execution of one sample:
which provider ran it, the profile applied, the artifacts retained, and - the
point of the whole stage - which of the five ``RunOutcome`` states it reached.

Keyed to the job that requested the run and denormalised to the sample, so both
"what happened to this request" and "every run of these bytes" are one query.

No unique constraint: a re-detonation inserts another row and keeps the earlier
one, so the history of what each run produced survives. The ``run_outcome`` enum
type already exists (created in 0001 for the jobs table), so it is referenced
here rather than created.

Revision ID: 0005
Revises: 0004
Created: v11
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SHA256_LENGTH = 64

# create_type=False: the run_outcome type is owned by the jobs table's migration
# and already exists. Referencing it here must not try to create it again.
RUN_OUTCOME = postgresql.ENUM(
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
        "run_records",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("sample_sha256", sa.String(length=SHA256_LENGTH), nullable=False),
        sa.Column("provider", sa.String(length=64), nullable=False),
        sa.Column("provider_version", sa.String(length=64), nullable=False),
        sa.Column("outcome", RUN_OUTCOME, nullable=False),
        sa.Column("profile", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("snapshot_id", sa.String(length=128), nullable=True),
        sa.Column("artifacts", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("failure_reason", sa.String(length=512), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("app_version", sa.String(length=32), nullable=False),
        # RESTRICT on both, matching the rest of the schema: deleting a job or a
        # sample that has been detonated should require saying what happens to the
        # run record, not silently discard it.
        sa.ForeignKeyConstraint(["job_id"], ["jobs.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["sample_sha256"], ["samples.sha256"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_run_records_job_id", "run_records", ["job_id"])
    op.create_index("ix_run_records_sample_sha256", "run_records", ["sample_sha256"])
    op.create_index("ix_run_records_provider", "run_records", ["provider"])
    op.create_index("ix_run_records_outcome", "run_records", ["outcome"])
    op.create_index("ix_run_records_created_at", "run_records", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_run_records_created_at", table_name="run_records")
    op.drop_index("ix_run_records_outcome", table_name="run_records")
    op.drop_index("ix_run_records_provider", table_name="run_records")
    op.drop_index("ix_run_records_sample_sha256", table_name="run_records")
    op.drop_index("ix_run_records_job_id", table_name="run_records")
    op.drop_table("run_records")
    # The run_outcome enum type is left in place: it belongs to the jobs table.
