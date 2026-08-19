"""Static triage reports.

The first table belonging to Stage 2. It is keyed by sample and analyzer
version rather than by job, because the analysis is a property of the bytes:
the same file submitted twice deserves one analysis, and an analyzer that
changes deserves a fresh one.

No unique constraint on (sample, analyzer version), deliberately. Re-triage
inserts another row and keeps the earlier one, so history survives; readers ask
for the most recent report rather than the only one.

Existing samples are not backfilled. There is no report for them because none
was ever produced, and inventing an empty one would create a row saying
"analysed, found nothing" about a file nothing has looked at.

Revision ID: 0004
Revises: 0003
Created: v6
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SHA256_LENGTH = 64

# create_type=False for the same reason as in 0001: the explicit create below is
# the only thing that may create the type, or create_table tries as well and the
# second attempt fails.
TRIAGE_STATUS = postgresql.ENUM(
    "complete",
    "partial",
    "failed",
    name="triage_status",
    create_type=False,
)


def upgrade() -> None:
    bind = op.get_bind()
    TRIAGE_STATUS.create(bind, checkfirst=True)

    op.create_table(
        "static_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("sample_sha256", sa.String(length=SHA256_LENGTH), nullable=False),
        sa.Column("analyzer_version", sa.String(length=32), nullable=False),
        sa.Column("status", TRIAGE_STATUS, nullable=False),
        sa.Column("features", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("results", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("failed_analyzers", postgresql.ARRAY(sa.String(length=64)), nullable=False),
        sa.Column("caps_hit", postgresql.ARRAY(sa.String(length=128)), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("app_version", sa.String(length=32), nullable=False),
        # RESTRICT rather than CASCADE: deleting a sample that has been analysed
        # should require saying what happens to the analysis, not silently
        # discard it.
        sa.ForeignKeyConstraint(["sample_sha256"], ["samples.sha256"], ondelete="RESTRICT"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_static_reports_sample_sha256", "static_reports", ["sample_sha256"])
    op.create_index("ix_static_reports_analyzer_version", "static_reports", ["analyzer_version"])
    op.create_index("ix_static_reports_status", "static_reports", ["status"])
    op.create_index("ix_static_reports_created_at", "static_reports", ["created_at"])
    # The lookup the intake path performs on every submission: is there already
    # a report for these bytes at this analyzer version?
    op.create_index(
        "ix_static_reports_sample_version",
        "static_reports",
        ["sample_sha256", "analyzer_version", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_static_reports_sample_version", table_name="static_reports")
    op.drop_index("ix_static_reports_created_at", table_name="static_reports")
    op.drop_index("ix_static_reports_status", table_name="static_reports")
    op.drop_index("ix_static_reports_analyzer_version", table_name="static_reports")
    op.drop_index("ix_static_reports_sample_sha256", table_name="static_reports")
    op.drop_table("static_reports")
    TRIAGE_STATUS.drop(op.get_bind(), checkfirst=True)
