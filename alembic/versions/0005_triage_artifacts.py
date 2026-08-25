"""The v10 triage artifacts on a static report.

Adds the three derived artifacts - the static feature vector, the triage signal
and the detonation profile - and the denormalised priority beside them.

All four are nullable, and deliberately so. A report written before v10 has none
of them, and inventing values for it during the migration would be dishonest in
the same way an empty report is: it would claim the v10 rules ran when they did
not. A reader recomputes the artifacts from the stored features for such a row, so
the value is never missing to a caller, only to the row; and the backfill script
fills them in for real when it re-triages.

No analyzer-version bump accompanies this. The artifacts are projections of the
features, not new measurements, so a report's analyzer version is unchanged and
its features are untouched; only the derived columns are added.

Revision ID: 0005
Revises: 0004
Created: v10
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


def upgrade() -> None:
    op.add_column(
        "static_reports",
        sa.Column("feature_vector", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "static_reports",
        sa.Column("triage_signal", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "static_reports",
        sa.Column("detonation_profile", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "static_reports",
        sa.Column("triage_priority", sa.Integer(), nullable=True),
    )
    # Stage 3 orders its queue by priority, so it is indexed even though it is
    # nullable: the rows it will order are the ones that have it.
    op.create_index(
        "ix_static_reports_triage_priority", "static_reports", ["triage_priority"]
    )


def downgrade() -> None:
    op.drop_index("ix_static_reports_triage_priority", table_name="static_reports")
    op.drop_column("static_reports", "triage_priority")
    op.drop_column("static_reports", "detonation_profile")
    op.drop_column("static_reports", "triage_signal")
    op.drop_column("static_reports", "feature_vector")
