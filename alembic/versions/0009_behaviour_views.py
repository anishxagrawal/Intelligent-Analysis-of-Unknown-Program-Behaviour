"""Behaviour views on an analysis report - graph, sequence and embedding.

Three nullable JSONB columns on ``analysis_reports``. Nullable rather than defaulted
because a report written by the v19 engine genuinely has none of them, and an empty
summary would be indistinguishable from an unbuilt one - "the run's graph was empty"
is a fact about the sample, "there is no graph" is a fact about the engine, and the
schema has to keep them apart.

The graph and the sequence are stored as summaries; the embedding is stored whole,
because the similarity index is keyed to exactly those numbers while the other two are
rebuildable from the retained events.

Revision ID: 0009
Revises: 0008
Created: v20
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "analysis_reports",
        sa.Column("graph_summary", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "analysis_reports",
        sa.Column("sequence_summary", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
    )
    op.add_column(
        "analysis_reports",
        sa.Column(
            "behaviour_embedding", postgresql.JSONB(astext_type=sa.Text()), nullable=True
        ),
    )


def downgrade() -> None:
    op.drop_column("analysis_reports", "behaviour_embedding")
    op.drop_column("analysis_reports", "sequence_summary")
    op.drop_column("analysis_reports", "graph_summary")
