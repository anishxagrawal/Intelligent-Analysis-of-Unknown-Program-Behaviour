"""Storing and reloading a run's normalised telemetry.

Insert and look up; nothing updates or deletes a trace. A trace is the retained
record of what a run did, and replay depends on it being exactly what was
collected - so it is written once and read back faithfully, never edited.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.models import TelemetryTrace
from app.telemetry.event import EVENT_SCHEMA_VERSION, Event
from app.telemetry.normalise import NormalisedTrace


async def save_trace(
    session: AsyncSession,
    *,
    run_id: uuid.UUID,
    sample_sha256: str,
    trace: NormalisedTrace,
) -> TelemetryTrace:
    """Add a run's normalised trace to the session. The caller commits."""
    row = TelemetryTrace(
        run_id=run_id,
        sample_sha256=sample_sha256,
        schema_version=EVENT_SCHEMA_VERSION,
        events=[event.model_dump(mode="json") for event in trace.events],
        event_count=len(trace.events),
        duplicates_removed=trace.duplicates_removed,
        dropped=trace.dropped,
        truncated=trace.truncated,
    )
    session.add(row)
    return row


def load_events(trace: TelemetryTrace) -> list[Event]:
    """Reconstruct the events from a stored trace.

    Validated on the way back in: a stored event that does not fit the schema is a
    corruption or a version drift worth failing on, not something to read past.
    """
    return [Event.model_validate(entry) for entry in trace.events]


async def trace_for_run(session: AsyncSession, run_id: uuid.UUID) -> TelemetryTrace | None:
    """The trace for one run, or ``None`` if none was stored."""
    statement = (
        select(TelemetryTrace)
        .where(TelemetryTrace.run_id == run_id)
        .order_by(TelemetryTrace.created_at.desc(), TelemetryTrace.id.desc())
        .limit(1)
    )
    return (await session.execute(statement)).scalars().first()


async def traces_for_sample(session: AsyncSession, sha256: str) -> list[TelemetryTrace]:
    """Every stored trace for these bytes, newest first - the runs replay can revisit."""
    statement = (
        select(TelemetryTrace)
        .where(TelemetryTrace.sample_sha256 == sha256)
        .order_by(TelemetryTrace.created_at.desc(), TelemetryTrace.id.desc())
    )
    return list((await session.execute(statement)).scalars().all())
