"""Replay - running analysis over recorded runs, without a virtual machine.

Detonation is expensive and VM-bound; analysis is cheap and repeatable. Because a
run's normalised events are retained (v18's store), an analysis can be run over
them again at any time - a new rule pack over every historical run, a new feature
extractor over last month's samples - without re-detonating a single one. That
decoupling is the reason the telemetry store exists.

An analysis here is just a function from a list of events to some result. This
module carries the mechanism - fetch a stored trace, hand its events to the
function - and one trivial analysis, a behaviour summary, to exercise it. The real
analyses (feature extraction, the behaviour graph, detection) are Stage 6; replay
is what lets them be applied to history the moment they exist.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import TypeVar

from sqlalchemy.ext.asyncio import AsyncSession

from app.telemetry.event import Event
from app.telemetry.store import load_events, trace_for_run, traces_for_sample

#: An analysis is anything that reduces a run's events to a result.
T = TypeVar("T")
Analysis = Callable[[list[Event]], T]


def replay_events(events: list[Event], analysis: Analysis[T]) -> T:
    """Run ``analysis`` over an event stream. The seam every replay goes through."""
    return analysis(events)


async def replay_run(
    session: AsyncSession, run_id: uuid.UUID, analysis: Analysis[T]
) -> T | None:
    """Run ``analysis`` over one recorded run's events, or ``None`` if it has no trace.

    No provider, no machine: the events come from the store. This is a re-analysis
    of something already run, which is the whole point.
    """
    trace = await trace_for_run(session, run_id)
    if trace is None:
        return None
    return replay_events(load_events(trace), analysis)


async def replay_sample(
    session: AsyncSession, sha256: str, analysis: Analysis[T]
) -> list[T]:
    """Run ``analysis`` over every recorded run of a sample, newest first."""
    return [
        replay_events(load_events(trace), analysis)
        for trace in await traces_for_sample(session, sha256)
    ]


def summarise_events(events: list[Event]) -> dict[str, object]:
    """A behaviour summary - the example analysis, and a genuinely useful one.

    Counts by sensor, the most frequent actions, and the run's span. It is
    descriptive, like everything before Stage 6: it says what was seen, not what it
    means.
    """
    by_sensor: dict[str, int] = {}
    by_action: dict[str, int] = {}
    for event in events:
        by_sensor[event.sensor.value] = by_sensor.get(event.sensor.value, 0) + 1
        by_action[event.action] = by_action.get(event.action, 0) + 1

    timestamps = [event.ts for event in events]
    return {
        "event_count": len(events),
        "by_sensor": by_sensor,
        "by_action": by_action,
        "duration": (max(timestamps) - min(timestamps)) if timestamps else 0.0,
    }
