"""Collection and normalisation - many event sources into one clean stream.

A run produces events from several places at once: the in-VM sensor agent, the
simulated internet, and whatever the orchestrator itself recorded. They arrive
interleaved, sometimes double-reported by overlapping sensors, and - for a busy
sample - in volumes that would swamp anything downstream. Normalisation turns that
into the single ordered stream every later stage reads.

Three things it does, and one it refuses:

**One order.** All sources are merged and sorted into a single, deterministic
timeline, so "what happened, in sequence" has one answer regardless of which source
reported what first.

**No duplicates.** Two sensors reporting the same event once each is one event. The
count of what was collapsed is kept, because "we saw this twice" is itself a fact.

**A bound.** A hostile or merely chatty sample can emit events without limit, so the
stream is capped and the number dropped is recorded - a truncated stream that says
so, never a silent one.

**It does not judge, and it does not enrich yet.** Normalisation orders and
deduplicates; it adds no opinion. Context enrichment (threat-intel matches and the
like) needs external data and is deferred to its own version rather than half-built
here.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from app.telemetry.event import Event

#: Most events kept from one run after dedup. A bound rather than a tuning knob:
#: the events originate, ultimately, from an untrusted sample, so an unbounded
#: stream is a way to exhaust the collector.
DEFAULT_MAX_EVENTS = 200_000


@dataclass(frozen=True, slots=True)
class NormalisedTrace:
    """One run's events, merged, ordered and deduplicated, with what that cost.

    ``duplicates_removed`` and ``dropped`` are recorded rather than hidden: a reader
    must be able to tell a complete stream from one that was collapsed or capped,
    because a truncated trace read as whole is the quiet dishonesty this project
    exists to avoid.
    """

    events: list[Event]
    duplicates_removed: int = 0
    dropped: int = 0
    truncated: bool = False

    #: Extra fields kept for forward compatibility with enrichment, which adds
    #: context without changing the shape.
    context: dict[str, object] = field(default_factory=dict)


def normalise_events(
    *sources: Iterable[Event], max_events: int = DEFAULT_MAX_EVENTS
) -> NormalisedTrace:
    """Merge event sources into one ordered, deduplicated, bounded stream."""
    merged = [event for source in sources for event in source]
    merged.sort(key=_sort_key)

    seen: set[str] = set()
    deduped: list[Event] = []
    duplicates_removed = 0
    for event in merged:
        key = event.model_dump_json()
        if key in seen:
            duplicates_removed += 1
            continue
        seen.add(key)
        deduped.append(event)

    dropped = 0
    truncated = False
    if len(deduped) > max_events:
        dropped = len(deduped) - max_events
        deduped = deduped[:max_events]
        truncated = True

    return NormalisedTrace(
        events=deduped,
        duplicates_removed=duplicates_removed,
        dropped=dropped,
        truncated=truncated,
    )


def _sort_key(event: Event) -> tuple[float, str, str, str, int]:
    """A total, deterministic order so the timeline does not depend on source order."""
    return (
        event.ts,
        event.sensor.value,
        event.action,
        event.target or "",
        event.actor_pid if event.actor_pid is not None else -1,
    )
