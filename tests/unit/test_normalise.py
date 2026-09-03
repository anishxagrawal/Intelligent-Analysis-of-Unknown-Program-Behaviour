"""v17 - collection and normalisation.

The normaliser merges a run's event sources into one ordered, deduplicated,
bounded stream. The tests hold each property, and the honesty rule beside them:
duplicates and drops are counted, never silently swallowed.
"""

from __future__ import annotations

import pytest

from app.telemetry.event import Event, EventSensor
from app.telemetry.normalise import normalise_events

pytestmark = pytest.mark.unit


def _event(ts: float, action: str = "file.write", target: str = "a") -> Event:
    return Event(sensor=EventSensor.FILESYSTEM, action=action, ts=ts, target=target)


class TestMergeAndOrder:
    def test_it_merges_sources_into_one_ordered_stream(self) -> None:
        a = [_event(2.0), _event(0.0)]
        b = [_event(1.0)]
        trace = normalise_events(a, b)
        assert [e.ts for e in trace.events] == [0.0, 1.0, 2.0]

    def test_order_is_independent_of_source_order(self) -> None:
        first = normalise_events([_event(1.0)], [_event(0.0)])
        second = normalise_events([_event(0.0)], [_event(1.0)])
        assert [e.ts for e in first.events] == [e.ts for e in second.events]

    def test_no_sources_is_an_empty_trace(self) -> None:
        trace = normalise_events()
        assert trace.events == []
        assert trace.duplicates_removed == 0
        assert not trace.truncated


class TestDedup:
    def test_identical_events_are_collapsed_and_counted(self) -> None:
        e = _event(1.0)
        trace = normalise_events([e], [e])  # two sensors, same event
        assert len(trace.events) == 1
        assert trace.duplicates_removed == 1

    def test_events_differing_in_one_field_are_kept(self) -> None:
        trace = normalise_events([_event(1.0, target="a"), _event(1.0, target="b")])
        assert len(trace.events) == 2
        assert trace.duplicates_removed == 0


class TestBound:
    def test_a_flood_is_capped_and_the_drop_recorded(self) -> None:
        events = [_event(float(i), target=str(i)) for i in range(10)]
        trace = normalise_events(events, max_events=4)
        assert len(trace.events) == 4
        assert trace.dropped == 6
        assert trace.truncated

    def test_within_the_cap_nothing_is_dropped(self) -> None:
        events = [_event(float(i), target=str(i)) for i in range(3)]
        trace = normalise_events(events, max_events=10)
        assert trace.dropped == 0
        assert not trace.truncated
