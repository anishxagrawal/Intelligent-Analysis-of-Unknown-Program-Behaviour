"""v14 - the synthetic sensor harness.

The harness stands in for the in-VM sensors that do not exist yet, so the stages
that consume events can be built now. The tests hold that it produces schema-valid
events across every sensor, in time order, and that a detonation result can carry
them - the shape Stage 5 will collect.
"""

from __future__ import annotations

import pytest

from app.detonation.base import DetonationResult
from app.telemetry.event import Event, EventSensor
from app.telemetry.synthetic import silent_trace, synthetic_trace

pytestmark = pytest.mark.unit


class TestSyntheticTrace:
    def test_every_event_is_schema_valid(self) -> None:
        trace = synthetic_trace()
        assert trace  # non-empty
        assert all(isinstance(event, Event) for event in trace)

    def test_it_touches_every_sensor(self) -> None:
        sensors = {event.sensor for event in synthetic_trace()}
        assert sensors == set(EventSensor)

    def test_events_are_in_time_order(self) -> None:
        timestamps = [event.ts for event in synthetic_trace()]
        assert timestamps == sorted(timestamps)

    def test_the_start_offset_shifts_every_timestamp(self) -> None:
        base = synthetic_trace()
        shifted = synthetic_trace(start_ts=10.0)
        assert shifted[0].ts == base[0].ts + 10.0

    def test_a_silent_trace_is_empty(self) -> None:
        assert silent_trace() == []


class TestResultCarriesEvents:
    def test_a_result_can_carry_a_trace(self) -> None:
        trace = synthetic_trace()
        result = DetonationResult(
            launched=True, activity_observed=True, events=tuple(trace)
        )
        assert len(result.events) == len(trace)
        assert result.events[0].sensor is EventSensor.PROCESS

    def test_a_silent_result_carries_no_events(self) -> None:
        result = DetonationResult(launched=True, activity_observed=False)
        assert result.events == ()
