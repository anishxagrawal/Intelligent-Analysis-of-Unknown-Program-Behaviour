"""v18 - replay mechanics and the example analysis, without a database.

Replay is just "hand a stored run's events to an analysis function". These unit
tests pin the seam and the behaviour summary; the store round trip and the
no-VM property are proved against a real database in the integration tests.
"""

from __future__ import annotations

import pytest

from app.telemetry.event import Event, EventSensor
from app.telemetry.replay import replay_events, summarise_events
from app.telemetry.synthetic import synthetic_trace

pytestmark = pytest.mark.unit


def test_replay_events_runs_the_analysis() -> None:
    events = synthetic_trace()
    assert replay_events(events, len) == len(events)


class TestSummary:
    def test_it_counts_by_sensor(self) -> None:
        summary = summarise_events(synthetic_trace())
        by_sensor = summary["by_sensor"]
        assert isinstance(by_sensor, dict)
        assert set(by_sensor) == {s.value for s in EventSensor}

    def test_it_counts_actions_and_spans_the_run(self) -> None:
        summary = summarise_events(synthetic_trace())
        assert summary["event_count"] == len(synthetic_trace())
        assert summary["duration"] > 0.0

    def test_an_empty_run_summarises_to_nothing(self) -> None:
        summary = summarise_events([])
        assert summary["event_count"] == 0
        assert summary["duration"] == 0.0
        assert summary["by_sensor"] == {}

    def test_it_is_descriptive_only(self) -> None:
        e = Event(sensor=EventSensor.NETWORK, action="dns.query", ts=0.0, target="x")
        summary = summarise_events([e])
        import json

        blob = json.dumps(summary).lower()
        for word in ("malicious", "benign", "clean", "verdict", "suspicious"):
            assert word not in blob
