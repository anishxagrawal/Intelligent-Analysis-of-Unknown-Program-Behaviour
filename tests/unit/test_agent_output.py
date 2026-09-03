"""v16 - the sensor agent's output, parsed across the trust boundary.

The agent runs in the same machine as the malware, so its output is hostile input.
The tests hold the boundary: valid events survive, malformed lines are counted and
skipped rather than raised, a flood is capped and said to be truncated, and a
round trip through the line protocol is faithful.
"""

from __future__ import annotations

import pytest

from app.environment.agent import parse_agent_events, render_agent_events
from app.telemetry.event import EventSensor
from app.telemetry.synthetic import synthetic_trace

pytestmark = pytest.mark.unit


class TestRoundTrip:
    def test_render_then_parse_is_faithful(self) -> None:
        trace = synthetic_trace()
        parsed = parse_agent_events(render_agent_events(trace))
        assert parsed.malformed == 0
        assert not parsed.truncated
        assert [e.action for e in parsed.events] == [e.action for e in trace]
        assert parsed.events[0].sensor is EventSensor.PROCESS


class TestDefensive:
    def test_a_malformed_line_is_counted_not_raised(self) -> None:
        good = render_agent_events(synthetic_trace()[:1])
        text = "\n".join([good, "{not valid json", '{"sensor": "webcam"}', ""])
        parsed = parse_agent_events(text)
        assert len(parsed.events) == 1
        assert parsed.malformed == 2

    def test_blank_lines_are_ignored(self) -> None:
        text = "\n\n" + render_agent_events(synthetic_trace()[:1]) + "\n\n"
        parsed = parse_agent_events(text)
        assert len(parsed.events) == 1
        assert parsed.malformed == 0

    def test_a_flood_is_capped_and_marked_truncated(self) -> None:
        one = render_agent_events(synthetic_trace()[:1])
        text = "\n".join([one] * 10)
        parsed = parse_agent_events(text, max_events=3)
        assert len(parsed.events) == 3
        assert parsed.truncated

    def test_empty_output_is_an_empty_trace(self) -> None:
        parsed = parse_agent_events("")
        assert parsed.events == []
        assert parsed.malformed == 0
        assert not parsed.truncated
