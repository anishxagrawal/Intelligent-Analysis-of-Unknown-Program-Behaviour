"""v14 - the behavioural event schema.

The event is the system's most important interface, so its tests read like a
contract: it is versioned, it is validated (a malformed event cannot exist), and
it is descriptive - it records what happened and carries no judgement about what it
means. A verdict field here would let the schema pre-judge the evidence every later
stage is supposed to reason over.
"""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from app.telemetry.event import EVENT_SCHEMA_VERSION, Event, EventSensor

pytestmark = pytest.mark.unit

VERDICT_WORDS = (
    "malicious",
    "benign",
    "clean",
    "infected",
    "verdict",
    "suspicious",
    "threat_score",
    "score",
)


def _event(**overrides: object) -> Event:
    base: dict[str, object] = {
        "sensor": EventSensor.FILESYSTEM,
        "action": "file.write",
        "ts": 1.0,
    }
    base.update(overrides)
    return Event(**base)  # type: ignore[arg-type]


class TestSchema:
    def test_the_version_is_stamped(self) -> None:
        assert _event().schema_version == EVENT_SCHEMA_VERSION

    def test_an_event_is_frozen(self) -> None:
        event = _event()
        with pytest.raises(ValidationError):
            event.ts = 2.0  # type: ignore[misc]

    def test_a_negative_timestamp_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            _event(ts=-1.0)

    def test_an_empty_action_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            _event(action="")

    def test_the_sensor_must_be_a_known_sensor(self) -> None:
        with pytest.raises(ValidationError):
            _event(sensor="webcam")

    def test_unknown_fields_are_rejected(self) -> None:
        with pytest.raises(ValidationError):
            _event(suspicious=True)

    def test_details_default_is_independent(self) -> None:
        one = _event()
        two = _event()
        assert one.details == {} and two.details == {}
        assert one.details is not two.details


class TestBoundary:
    def test_no_verdict_vocabulary_in_the_schema_or_an_event(self) -> None:
        assert set(Event.model_fields) & set(VERDICT_WORDS) == set()
        event = _event(
            sensor=EventSensor.NETWORK,
            action="dns.query",
            target="example.com",
            details={"protocol": "udp"},
        )
        blob = json.dumps(event.model_dump(mode="json")).lower()
        for word in VERDICT_WORDS:
            assert word not in blob
