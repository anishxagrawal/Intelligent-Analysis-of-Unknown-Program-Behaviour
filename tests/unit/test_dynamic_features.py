"""v19 - the dynamic feature vector.

The behavioural counterpart to the static feature vector. The tests hold the three
contract properties it shares with the static vector and the event schema: it is
versioned, it is total (the same shape for any run, zeros where a sensor saw
nothing), and it is descriptive (counts and spans, never a verdict).
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.analysis.features import (
    DYNAMIC_FEATURE_VECTOR_VERSION,
    DynamicFeatureVector,
    build_dynamic_feature_vector,
)
from app.telemetry.event import Event, EventSensor
from app.telemetry.synthetic import silent_trace, synthetic_trace

pytestmark = pytest.mark.unit


def _event(
    sensor: EventSensor,
    action: str,
    *,
    ts: float = 0.0,
    target: str | None = None,
) -> Event:
    return Event(sensor=sensor, action=action, ts=ts, target=target)


def test_version_is_stamped() -> None:
    vector = build_dynamic_feature_vector([])
    assert vector.dynamic_feature_vector_version == DYNAMIC_FEATURE_VECTOR_VERSION


def test_silent_run_is_the_all_zero_vector_not_a_missing_one() -> None:
    """A watched run that did nothing produces the vector, every count zero."""
    vector = build_dynamic_feature_vector(silent_trace())
    assert vector == DynamicFeatureVector()
    assert vector.event_count == 0
    assert vector.duration == 0.0


def test_is_total_same_shape_regardless_of_content() -> None:
    """A busy run and a silent run are the same type with the same fields present."""
    busy = build_dynamic_feature_vector(synthetic_trace())
    silent = build_dynamic_feature_vector(silent_trace())
    assert busy.model_fields_set <= set(type(busy).model_fields)
    assert set(busy.model_dump()) == set(silent.model_dump())


def test_is_frozen() -> None:
    vector = build_dynamic_feature_vector([])
    with pytest.raises(ValidationError):
        vector.event_count = 5  # type: ignore[misc]


def test_counts_the_synthetic_trace_per_sensor() -> None:
    vector = build_dynamic_feature_vector(synthetic_trace())
    # The synthetic trace touches every sensor: one each, plus a second network event.
    assert vector.event_count == 6
    assert vector.process_event_count == 1
    assert vector.filesystem_event_count == 1
    assert vector.registry_event_count == 1
    assert vector.network_event_count == 2
    assert vector.syscall_event_count == 1


def test_behavioural_aggregates_on_the_synthetic_trace() -> None:
    vector = build_dynamic_feature_vector(synthetic_trace())
    assert vector.process_created_count == 1
    assert vector.distinct_files_written == 1
    assert vector.distinct_registry_keys_set == 1
    assert vector.dns_query_count == 1
    assert vector.network_connection_count == 1
    assert vector.distinct_hosts_contacted == 2  # example.com and the connect address
    assert vector.syscall_count == 1


def test_distinct_files_counts_paths_not_writes() -> None:
    """A loop rewriting one path is one file; many paths are many."""
    one_path = [
        _event(EventSensor.FILESYSTEM, "file.write", ts=float(i), target="C:/same.txt")
        for i in range(5)
    ]
    assert build_dynamic_feature_vector(one_path).distinct_files_written == 1

    many_paths = [
        _event(EventSensor.FILESYSTEM, "file.write", ts=float(i), target=f"C:/f{i}.txt")
        for i in range(5)
    ]
    assert build_dynamic_feature_vector(many_paths).distinct_files_written == 5


def test_duration_is_the_span_of_the_events() -> None:
    events = [
        _event(EventSensor.SYSCALL, "syscall", ts=2.0),
        _event(EventSensor.SYSCALL, "syscall", ts=5.5),
        _event(EventSensor.SYSCALL, "syscall", ts=3.0),
    ]
    assert build_dynamic_feature_vector(events).duration == pytest.approx(3.5)


def test_distinct_actions_counts_unique_action_strings() -> None:
    events = [
        _event(EventSensor.SYSCALL, "syscall", ts=0.0),
        _event(EventSensor.SYSCALL, "syscall", ts=1.0),
        _event(EventSensor.PROCESS, "process.create", ts=2.0),
    ]
    assert build_dynamic_feature_vector(events).distinct_actions == 2


def test_unknown_action_counts_generically_and_does_not_raise() -> None:
    """A new sensor action contributes to the totals without tripping an aggregate."""
    events = [_event(EventSensor.PROCESS, "process.some_new_verb", ts=0.0)]
    vector = build_dynamic_feature_vector(events)
    assert vector.event_count == 1
    assert vector.process_event_count == 1
    assert vector.process_created_count == 0


def test_accepts_any_iterable_not_just_a_list() -> None:
    vector = build_dynamic_feature_vector(iter(synthetic_trace()))
    assert vector.event_count == 6
