"""v20 - the action sequence.

Three things the sequence must hold: order is the observed order, the vocabulary stays
closed against sample-derived text, and the length cap drops a tail and says so.
"""

from __future__ import annotations

import pytest

from app.analysis.sequence import (
    ACTION_SEQUENCE_VERSION,
    MAX_NGRAMS_KEPT,
    build_action_sequence,
    token_for,
)
from app.telemetry.event import Event, EventSensor
from app.telemetry.synthetic import silent_trace, synthetic_trace

pytestmark = pytest.mark.unit


def _event(action: str, *, sensor: EventSensor = EventSensor.FILESYSTEM, ts: float = 0.0) -> Event:
    return Event(sensor=sensor, action=action, ts=ts, target="C:/a")


def test_an_empty_run_produces_an_empty_sequence() -> None:
    sequence = build_action_sequence(silent_trace())

    assert sequence.tokens == ()
    assert sequence.truncated is False
    summary = sequence.summarise()
    assert summary.length == 0
    assert summary.repetition_ratio == 0.0
    assert summary.top_bigrams == {}


def test_the_sequence_preserves_the_observed_order() -> None:
    """AC-70: the run as an ordered word, not a bag of counts."""
    sequence = build_action_sequence(synthetic_trace())

    assert sequence.tokens == (
        "process/process.create",
        "filesystem/file.write",
        "registry/registry.set",
        "network/dns.query",
        "network/connect",
        "syscall/syscall",
    )


def test_a_token_names_the_sensor_and_the_action() -> None:
    """An action alone is ambiguous across sensors - a bare ``syscall`` especially."""
    assert token_for(_event("file.write")) == "filesystem/file.write"
    assert token_for(_event("syscall", sensor=EventSensor.SYSCALL)) == "syscall/syscall"


def test_the_vocabulary_excludes_sample_derived_text() -> None:
    """An attacker that could write the vocabulary could grow and poison it."""
    event = Event(
        sensor=EventSensor.NETWORK,
        action="dns.query",
        ts=0.0,
        target="attacker-controlled.example",
        details={"note": "also attacker controlled"},
    )
    sequence = build_action_sequence([event])

    blob = str(sequence.model_dump())
    assert "attacker-controlled.example" not in blob
    assert "also attacker controlled" not in blob


def test_position_is_the_event_index() -> None:
    """So a finding over the sequence cites evidence with no second mapping."""
    events = [_event("file.write", ts=float(i)) for i in range(5)]
    sequence = build_action_sequence(events)

    for index, token in enumerate(sequence.tokens):
        assert token == token_for(events[index])


def test_ngrams_count_the_windows_in_order() -> None:
    events = [
        _event("a", ts=0.0),
        _event("b", ts=1.0),
        _event("a", ts=2.0),
        _event("b", ts=3.0),
    ]
    sequence = build_action_sequence(events)

    bigrams = sequence.ngrams(2)
    assert bigrams["filesystem/a>filesystem/b"] == 2
    assert bigrams["filesystem/b>filesystem/a"] == 1
    assert sum(sequence.ngrams(3).values()) == 2


def test_ngrams_of_a_too_short_sequence_are_empty_not_padded() -> None:
    sequence = build_action_sequence([_event("a")])

    assert sequence.ngrams(1).total() == 1
    assert sequence.ngrams(2) == {}
    assert sequence.ngrams(5) == {}


def test_an_ngram_width_below_one_is_refused() -> None:
    sequence = build_action_sequence(synthetic_trace())

    with pytest.raises(ValueError, match="at least 1"):
        sequence.ngrams(0)


def test_the_length_cap_drops_the_tail_and_records_it() -> None:
    """The head is kept so position keeps meaning event index."""
    events = [_event("a", ts=float(i)) for i in range(100)]
    sequence = build_action_sequence(events, max_length=10)

    assert len(sequence.tokens) == 10
    assert sequence.tokens_dropped == 90
    assert sequence.truncated is True
    assert sequence.summarise().truncated is True


def test_the_repetition_ratio_separates_a_loop_from_a_varied_run() -> None:
    """A measurement of shape - a backup tool is repetitive too."""
    loop = build_action_sequence([_event("a", ts=float(i)) for i in range(10)])
    varied = build_action_sequence(
        [_event(f"action{i}", ts=float(i)) for i in range(10)]
    )

    assert loop.summarise().repetition_ratio == pytest.approx(0.9)
    assert varied.summarise().repetition_ratio == pytest.approx(0.0)


def test_the_summary_keeps_the_most_frequent_ngrams_deterministically() -> None:
    """Two summaries of the same events must be equal, not merely both correct."""
    events = [_event(f"a{i % 7}", ts=float(i)) for i in range(200)]
    first = build_action_sequence(events).summarise()
    second = build_action_sequence(events).summarise()

    assert first.top_bigrams == second.top_bigrams
    assert list(first.top_bigrams) == list(second.top_bigrams)
    counts = list(first.top_bigrams.values())
    assert counts == sorted(counts, reverse=True)


def test_the_summary_bounds_how_many_ngrams_it_keeps() -> None:
    events = [_event(f"a{i}", ts=float(i)) for i in range(MAX_NGRAMS_KEPT * 4)]
    summary = build_action_sequence(events).summarise()

    assert len(summary.top_bigrams) == MAX_NGRAMS_KEPT
    assert len(summary.top_trigrams) == MAX_NGRAMS_KEPT


def test_the_sequence_carries_its_version() -> None:
    sequence = build_action_sequence(synthetic_trace())

    assert sequence.action_sequence_version == ACTION_SEQUENCE_VERSION
    assert sequence.summarise().action_sequence_version == ACTION_SEQUENCE_VERSION
