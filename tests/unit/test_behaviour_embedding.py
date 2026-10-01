"""v20 - the behaviour embedding.

The properties a similarity index depends on, each pinned here: the vector is the same
for the same events *in a different process*, it is unit length, it carries no
sample-derived text, similar runs score higher than dissimilar ones, and two embeddings
built under different rules refuse to be compared at all.
"""

from __future__ import annotations

import subprocess
import sys

import pytest

from app.analysis.embedding import (
    BEHAVIOUR_EMBEDDING_VERSION,
    EMBEDDING_DIM,
    BehaviourEmbedding,
    build_behaviour_embedding,
)
from app.analysis.features import build_dynamic_feature_vector
from app.analysis.graph import build_behaviour_graph
from app.analysis.sequence import build_action_sequence
from app.telemetry.event import Event, EventSensor
from app.telemetry.synthetic import silent_trace, synthetic_trace

pytestmark = pytest.mark.unit


def _embed(events: list[Event]) -> BehaviourEmbedding:
    return build_behaviour_embedding(
        sequence=build_action_sequence(events),
        graph_summary=build_behaviour_graph(events).summarise(),
        dynamic_features=build_dynamic_feature_vector(events),
    )


def _writes(count: int, *, prefix: str = "C:/victim/file") -> list[Event]:
    return [
        Event(
            sensor=EventSensor.FILESYSTEM,
            action="file.write",
            ts=float(i),
            actor_pid=1000,
            actor_name="sample.exe",
            target=f"{prefix}{i}.dat",
        )
        for i in range(count)
    ]


def _beacons(count: int) -> list[Event]:
    return [
        Event(
            sensor=EventSensor.NETWORK,
            action="connect",
            ts=float(i),
            actor_pid=1000,
            actor_name="sample.exe",
            target=f"10.0.0.{i % 255}:443",
        )
        for i in range(count)
    ]


def test_the_embedding_has_a_fixed_width_and_is_unit_length() -> None:
    """AC-71: fixed width, so two runs are comparable at all."""
    embedding = _embed(synthetic_trace())

    assert embedding.dim == EMBEDDING_DIM
    assert len(embedding.values) == EMBEDDING_DIM
    assert sum(value * value for value in embedding.values) == pytest.approx(1.0)


def test_the_same_events_produce_the_same_embedding() -> None:
    assert _embed(synthetic_trace()).values == _embed(synthetic_trace()).values


def test_the_embedding_is_stable_across_processes() -> None:
    """The reason the hash is BLAKE2b and not Python's ``hash``.

    An index written today must still match a vector built next month in a different
    interpreter. ``hash`` is randomised per process for strings, so this assertion is
    the one that would have caught using it - a single-process test cannot.
    """
    script = (
        "from app.analysis.embedding import build_behaviour_embedding;"
        "from app.analysis.sequence import build_action_sequence;"
        "from app.telemetry.synthetic import synthetic_trace;"
        "e=build_behaviour_embedding(sequence=build_action_sequence(synthetic_trace()));"
        "print(','.join(f'{v:.12f}' for v in e.values))"
    )
    first = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    ).stdout.strip()
    second = subprocess.run(
        [sys.executable, "-c", script],
        capture_output=True,
        text=True,
        check=True,
        env={"PYTHONHASHSEED": "1", **_clean_env()},
    ).stdout.strip()

    assert first == second
    in_process = build_behaviour_embedding(sequence=build_action_sequence(synthetic_trace()))
    assert first == ",".join(f"{value:.12f}" for value in in_process.values)


def _clean_env() -> dict[str, str]:
    import os

    return {key: value for key, value in os.environ.items() if key != "PYTHONHASHSEED"}


def test_a_silent_run_embeds_as_all_zeros() -> None:
    """And is therefore similar to nothing - including other silent runs.

    Two runs that did nothing are not evidence of each other, so the zero vector
    scoring zero against itself is the correct behaviour rather than a gap.
    """
    embedding = _embed(silent_trace())

    assert set(embedding.values) == {0.0}
    assert embedding.cosine_similarity(embedding) == 0.0


def test_the_embedding_carries_no_sample_derived_text() -> None:
    """AC-72's other half: the index holds numbers, so it holds no paths or hosts."""
    events = _writes(5, prefix="C:/attacker-controlled-")
    blob = str(_embed(events).model_dump())

    assert "attacker-controlled" not in blob


def test_runs_of_the_same_shape_score_higher_than_runs_of_different_shapes() -> None:
    """The point of the whole view: behaviour, not bytes, decides closeness."""
    writes_a = _embed(_writes(30, prefix="C:/one/file"))
    writes_b = _embed(_writes(30, prefix="D:/entirely/other/path"))
    beaconing = _embed(_beacons(30))

    assert writes_a.cosine_similarity(writes_b) > writes_a.cosine_similarity(beaconing)


def test_magnitude_is_divided_out_so_proportion_decides() -> None:
    """A run that did ten of something sits near one that did ten thousand of it."""
    small = _embed(_writes(10))
    large = _embed(_writes(400))

    assert small.cosine_similarity(large) > 0.9


def test_sources_record_which_views_contributed() -> None:
    sequence = build_action_sequence(synthetic_trace())

    assert build_behaviour_embedding(sequence=sequence).sources == ("sequence",)
    assert _embed(synthetic_trace()).sources == ("sequence", "graph", "features")


def test_an_embedding_with_no_views_is_empty_and_honest() -> None:
    embedding = build_behaviour_embedding()

    assert embedding.sources == ()
    assert set(embedding.values) == {0.0}


def test_comparing_different_versions_raises_rather_than_scoring() -> None:
    """A score across two feature spaces looks exactly like a real one."""
    embedding = _embed(synthetic_trace())
    other = embedding.model_copy(update={"behaviour_embedding_version": "99"})

    with pytest.raises(ValueError, match="different versions"):
        embedding.cosine_similarity(other)


def test_comparing_different_widths_raises() -> None:
    wide = _embed(synthetic_trace())
    narrow = build_behaviour_embedding(
        sequence=build_action_sequence(synthetic_trace()), dim=16
    )

    with pytest.raises(ValueError, match="width"):
        wide.cosine_similarity(narrow)


def test_the_embedding_carries_its_version() -> None:
    assert _embed(synthetic_trace()).behaviour_embedding_version == BEHAVIOUR_EMBEDDING_VERSION


def test_a_version_field_is_not_hashed_into_the_vector() -> None:
    """Two runs must not look alike for having been built by the same code.

    A graph summary holds only counts and flags once its version string is excluded,
    so a summary whose counts are all zero must contribute nothing at all.
    """
    from app.analysis.graph import BehaviourGraphSummary

    empty_graph = build_behaviour_embedding(graph_summary=BehaviourGraphSummary())

    assert set(empty_graph.values) == {0.0}
