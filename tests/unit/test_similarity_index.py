"""v20 - the similarity index.

The protocol and the one backend behind it. What is pinned here is the contract the
v21 similarity layer will code against: re-indexing a run replaces it rather than
duplicating it, a run is excludable from its own results, order is deterministic,
nothing but identifiers and numbers goes in, and a version mismatch is loud.
"""

from __future__ import annotations

import uuid

import pytest

from app.analysis.embedding import BehaviourEmbedding, build_behaviour_embedding
from app.analysis.engine import analyse, index_report
from app.analysis.sequence import build_action_sequence
from app.analysis.similarity import (
    EmbeddingVersionMismatchError,
    InMemorySimilarityIndex,
    SimilarityIndex,
)
from app.domain.enums import RunOutcome
from app.telemetry.event import Event, EventSensor
from app.telemetry.synthetic import synthetic_trace

pytestmark = pytest.mark.unit

SHA_A = "a" * 64
SHA_B = "b" * 64


def _run_id(final: int) -> uuid.UUID:
    return uuid.UUID(f"00000000-0000-0000-0000-00000000000{final:x}")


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


def _embed(events: list[Event]) -> BehaviourEmbedding:
    return build_behaviour_embedding(sequence=build_action_sequence(events))


async def test_the_in_memory_index_satisfies_the_protocol() -> None:
    """AC-72: the backend sits behind a protocol, so it can be replaced."""
    assert isinstance(InMemorySimilarityIndex(), SimilarityIndex)


async def test_an_empty_index_returns_nothing_and_says_it_is_empty() -> None:
    index = InMemorySimilarityIndex()

    assert await index.size() == 0
    assert await index.search(_embed(synthetic_trace())) == []


async def test_a_search_finds_the_behaviourally_closest_run_first() -> None:
    index = InMemorySimilarityIndex()
    await index.add(_run_id(1), SHA_A, _embed(_writes(30)))
    await index.add(_run_id(2), SHA_B, _embed(_beacons(30)))

    hits = await index.search(_embed(_writes(25, prefix="D:/other/path")))

    assert hits[0].run_id == _run_id(1)
    assert hits[0].sample_sha256 == SHA_A
    assert hits[0].score > hits[1].score


async def test_re_indexing_a_run_replaces_it_rather_than_duplicating_it() -> None:
    """An analysis can be re-run; the newer embedding must not compete with the older."""
    index = InMemorySimilarityIndex()
    await index.add(_run_id(1), SHA_A, _embed(_writes(10)))
    await index.add(_run_id(1), SHA_A, _embed(_beacons(10)))

    assert await index.size() == 1
    hits = await index.search(_embed(_beacons(10)))
    assert len(hits) == 1
    assert hits[0].score > 0.9


async def test_a_run_can_be_excluded_from_its_own_results() -> None:
    index = InMemorySimilarityIndex()
    query = _embed(_writes(20))
    await index.add(_run_id(1), SHA_A, query)
    await index.add(_run_id(2), SHA_B, _embed(_beacons(20)))

    hits = await index.search(query, exclude_run_id=_run_id(1))

    assert [hit.run_id for hit in hits] == [_run_id(2)]


async def test_the_limit_bounds_the_result() -> None:
    index = InMemorySimilarityIndex()
    for i in range(1, 6):
        await index.add(_run_id(i), SHA_A, _embed(_writes(i * 5)))

    assert len(await index.search(_embed(_writes(10)), limit=2)) == 2


async def test_a_limit_below_one_is_refused() -> None:
    index = InMemorySimilarityIndex()

    with pytest.raises(ValueError, match="at least 1"):
        await index.search(_embed(_writes(5)), limit=0)


async def test_ties_break_deterministically() -> None:
    """Identical distances must not swap places between calls."""
    index = InMemorySimilarityIndex()
    embedding = _embed(_writes(10))
    for i in (3, 1, 2):
        await index.add(_run_id(i), SHA_A, embedding)

    first = [hit.run_id for hit in await index.search(embedding)]
    second = [hit.run_id for hit in await index.search(embedding)]

    assert first == second == [_run_id(1), _run_id(2), _run_id(3)]


async def test_a_version_mismatch_is_an_error_not_a_low_score() -> None:
    index = InMemorySimilarityIndex()
    await index.add(_run_id(1), SHA_A, _embed(_writes(10)))
    other = _embed(_writes(10)).model_copy(update={"behaviour_embedding_version": "99"})

    with pytest.raises(EmbeddingVersionMismatchError):
        await index.add(_run_id(2), SHA_B, other)
    with pytest.raises(EmbeddingVersionMismatchError):
        await index.search(other)


async def test_an_empty_index_accepts_whatever_version_it_is_first_given() -> None:
    """The version is pinned by the data, not hardcoded - so a bump needs no edit here."""
    index = InMemorySimilarityIndex()
    other = _embed(_writes(10)).model_copy(update={"behaviour_embedding_version": "99"})

    await index.add(_run_id(1), SHA_A, other)

    assert await index.size() == 1


async def test_a_hit_carries_identifiers_and_a_score_and_nothing_else() -> None:
    """Nothing describing the behaviour, so the index never holds attacker text."""
    index = InMemorySimilarityIndex()
    await index.add(_run_id(1), SHA_A, _embed(_writes(10, prefix="C:/attacker-controlled-")))

    hit = (await index.search(_embed(_writes(10)), limit=1))[0]

    assert set(hit.model_dump()) == {"run_id", "sample_sha256", "score"}
    assert "attacker-controlled" not in str(hit.model_dump())


async def test_a_report_can_be_indexed_through_the_engine_helper() -> None:
    """The one place the pure analysis and the impure index write meet."""
    index = InMemorySimilarityIndex()
    report = analyse(
        synthetic_trace(),
        run_id=_run_id(1),
        sample_sha256=SHA_A,
        run_outcome=RunOutcome.COMPLETED,
    )

    assert await index_report(index, report) is True
    assert await index.size() == 1


async def test_indexing_a_report_without_an_embedding_reports_that_it_did_nothing() -> None:
    """A v19-era report has no embedding, and the caller is told rather than assuming."""
    index = InMemorySimilarityIndex()
    report = analyse(
        synthetic_trace(),
        run_id=_run_id(1),
        sample_sha256=SHA_A,
        run_outcome=RunOutcome.COMPLETED,
    ).model_copy(update={"embedding": None})

    assert await index_report(index, report) is False
    assert await index.size() == 0
