"""v20 acceptance - the behaviour representations, stored and read back.

v19 proved a run could be analysed and the verdict stored. v20 adds the three views the
detection layers will read, and these criteria hold them across the round trip that
matters: built from a *stored* run through the replay seam, written to the database, and
read back through the API schema with their meaning intact.

- AC-69: the behaviour graph is derived from the events, and every edge carries the
  indices of the events that drew it
- AC-70: the action sequence preserves observed order, is bounded, and says when a cap
  removed a tail
- AC-71: the embedding is versioned, fixed-width and deterministic - the same stored run
  re-analysed produces the same vector
- AC-72: similarity search runs behind a protocol over an offline index, and neither the
  index nor a hit carries sample-derived text
- AC-73: the three views are descriptive - no verdict vocabulary reaches them

DB-backed, so these run under Postgres, on the v18 integration fixtures the v19 criteria
already use.
"""

from __future__ import annotations

import hashlib
import json
import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analysis.embedding import BEHAVIOUR_EMBEDDING_VERSION, EMBEDDING_DIM
from app.analysis.engine import analysis_for, index_report
from app.analysis.report import ANALYSIS_VERSION
from app.analysis.similarity import InMemorySimilarityIndex, SimilarityIndex
from app.analysis.store import latest_report, save_report
from app.detonation.base import DetonationResult
from app.detonation.fake import FakeProvider
from app.detonation.service import DetonationService
from app.domain.models import Job, RunRecord, Sample
from app.domain.schemas import AnalysisReportRead
from app.filetypes.base import FileType
from app.telemetry.event import Event, EventSensor
from app.telemetry.replay import replay_run
from app.telemetry.synthetic import synthetic_trace
from app.triage.profile import DetonationProfile

pytestmark = [pytest.mark.acceptance, pytest.mark.asyncio]

PAYLOAD = b"MZ" + b"\x00" * 126
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()

VERDICT_WORDS = ("malicious", "benign", "clean", "infected", "verdict", "suspicious")


def _profile() -> DetonationProfile:
    return DetonationProfile(
        profile_rules_version="1",
        file_type="pe",
        execution_method="direct",
        arguments=[],
        privilege="user",
        timeout_multiplier=1.0,
        evidence={
            "execution_method": "direct",
            "arguments": "none",
            "privilege": "user",
            "timeout_multiplier": "base",
        },
    )


def _beacons(count: int) -> tuple[Event, ...]:
    return tuple(
        Event(
            sensor=EventSensor.NETWORK,
            action="connect",
            ts=float(i),
            actor_pid=1000,
            actor_name="sample.exe",
            target=f"10.0.0.{i % 255}:443",
        )
        for i in range(count)
    )


async def _job(session: AsyncSession) -> Job:
    existing = await session.get(Sample, DIGEST)
    if existing is None:
        session.add(
            Sample(
                sha256=DIGEST,
                sha1=hashlib.sha1(PAYLOAD).hexdigest(),
                md5=hashlib.md5(PAYLOAD).hexdigest(),
                size_bytes=len(PAYLOAD),
                file_type=FileType.PE,
            )
        )
    job = Job(id=uuid.uuid4(), original_filename="invoice.exe", sample_sha256=DIGEST)
    session.add(job)
    await session.commit()
    return job


async def _detonate_events(session: AsyncSession, events: tuple[Event, ...]) -> RunRecord:
    """Detonate a run that produced exactly these events."""
    return await _detonate(
        session, DetonationResult(launched=True, activity_observed=True, events=events)
    )


async def _detonate(session: AsyncSession, result: DetonationResult) -> RunRecord:
    service = DetonationService(session=session, provider=FakeProvider(result))
    job = await _job(session)
    record = await service.detonate(job, _profile())
    await session.commit()
    return record


async def _analyse_and_store(session: AsyncSession, record: RunRecord) -> AnalysisReportRead:
    analysis = analysis_for(
        run_id=record.id, sample_sha256=record.sample_sha256, run_outcome=record.outcome
    )
    report = await replay_run(session, record.id, analysis)
    assert report is not None
    await save_report(session, report)
    await session.commit()

    stored = await latest_report(session, record.id, analysis_version=ANALYSIS_VERSION)
    assert stored is not None
    return AnalysisReportRead.from_row(stored)


async def test_ac69_the_graph_survives_storage_with_its_shape(session: AsyncSession) -> None:
    """The graph summary is stored and read back, and the full graph is rebuildable."""
    record = await _detonate_events(session, tuple(synthetic_trace()))
    read = await _analyse_and_store(session, record)

    assert read.graph_summary is not None
    # The synthetic trace: two processes, a file, a key, two hosts, five edges, and the
    # syscall that named no target.
    assert read.graph_summary.node_count == 6
    assert read.graph_summary.edge_count == 5
    assert read.graph_summary.events_without_edge == 1
    assert read.graph_summary.truncated is False


async def test_ac69_every_edge_of_a_rebuilt_graph_carries_its_events(
    session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    """The stored report holds the shape; the graph itself comes back from the events.

    This is the property that makes storing a summary safe rather than lossy: the edges
    and their evidence are recoverable from the retained stream, in a fresh session with
    no provider anywhere.
    """
    from app.analysis.engine import build_views

    record = await _detonate_events(session, tuple(synthetic_trace()))
    async with sessionmaker() as replay_session:
        views = await replay_run(replay_session, record.id, build_views)

    assert views is not None
    graph, _, _ = views
    assert graph.edges
    for edge in graph.edges:
        assert edge.evidence, "a stored run rebuilt an edge with no evidence"
        for ref in edge.evidence:
            assert ref.event_index is not None


async def test_ac70_the_sequence_keeps_the_observed_order(session: AsyncSession) -> None:
    record = await _detonate_events(session, tuple(synthetic_trace()))
    read = await _analyse_and_store(session, record)

    assert read.sequence_summary is not None
    assert read.sequence_summary.length == len(synthetic_trace())
    assert read.sequence_summary.truncated is False
    # Order is what the sequence adds over the counts: the bigrams prove it survived.
    assert "network/dns.query>network/connect" in read.sequence_summary.top_bigrams


async def test_ac71_the_embedding_is_versioned_and_deterministic(
    session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    """Re-analysing the same stored run must produce the same vector, or the index lies."""
    record = await _detonate_events(session, tuple(synthetic_trace()))
    first = await _analyse_and_store(session, record)

    async with sessionmaker() as replay_session:
        second = await replay_run(
            replay_session,
            record.id,
            analysis_for(
                run_id=record.id,
                sample_sha256=record.sample_sha256,
                run_outcome=record.outcome,
            ),
        )

    assert first.embedding is not None
    assert second is not None and second.embedding is not None
    assert first.embedding.behaviour_embedding_version == BEHAVIOUR_EMBEDDING_VERSION
    assert first.embedding.dim == EMBEDDING_DIM
    assert first.embedding.values == second.embedding.values


async def test_ac72_similarity_search_runs_behind_a_protocol_over_stored_runs(
    session: AsyncSession,
) -> None:
    """Two runs of different behaviour, indexed from their reports, rank correctly."""
    index: SimilarityIndex = InMemorySimilarityIndex()

    busy = await _detonate_events(session, tuple(synthetic_trace()))
    beaconing = await _detonate_events(session, _beacons(40))

    for record in (busy, beaconing):
        analysis = analysis_for(
            run_id=record.id, sample_sha256=record.sample_sha256, run_outcome=record.outcome
        )
        report = await replay_run(session, record.id, analysis)
        assert report is not None
        assert await index_report(index, report) is True

    assert await index.size() == 2

    # A third beaconing run finds the beaconing one first, not the one that touched
    # every sensor once.
    query = await _detonate_events(session, _beacons(25))
    query_report = await replay_run(
        session,
        query.id,
        analysis_for(
            run_id=query.id, sample_sha256=query.sample_sha256, run_outcome=query.outcome
        ),
    )
    assert query_report is not None and query_report.embedding is not None

    hits = await index.search(query_report.embedding, exclude_run_id=query.id)
    assert hits[0].run_id == beaconing.id
    # Identifiers and a score, and nothing describing the behaviour.
    assert set(hits[0].model_dump()) == {"run_id", "sample_sha256", "score"}


async def test_ac73_the_stored_views_are_verdict_free(session: AsyncSession) -> None:
    """The representations sit in the package allowed to judge, and still do not."""
    record = await _detonate_events(session, tuple(synthetic_trace()))
    read = await _analyse_and_store(session, record)

    views = {
        "graph_summary": read.graph_summary,
        "sequence_summary": read.sequence_summary,
        "embedding": read.embedding,
    }
    for name, view in views.items():
        assert view is not None
        blob = json.dumps(view.model_dump(mode="json"), default=str).lower()
        for word in VERDICT_WORDS:
            assert word not in blob, f"verdict word {word!r} leaked into the stored {name}"


async def test_the_stored_views_carry_no_sample_derived_text(session: AsyncSession) -> None:
    """A per-report copy of every path and host is what the summaries exist to avoid."""
    record = await _detonate_events(session, tuple(synthetic_trace()))
    read = await _analyse_and_store(session, record)

    assert read.graph_summary is not None and read.sequence_summary is not None
    blob = json.dumps(
        {
            "graph": read.graph_summary.model_dump(mode="json"),
            "sequence": read.sequence_summary.model_dump(mode="json"),
            "embedding": (read.embedding.model_dump(mode="json") if read.embedding else {}),
        },
        default=str,
    )
    for text in ("example.com", "readme.txt", "HKCU", "93.184.216.34"):
        assert text not in blob, f"sample-derived text {text!r} reached a stored view"
