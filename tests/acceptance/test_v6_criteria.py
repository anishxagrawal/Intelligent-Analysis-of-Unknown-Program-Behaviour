"""One test per v6 acceptance criterion.

These restate, at the level of the criterion, what the phase tests prove in
detail. They exist so that "is v6 done" is answered by running a file rather
than by reading a plan.

AC-30 is the one that is only partly met here, and it says so in its own test:
the timeout binds on every platform, the address-space cap binds where the
platform provides ``setrlimit``, and decompression bombs are a v8 concern
because nothing in v6 decompresses anything.
"""

from __future__ import annotations

import hashlib
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.domain.enums import JobStatus
from app.domain.models import Job, Sample
from app.filetypes.base import FileType
from app.queue.database import DatabaseJobQueue
from app.storage.memory import InMemoryStorage
from app.triage.base import ANALYZER_VERSION, AnalyzerStatus, TriageStatus
from app.triage.isolation import IsolationLimits, memory_cap_supported, run_analyzers_isolated
from app.triage.registry import AnalyzerRegistry
from app.triage.service import TriageService, default_registry
from app.triage.store import latest_report, report_versions
from tests.fakes import (
    CappedAnalyzer,
    CrashingAnalyzer,
    GreedyAnalyzer,
    HangingAnalyzer,
    WellBehavedAnalyzer,
)
from worker.runner import TriageWorker

pytestmark = [pytest.mark.acceptance, pytest.mark.asyncio]

PAYLOAD = b"MZ" + b"\x00" * 254


@pytest.fixture
def storage() -> InMemoryStorage:
    return InMemoryStorage()


async def _sample(session: AsyncSession, storage: InMemoryStorage, tmp_path: Path) -> Sample:
    digest = hashlib.sha256(PAYLOAD).hexdigest()
    source = tmp_path / "source"
    source.write_bytes(PAYLOAD)
    await storage.put(digest, source)

    sample = Sample(
        sha256=digest,
        sha1=hashlib.sha1(PAYLOAD).hexdigest(),
        md5=hashlib.md5(PAYLOAD).hexdigest(),
        size_bytes=len(PAYLOAD),
        file_type=FileType.PE,
    )
    session.add(sample)
    await session.commit()
    return sample


async def _queued_job(
    sessionmaker: async_sessionmaker[AsyncSession], sample: Sample
) -> uuid.UUID:
    """Create a job in its own session, the way a submission would.

    Not in the worker's session: an object created there stays in that
    session's identity map with the state it was created with, and the worker
    would then read a job that the queue has already moved on. Production never
    has that problem, because the submitting process and the worker are
    different processes.
    """
    async with sessionmaker() as writer:
        job = Job(
            id=uuid.uuid4(), original_filename="invoice.exe", sample_sha256=sample.sha256
        )
        writer.add(job)
        await writer.commit()
        return job.id


def _service(
    session: AsyncSession,
    storage: InMemoryStorage,
    tmp_path: Path,
    *,
    registry: AnalyzerRegistry | None = None,
    limits: IsolationLimits | None = None,
    analyzer_version: str = ANALYZER_VERSION,
) -> TriageService:
    return TriageService(
        session=session,
        storage=storage,
        workspace=tmp_path / "workspace",
        registry=registry or AnalyzerRegistry([WellBehavedAnalyzer()]),
        limits=limits or IsolationLimits(timeout_seconds=10.0),
        analyzer_version=analyzer_version,
    )


async def test_ac26_a_report_is_stored_keyed_by_sample_and_analyzer_version(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-26. Triage produces a stored report keyed by sample and analyzer version."""
    sample = await _sample(session, storage, tmp_path)

    await _service(session, storage, tmp_path).triage(sample)
    await session.commit()

    stored = await latest_report(session, sample.sha256, analyzer_version=ANALYZER_VERSION)
    assert stored is not None
    assert stored.sample_sha256 == sample.sha256
    assert stored.analyzer_version == ANALYZER_VERSION
    assert await latest_report(session, sample.sha256, analyzer_version="other") is None


async def test_ac27_identical_bytes_reuse_the_report(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-27. Resubmitting identical bytes reuses the analysis instead of repeating it."""
    sample = await _sample(session, storage, tmp_path)
    service = _service(session, storage, tmp_path)

    first = await service.triage(sample)
    await session.commit()
    second = await service.triage(sample)
    await session.commit()

    assert first.id == second.id
    assert len(await report_versions(session, sample.sha256)) == 1


async def test_ac28_a_hanging_analyzer_is_killed_and_recorded(tmp_path: Path) -> None:
    """AC-28. A parser that hangs is killed at the timeout and recorded as failed."""
    path = tmp_path / "sample.bin"
    path.write_bytes(PAYLOAD)

    results = run_analyzers_isolated(
        AnalyzerRegistry([HangingAnalyzer(seconds=120), WellBehavedAnalyzer("after")]),
        path,
        FileType.PE,
        IsolationLimits(timeout_seconds=1.0),
    )

    assert results[0].status is AnalyzerStatus.FAILED
    assert "timed out" in (results[0].reason or "")
    # And the analyzer behind it still ran, in a fresh child.
    assert results[1].status is AnalyzerStatus.OK


async def test_ac29_a_crashing_analyzer_does_not_fail_the_job(
    session: AsyncSession,
    sessionmaker: async_sessionmaker[AsyncSession],
    storage: InMemoryStorage,
    tmp_path: Path,
) -> None:
    """AC-29. A parser that crashes does not stop the worker or fail the job."""
    sample = await _sample(session, storage, tmp_path)
    job_id = await _queued_job(sessionmaker, sample)

    worker = TriageWorker(
        DatabaseJobQueue(session),
        session=session,
        triage=_service(
            session,
            storage,
            tmp_path,
            registry=AnalyzerRegistry([CrashingAnalyzer(), WellBehavedAnalyzer("after")]),
        ),
        worker_id="worker-1",
    )

    assert await worker.process_one() is not None

    async with sessionmaker() as reader:
        stored_job = await reader.get(Job, job_id)
        assert stored_job is not None
        assert stored_job.status is JobStatus.RUNNING
        assert stored_job.run_outcome is None

    report = await latest_report(session, sample.sha256)
    assert report is not None
    assert report.status is TriageStatus.PARTIAL
    assert report.failed_analyzers == ["crashing"]


async def test_ac30_analyzer_resource_use_is_bounded(tmp_path: Path) -> None:
    """AC-30, partially. Bounded in time everywhere, in memory where the platform allows.

    Windows has no ``setrlimit`` and no address-space cap is claimed there; the
    timeout is what bounds an unbounded allocation. Decompression bombs are a v8
    criterion, because nothing in v6 decompresses anything.
    """
    path = tmp_path / "sample.bin"
    path.write_bytes(PAYLOAD)

    # A target no machine can satisfy, so the run ends the same way everywhere:
    # by the address-space cap where there is one, and by the timeout where
    # there is not. Either way the analyzer is stopped and the failure recorded.
    limits = IsolationLimits(timeout_seconds=3.0, memory_bytes=256 << 20)
    results = run_analyzers_isolated(
        AnalyzerRegistry([GreedyAnalyzer(target_bytes=1 << 40)]), path, FileType.PE, limits
    )

    assert results[0].status is AnalyzerStatus.FAILED
    assert memory_cap_supported() is (sys.platform != "win32")


async def test_ac31_every_cap_hit_is_recorded(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-31. Truncation is never silent."""
    sample = await _sample(session, storage, tmp_path)

    report = await _service(
        session, storage, tmp_path, registry=AnalyzerRegistry([CappedAnalyzer()])
    ).triage(sample)
    await session.commit()

    assert report.caps_hit == ["capped:max_items"]
    assert report.results[0]["caps_hit"] == ["max_items"]


async def test_ac44_triage_never_finishes_a_job_or_records_an_outcome(
    session: AsyncSession,
    sessionmaker: async_sessionmaker[AsyncSession],
    storage: InMemoryStorage,
    tmp_path: Path,
) -> None:
    """AC-44. Every run outcome describes an execution, and triage executes nothing."""
    sample = await _sample(session, storage, tmp_path)
    job_id = await _queued_job(sessionmaker, sample)

    worker = TriageWorker(
        DatabaseJobQueue(session),
        session=session,
        triage=_service(session, storage, tmp_path),
        worker_id="worker-1",
    )
    await worker.process_one()

    async with sessionmaker() as reader:
        stored_job = await reader.get(Job, job_id)
        assert stored_job is not None
        assert stored_job.status is JobStatus.RUNNING
        assert stored_job.run_outcome is None
        assert stored_job.finished_at is None


async def test_ac41_no_verdict_vocabulary_leaves_stage_2(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-41, as far as v6 can prove it: nothing in a stored report judges the sample."""
    sample = await _sample(session, storage, tmp_path)

    report = await _service(
        session,
        storage,
        tmp_path,
        registry=default_registry(),
    ).triage(sample)
    await session.commit()

    text = (repr(report.features) + repr(report.results) + report.status.value).lower()
    for word in ("malicious", "benign", "clean", "infected", "verdict", "score"):
        assert word not in text
