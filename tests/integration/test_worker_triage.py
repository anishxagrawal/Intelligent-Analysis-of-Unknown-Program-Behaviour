"""Phase 6.6 - the worker runs static triage on the job it claimed.

This is the first version in which the worker does something to a sample. What
it must not do matters more than what it does: triage produces a report, and it
leaves the job exactly where the stub left it - running, un-outcomed, waiting
for a Stage 3 that does not exist yet.
"""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.domain.enums import JobStatus
from app.domain.models import Job, Sample
from app.filetypes.base import FileType
from app.queue.database import DatabaseJobQueue
from app.storage.memory import InMemoryStorage
from app.triage.base import TriageStatus
from app.triage.isolation import IsolationLimits
from app.triage.registry import AnalyzerRegistry
from app.triage.service import TriageService
from app.triage.store import latest_report
from tests.fakes import CrashingAnalyzer, WellBehavedAnalyzer
from worker.runner import TriageWorker

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

PAYLOAD = b"MZ" + b"\x00" * 126


async def _queued_job(
    session: AsyncSession,
    storage: InMemoryStorage,
    tmp_path: Path,
) -> tuple[uuid.UUID, str]:
    digest = hashlib.sha256(PAYLOAD).hexdigest()
    source = tmp_path / "source.bin"
    source.write_bytes(PAYLOAD)
    await storage.put(digest, source)

    session.add(
        Sample(
            sha256=digest,
            sha1=hashlib.sha1(PAYLOAD).hexdigest(),
            md5=hashlib.md5(PAYLOAD).hexdigest(),
            size_bytes=len(PAYLOAD),
            file_type=FileType.PE,
        )
    )
    job = Job(id=uuid.uuid4(), original_filename="invoice.exe", sample_sha256=digest)
    session.add(job)
    await session.commit()
    return job.id, digest


def _worker(
    session: AsyncSession,
    storage: InMemoryStorage,
    tmp_path: Path,
    *,
    registry: AnalyzerRegistry | None = None,
    triage: bool = True,
) -> TriageWorker:
    service = (
        TriageService(
            session=session,
            storage=storage,
            workspace=tmp_path / "workspace",
            registry=registry or AnalyzerRegistry([WellBehavedAnalyzer()]),
            limits=IsolationLimits(timeout_seconds=10.0),
        )
        if triage
        else None
    )
    return TriageWorker(
        DatabaseJobQueue(session),
        session=session,
        triage=service,
        worker_id="worker-1",
    )


@pytest.fixture
def storage() -> InMemoryStorage:
    return InMemoryStorage()


async def test_the_worker_triages_the_sample_it_claimed(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    _, digest = await _queued_job(session, storage, tmp_path)

    lease = await _worker(session, storage, tmp_path).process_one()

    assert lease is not None
    report = await latest_report(session, digest)
    assert report is not None
    assert report.status is TriageStatus.COMPLETE


async def test_the_job_is_left_running_with_no_outcome(
    session: AsyncSession,
    sessionmaker: async_sessionmaker[AsyncSession],
    storage: InMemoryStorage,
    tmp_path: Path,
) -> None:
    """AC-44. Triage is not a run, so none of the five outcomes is true of it."""
    job_id, _ = await _queued_job(session, storage, tmp_path)

    await _worker(session, storage, tmp_path).process_one()

    async with sessionmaker() as reader:
        job = await reader.get(Job, job_id)
        assert job is not None
        assert job.status is JobStatus.RUNNING
        assert job.run_outcome is None
        assert job.finished_at is None


async def test_a_failing_analyzer_does_not_fail_the_job(
    session: AsyncSession,
    sessionmaker: async_sessionmaker[AsyncSession],
    storage: InMemoryStorage,
    tmp_path: Path,
) -> None:
    """AC-29. A parser bug costs an analyzer, not a submission."""
    job_id, digest = await _queued_job(session, storage, tmp_path)
    worker = _worker(
        session,
        storage,
        tmp_path,
        registry=AnalyzerRegistry([CrashingAnalyzer(), WellBehavedAnalyzer("after")]),
    )

    lease = await worker.process_one()

    assert lease is not None
    async with sessionmaker() as reader:
        job = await reader.get(Job, job_id)
        assert job is not None
        assert job.status is JobStatus.RUNNING
        assert job.failure_reason is None

    report = await latest_report(session, digest)
    assert report is not None
    assert report.status is TriageStatus.PARTIAL


async def test_triage_blowing_up_entirely_leaves_the_job_claimed_and_running(
    session: AsyncSession,
    sessionmaker: async_sessionmaker[AsyncSession],
    storage: InMemoryStorage,
    tmp_path: Path,
) -> None:
    """The service itself failing - not an analyzer - is still not the job's fault.

    The lease then lapses and the reaper returns the job, which is the correct
    treatment of work that was accepted and not done.
    """

    class BrokenService:
        async def triage(self, sample: Sample) -> None:
            raise RuntimeError("triage subsystem unavailable")

    job_id, _ = await _queued_job(session, storage, tmp_path)
    worker = TriageWorker(
        DatabaseJobQueue(session),
        session=session,
        triage=BrokenService(),  # type: ignore[arg-type]
        worker_id="worker-1",
    )

    lease = await worker.process_one()

    assert lease is not None
    async with sessionmaker() as reader:
        job = await reader.get(Job, job_id)
        assert job is not None
        assert job.status is JobStatus.RUNNING


async def test_a_worker_without_triage_behaves_exactly_as_before(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """Triage can be switched off without changing the job lifecycle."""
    _, digest = await _queued_job(session, storage, tmp_path)

    lease = await _worker(session, storage, tmp_path, triage=False).process_one()

    assert lease is not None
    assert await latest_report(session, digest) is None
