"""v12 - the detonation worker finishes jobs with an outcome.

The worker is the first thing in the system that completes a job: it claims one
on the real queue, detonates the sample, and records which of the five states the
run reached. The tests hold the distinctions that matter - a sample outcome
finishes the job, a worker failure hands it back - and the one that matters most:
a run that saw nothing finishes the job as ``no_activity_observed``, never as a
clean, done result.
"""

from __future__ import annotations

import hashlib
import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.detonation.base import EvasionKnob
from app.detonation.evasion import EvasionProbe
from app.detonation.fake import FakeProvider, ScriptedOutcome
from app.detonation.service import DetonationService
from app.detonation.store import campaigns_for_sample, outcome_counts, runs_for_sample
from app.domain.enums import JobStatus, RunOutcome
from app.domain.models import Job, Sample
from app.filetypes.base import FileType
from app.queue.database import DatabaseJobQueue
from worker.detonation import DetonationWorker

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

PAYLOAD = b"MZ" + b"\x00" * 126
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


async def _queued_job(sessionmaker: async_sessionmaker[AsyncSession]) -> uuid.UUID:
    async with sessionmaker() as session:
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
        return job.id


def _worker(
    session: AsyncSession,
    provider: FakeProvider,
    *,
    base_timeout_seconds: float = 120.0,
) -> DetonationWorker:
    detonation = DetonationService(
        session=session, provider=provider, base_timeout_seconds=base_timeout_seconds
    )
    return DetonationWorker(
        DatabaseJobQueue(session), session=session, detonation=detonation
    )


async def _job(sessionmaker: async_sessionmaker[AsyncSession], job_id: uuid.UUID) -> Job:
    async with sessionmaker() as session:
        job = await session.get(Job, job_id)
        assert job is not None
        return job


class TestOutcomes:
    async def test_it_finishes_the_job_with_the_run_outcome(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        job_id = await _queued_job(sessionmaker)
        worker = _worker(session, FakeProvider(ScriptedOutcome.completed()))

        lease = await worker.process_one()

        assert lease is not None and lease.job_id == job_id
        job = await _job(sessionmaker, job_id)
        assert job.status is JobStatus.FINISHED
        assert job.run_outcome is RunOutcome.COMPLETED

        runs = await runs_for_sample(session, DIGEST)
        assert len(runs) == 1
        assert runs[0].outcome is RunOutcome.COMPLETED

    async def test_silence_finishes_as_no_activity_never_clean(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        job_id = await _queued_job(sessionmaker)
        worker = _worker(session, FakeProvider(ScriptedOutcome.no_activity()))

        await worker.process_one()

        job = await _job(sessionmaker, job_id)
        assert job.status is JobStatus.FINISHED
        assert job.run_outcome is RunOutcome.NO_ACTIVITY_OBSERVED
        assert job.run_outcome is not RunOutcome.COMPLETED

    async def test_a_crash_finishes_as_crashed_on_launch(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        job_id = await _queued_job(sessionmaker)
        worker = _worker(session, FakeProvider(ScriptedOutcome.crashed_on_launch()))

        await worker.process_one()

        job = await _job(sessionmaker, job_id)
        assert job.run_outcome is RunOutcome.CRASHED_ON_LAUNCH

    async def test_a_run_over_budget_finishes_as_timed_out(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        job_id = await _queued_job(sessionmaker)
        # Base timeout 1s, run would take 10s: over budget.
        provider = FakeProvider(ScriptedOutcome.completed(), run_duration_seconds=10.0)
        worker = _worker(session, provider, base_timeout_seconds=1.0)

        await worker.process_one()

        job = await _job(sessionmaker, job_id)
        assert job.run_outcome is RunOutcome.TIMED_OUT


class TestWorkerFailure:
    async def test_a_provider_failure_returns_the_job_to_the_queue(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """The worker failing is not a sample outcome: the job is retried, not finished."""
        job_id = await _queued_job(sessionmaker)
        worker = _worker(session, FakeProvider(fail_at="run"))

        await worker.process_one()

        job = await _job(sessionmaker, job_id)
        assert job.status is JobStatus.QUEUED
        assert job.run_outcome is None
        assert job.failure_reason is not None
        # The attempt counts - claiming incremented it - but no run was recorded.
        assert job.attempts == 1
        assert await runs_for_sample(session, DIGEST) == []


class TestDistribution:
    async def test_outcome_counts_report_every_state(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """The Gap-1 headline: no_activity_observed is a counted category, not a gap."""
        job_id = await _queued_job(sessionmaker)
        await _worker(session, FakeProvider(ScriptedOutcome.no_activity())).process_one()

        counts = await outcome_counts(session)

        # All five states are present as keys, and silence is one real run.
        assert set(counts) == set(RunOutcome)
        assert counts[RunOutcome.NO_ACTIVITY_OBSERVED] == 1
        assert counts[RunOutcome.COMPLETED] == 0
        assert job_id  # (used above)


class TestEvasionProbe:
    async def test_a_silent_run_triggers_a_probe_that_names_the_trigger(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """A run that goes silent is probed; the campaign is stored beside it."""
        job_id = await _queued_job(sessionmaker)
        # Silent at baseline, wakes only when a fake user is present.
        provider = FakeProvider(wakes_on={EvasionKnob.FAKE_USER})
        detonation = DetonationService(session=session, provider=provider)
        probe = EvasionProbe(session=session, provider=provider)
        worker = DetonationWorker(
            DatabaseJobQueue(session), session=session, detonation=detonation, probe=probe
        )

        await worker.process_one()

        job = await _job(sessionmaker, job_id)
        # The job's outcome is the honest baseline; the probe does not overturn it.
        assert job.run_outcome is RunOutcome.NO_ACTIVITY_OBSERVED
        async with sessionmaker() as verify:
            campaigns = await campaigns_for_sample(verify, DIGEST)
        assert len(campaigns) == 1
        assert campaigns[0].woke_under == ["fake_user"]

    async def test_a_run_that_did_something_is_not_probed(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        job_id = await _queued_job(sessionmaker)
        provider = FakeProvider(ScriptedOutcome.completed())
        detonation = DetonationService(session=session, provider=provider)
        probe = EvasionProbe(session=session, provider=provider)
        worker = DetonationWorker(
            DatabaseJobQueue(session), session=session, detonation=detonation, probe=probe
        )

        await worker.process_one()

        async with sessionmaker() as verify:
            assert await campaigns_for_sample(verify, DIGEST) == []
        assert job_id  # used above


class TestProfile:
    async def test_a_job_with_no_triage_report_still_detonates(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """A sample nothing triaged gets a format-only profile rather than failing."""
        job_id = await _queued_job(sessionmaker)
        worker = _worker(session, FakeProvider(ScriptedOutcome.completed()))

        await worker.process_one()

        job = await _job(sessionmaker, job_id)
        assert job.status is JobStatus.FINISHED
        runs = await runs_for_sample(session, DIGEST)
        assert runs[0].profile["execution_method"] == "direct"
