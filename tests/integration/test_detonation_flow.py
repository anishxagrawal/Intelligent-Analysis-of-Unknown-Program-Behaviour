"""v11 - detonating a job and storing the run record.

The service turns a raw provider result into a stored run record. The tests hold
the two things v11 must get right end to end: the record carries the run's
provenance and outcome, and a run that observed nothing is stored as
``no_activity_observed`` - never as completed, never as clean. Re-detonation
inserts a second record and keeps the first.
"""

from __future__ import annotations

import hashlib
import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.detonation.fake import FakeProvider, ScriptedOutcome
from app.detonation.service import DetonationService
from app.detonation.store import latest_run, runs_for_sample
from app.domain.enums import RunOutcome
from app.domain.models import Job, Sample
from app.filetypes.base import FileType
from app.triage.profile import DetonationProfile

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

PAYLOAD = b"MZ" + b"\x00" * 126


def _profile() -> DetonationProfile:
    return DetonationProfile(
        profile_rules_version="1",
        file_type="pe",
        execution_method="direct",
        arguments=[],
        privilege="user",
        timeout_multiplier=1.0,
        evidence={
            "execution_method": "the PE is an executable image, so it runs directly",
            "arguments": "none",
            "privilege": "user",
            "timeout_multiplier": "base",
        },
    )


async def _job(session: AsyncSession) -> Job:
    digest = hashlib.sha256(PAYLOAD).hexdigest()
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
    return job


class TestDetonate:
    async def test_it_stores_a_run_record_with_provenance_and_outcome(
        self, session: AsyncSession
    ) -> None:
        job = await _job(session)
        provider = FakeProvider(ScriptedOutcome.completed())
        service = DetonationService(session=session, provider=provider)

        record = await service.detonate(job, _profile())
        await session.commit()

        assert record.job_id == job.id
        assert record.sample_sha256 == job.sample_sha256
        assert record.provider == "fake"
        assert record.provider_version == "1"
        assert record.outcome is RunOutcome.COMPLETED
        assert record.profile["execution_method"] == "direct"
        assert record.duration_ms >= 0
        assert record.failure_reason is None

    async def test_a_silent_run_is_recorded_as_no_activity_never_clean(
        self, session: AsyncSession
    ) -> None:
        """The whole reason the stage exists: silence is not safety."""
        job = await _job(session)
        provider = FakeProvider(ScriptedOutcome.no_activity())
        service = DetonationService(session=session, provider=provider)

        record = await service.detonate(job, _profile())
        await session.commit()

        assert record.outcome is RunOutcome.NO_ACTIVITY_OBSERVED
        assert record.outcome is not RunOutcome.COMPLETED

    async def test_a_crash_records_a_failure_reason(self, session: AsyncSession) -> None:
        job = await _job(session)
        provider = FakeProvider(ScriptedOutcome.crashed_on_launch("access denied"))
        service = DetonationService(session=session, provider=provider)

        record = await service.detonate(job, _profile())
        await session.commit()

        assert record.outcome is RunOutcome.CRASHED_ON_LAUNCH
        assert record.failure_reason == "access denied"

    async def test_redetonation_keeps_the_earlier_record(self, session: AsyncSession) -> None:
        job = await _job(session)
        provider = FakeProvider(ScriptedOutcome.completed())
        service = DetonationService(session=session, provider=provider)

        first = await service.detonate(job, _profile())
        await session.commit()
        second = await service.detonate(job, _profile())
        await session.commit()

        assert second.id != first.id
        runs = await runs_for_sample(session, job.sample_sha256)
        assert len(runs) == 2
        assert (await latest_run(session, job.id)).id == second.id
