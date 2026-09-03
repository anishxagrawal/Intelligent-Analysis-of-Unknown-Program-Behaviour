"""v18 - the telemetry store and replay end to end.

Two things prove the stage. A detonation stores its normalised trace, so a run's
telemetry is retained. And that trace can be re-analysed later with no provider and
no machine anywhere in sight - which is the decoupling the whole store exists for.
"""

from __future__ import annotations

import hashlib
import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.detonation.base import Artifact, DetonationResult
from app.detonation.fake import FakeProvider
from app.detonation.service import DetonationService
from app.detonation.store import latest_run
from app.domain.models import Job, Sample
from app.filetypes.base import FileType
from app.telemetry.replay import replay_run, replay_sample, summarise_events
from app.telemetry.store import load_events, trace_for_run
from app.telemetry.synthetic import synthetic_trace
from app.triage.profile import DetonationProfile

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

PAYLOAD = b"MZ" + b"\x00" * 126
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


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


def _busy_result() -> DetonationResult:
    return DetonationResult(
        launched=True,
        activity_observed=True,
        artifacts=(Artifact(name="dump.bin", kind="memory_dump", size_bytes=10),),
        events=tuple(synthetic_trace()),
    )


async def _job(session: AsyncSession) -> Job:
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


class TestStore:
    async def test_a_detonation_stores_its_normalised_trace(self, session: AsyncSession) -> None:
        job = await _job(session)
        service = DetonationService(session=session, provider=FakeProvider(_busy_result()))

        record = await service.detonate(job, _profile())
        await session.commit()

        trace = await trace_for_run(session, record.id)
        assert trace is not None
        assert trace.event_count == len(synthetic_trace())
        # The stored events reconstruct faithfully.
        events = load_events(trace)
        assert [e.action for e in events] == [e.action for e in synthetic_trace()]

    async def test_a_silent_run_stores_an_empty_trace(self, session: AsyncSession) -> None:
        job = await _job(session)
        service = DetonationService(
            session=session,
            provider=FakeProvider(DetonationResult(launched=True, activity_observed=False)),
        )

        record = await service.detonate(job, _profile())
        await session.commit()

        trace = await trace_for_run(session, record.id)
        assert trace is not None
        assert trace.event_count == 0


class TestReplay:
    async def test_a_run_is_re_analysed_from_storage_with_no_provider(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """The point of the stage: analysis runs over stored events, no VM involved."""
        job = await _job(session)
        service = DetonationService(session=session, provider=FakeProvider(_busy_result()))
        record = await service.detonate(job, _profile())
        await session.commit()

        # A fresh session with no provider anywhere: pure re-analysis of history.
        async with sessionmaker() as replay_session:
            summary = await replay_run(replay_session, record.id, summarise_events)

        assert summary is not None
        assert summary["event_count"] == len(synthetic_trace())

    async def test_replay_over_a_sample_covers_every_stored_run(
        self, session: AsyncSession
    ) -> None:
        job = await _job(session)
        service = DetonationService(session=session, provider=FakeProvider(_busy_result()))
        await service.detonate(job, _profile())
        await session.commit()
        await service.detonate(job, _profile())
        await session.commit()

        summaries = await replay_sample(session, DIGEST, summarise_events)
        assert len(summaries) == 2

    async def test_replay_of_an_unknown_run_is_none(self, session: AsyncSession) -> None:
        assert await replay_run(session, uuid.uuid4(), summarise_events) is None
        # sanity: the store lookup path is exercised
        assert await latest_run(session, uuid.uuid4()) is None
