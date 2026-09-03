"""v12b - the Differential Evasion Probe end to end.

The probe is the novelty made concrete: it re-runs a silent sample one knob at a
time and records which single change woke it up. These tests hold that behaviour -
a decoy names the one knob it reacted to, an inert sample stays silent across the
whole grid, each child gets its own clean machine, the campaign is bounded, and -
the boundary - none of it rewrites the silent run's outcome.
"""

from __future__ import annotations

import hashlib
import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.detonation.base import EvasionKnob
from app.detonation.evasion import EvasionProbe, EvasionSignal
from app.detonation.fake import FakeProvider
from app.domain.enums import RunOutcome
from app.domain.models import Job, RunRecord, Sample
from app.filetypes.base import FileType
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


async def _parent_run(
    sessionmaker: async_sessionmaker[AsyncSession],
    *,
    outcome: RunOutcome = RunOutcome.NO_ACTIVITY_OBSERVED,
) -> RunRecord:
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
        # Commit the job before the run: RunRecord has no ORM relationship to Job,
        # so the unit of work cannot order the two inserts on its own.
        await session.commit()

        run = RunRecord(
            job_id=job.id,
            sample_sha256=DIGEST,
            provider="fake",
            provider_version="1",
            outcome=outcome,
            profile={},
            artifacts=[],
            duration_ms=0,
        )
        session.add(run)
        await session.commit()
        return run


class TestProbe:
    async def test_it_names_the_one_knob_the_sample_woke_under(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        parent = await _parent_run(sessionmaker)
        provider = FakeProvider(wakes_on={EvasionKnob.FAKE_USER})
        probe = EvasionProbe(session=session, provider=provider)

        campaign = await probe.probe(parent, _profile())
        await session.commit()

        assert campaign is not None
        assert campaign.knobs_tried == ["clock", "vm_tells", "fake_user", "network"]
        assert campaign.woke_under == ["fake_user"]
        by_knob = {r["knob"]: r["activity_observed"] for r in campaign.results}
        assert by_knob["fake_user"] is True
        assert by_knob["clock"] is False
        assert by_knob["network"] is False

    async def test_each_child_run_gets_its_own_clean_machine(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        parent = await _parent_run(sessionmaker)
        provider = FakeProvider(wakes_on={EvasionKnob.FAKE_USER})
        probe = EvasionProbe(session=session, provider=provider)

        await probe.probe(parent, _profile())

        assert len(provider.acquired) == 4
        assert provider.acquired == provider.destroyed
        assert len(set(provider.acquired)) == 4  # a distinct, clean machine each time

    async def test_an_inert_sample_stays_silent_across_the_grid(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        parent = await _parent_run(sessionmaker)
        provider = FakeProvider(wakes_on=frozenset())  # wakes for nothing
        probe = EvasionProbe(session=session, provider=provider)

        campaign = await probe.probe(parent, _profile())
        await session.commit()

        assert campaign is not None
        assert campaign.woke_under == []

    async def test_a_run_that_was_not_silent_gets_no_campaign(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        parent = await _parent_run(sessionmaker, outcome=RunOutcome.COMPLETED)
        probe = EvasionProbe(session=session, provider=FakeProvider())

        assert await probe.probe(parent, _profile()) is None

    async def test_the_cost_cap_bounds_the_number_of_runs(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        parent = await _parent_run(sessionmaker)
        provider = FakeProvider(wakes_on={EvasionKnob.FAKE_USER})
        probe = EvasionProbe(session=session, provider=provider, max_runs=2)

        campaign = await probe.probe(parent, _profile())

        assert campaign is not None
        assert len(campaign.knobs_tried) == 2
        assert len(provider.acquired) == 2

    async def test_it_never_changes_the_parent_runs_outcome(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """The boundary: the probe measures the silence, it does not overturn it."""
        parent = await _parent_run(sessionmaker)
        provider = FakeProvider(wakes_on={EvasionKnob.FAKE_USER})
        probe = EvasionProbe(session=session, provider=provider)

        await probe.probe(parent, _profile())
        await session.commit()

        async with sessionmaker() as verify:
            reloaded = await verify.get(RunRecord, parent.id)
            assert reloaded is not None
            assert reloaded.outcome is RunOutcome.NO_ACTIVITY_OBSERVED

    async def test_the_campaign_yields_a_readable_evasion_signal(
        self, session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """The novelty end to end: silence -> probe -> a signal that names the trigger."""
        parent = await _parent_run(sessionmaker)
        provider = FakeProvider(wakes_on={EvasionKnob.FAKE_USER})
        campaign = await EvasionProbe(session=session, provider=provider).probe(parent, _profile())
        assert campaign is not None

        signal = EvasionSignal.from_campaign(campaign)

        assert signal.indication == "low"
        assert signal.triggers[0]["knob"] == "fake_user"
        assert "human" in signal.triggers[0]["meaning"]
