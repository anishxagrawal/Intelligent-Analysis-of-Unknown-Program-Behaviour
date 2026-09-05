"""v19 acceptance - the analysis skeleton, end to end.

A detonation stores a run's telemetry (v18); v19 analyses that stored run with no
provider and no machine, and stores a report that an authorised caller can read.
The criteria hold the skeleton's promises: the report is stored and keyed by run
and analysis version (AC-63), the analysis runs through the replay seam (AC-64),
the dynamic vector is total (AC-65), every finding carries its evidence (AC-66), a
silent run is never called clean (AC-67), and the verdict is confined to the
analysis package (AC-68).

DB-backed, so these run under Postgres. They were written against the v18
integration fixtures and are green wherever the database suite runs.
"""

from __future__ import annotations

import hashlib
import json
import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.analysis.engine import MASS_FILE_WRITE_THRESHOLD, analysis_for
from app.analysis.report import ANALYSIS_VERSION, VerdictBand
from app.analysis.store import latest_report, report_versions, save_report
from app.detonation.base import DetonationResult
from app.detonation.fake import FakeProvider
from app.detonation.service import DetonationService
from app.domain.enums import RunOutcome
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


def _busy() -> DetonationResult:
    return DetonationResult(
        launched=True, activity_observed=True, events=tuple(synthetic_trace())
    )


def _mass_write_events() -> tuple[Event, ...]:
    return tuple(
        Event(
            sensor=EventSensor.FILESYSTEM,
            action="file.write",
            ts=float(i),
            target=f"C:/victim/file{i}.dat",
        )
        for i in range(MASS_FILE_WRITE_THRESHOLD)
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


async def _detonate(session: AsyncSession, result: DetonationResult) -> RunRecord:
    service = DetonationService(session=session, provider=FakeProvider(result))
    job = await _job(session)
    record = await service.detonate(job, _profile())
    await session.commit()
    return record


async def _analyse_and_store(session: AsyncSession, record: RunRecord) -> None:
    analysis = analysis_for(
        run_id=record.id, sample_sha256=record.sample_sha256, run_outcome=record.outcome
    )
    report = await replay_run(session, record.id, analysis)
    assert report is not None
    await save_report(session, report)
    await session.commit()


async def test_ac63_report_is_stored_keyed_by_run_and_version(session: AsyncSession) -> None:
    record = await _detonate(
        session, _busy()
    )
    await _analyse_and_store(session, record)

    stored = await latest_report(session, record.id)
    assert stored is not None
    assert stored.run_id == record.id
    assert stored.analysis_version == ANALYSIS_VERSION
    # Insert-only: analysing again adds a row rather than mutating one.
    await _analyse_and_store(session, record)
    assert len(await report_versions(session, record.id)) == 2


async def test_ac64_analysis_runs_through_replay_with_no_provider(
    session: AsyncSession, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    record = await _detonate(
        session, _busy()
    )
    # A fresh session, no provider anywhere: pure re-analysis of stored events.
    async with sessionmaker() as replay_session:
        analysis = analysis_for(
            run_id=record.id, sample_sha256=record.sample_sha256, run_outcome=record.outcome
        )
        report = await replay_run(replay_session, record.id, analysis)
    assert report is not None
    assert report.events_analysed == len(synthetic_trace())


async def test_ac65_dynamic_vector_is_total(session: AsyncSession) -> None:
    busy = await _detonate(
        session, _busy()
    )
    await _analyse_and_store(session, busy)
    stored = await latest_report(session, busy.id)
    assert stored is not None
    read = AnalysisReportRead.from_row(stored)
    # Every field present; a run that touched every sensor has the same shape as one
    # that touched none.
    assert set(read.dynamic_features.model_dump()) == set(
        type(read.dynamic_features)().model_dump()
    )


async def test_ac66_every_finding_carries_evidence(session: AsyncSession) -> None:
    record = await _detonate(
        session,
        DetonationResult(launched=True, activity_observed=True, events=_mass_write_events()),
    )
    await _analyse_and_store(session, record)

    stored = await latest_report(session, record.id)
    assert stored is not None
    read = AnalysisReportRead.from_row(stored)
    assert read.findings, "the mass-write run should have produced a finding"
    for finding in read.findings:
        assert finding.evidence, "a stored finding with no evidence is a boundary breach"
    assert read.verdict.band is VerdictBand.LOW


async def test_ac67_a_silent_run_is_never_clean(session: AsyncSession) -> None:
    record = await _detonate(session, DetonationResult(launched=True, activity_observed=False))
    assert record.outcome is RunOutcome.NO_ACTIVITY_OBSERVED
    await _analyse_and_store(session, record)

    stored = await latest_report(session, record.id)
    assert stored is not None
    read = AnalysisReportRead.from_row(stored)
    assert read.verdict.band is VerdictBand.INCONCLUSIVE
    assert read.run_outcome is RunOutcome.NO_ACTIVITY_OBSERVED
    # The stored verdict names no cleanliness.
    blob = json.dumps(read.verdict.model_dump(mode="json"), default=str).lower()
    for word in ("benign", "clean"):
        assert word not in blob


async def test_ac68_descriptive_half_of_the_report_is_verdict_free(session: AsyncSession) -> None:
    record = await _detonate(
        session, _busy()
    )
    await _analyse_and_store(session, record)
    stored = await latest_report(session, record.id)
    assert stored is not None
    features_blob = json.dumps(stored.dynamic_features, default=str).lower()
    for word in VERDICT_WORDS:
        assert word not in features_blob
