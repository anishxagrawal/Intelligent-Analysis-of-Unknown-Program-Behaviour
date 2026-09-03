"""Reading and writing run records.

Insert and look up; nothing here updates or deletes a run. A re-detonation adds
a row and the earlier one stays, so "what did this run produce at the time" always
has an answer - the same discipline the triage store keeps.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.detonation.base import DetonationResult
from app.domain.enums import RunOutcome
from app.domain.models import EvasionCampaign, Job, RunRecord
from app.triage.profile import DetonationProfile


async def save_run_record(
    session: AsyncSession,
    *,
    job: Job,
    provider: str,
    provider_version: str,
    profile: DetonationProfile,
    outcome: RunOutcome,
    result: DetonationResult,
    started_at: datetime,
    finished_at: datetime,
    snapshot_id: str | None = None,
    failure_reason: str | None = None,
) -> RunRecord:
    """Add a run record to the session. The caller commits.

    Not committed here on purpose: v12's worker will store a run inside the same
    transaction as the job transition it belongs with, and a store that committed
    on its own would split that in two.
    """
    duration_ms = max(int((finished_at - started_at).total_seconds() * 1000), 0)
    row = RunRecord(
        job_id=job.id,
        sample_sha256=job.sample_sha256,
        provider=provider,
        provider_version=provider_version,
        outcome=outcome,
        profile=profile.model_dump(),
        snapshot_id=snapshot_id,
        artifacts=[artifact.as_dict() for artifact in result.artifacts],
        failure_reason=failure_reason,
        started_at=started_at,
        finished_at=finished_at,
        duration_ms=duration_ms,
    )
    session.add(row)
    return row


async def latest_run(session: AsyncSession, job_id: uuid.UUID) -> RunRecord | None:
    """The most recent run for a job, or ``None`` if it has not been detonated."""
    statement = (
        select(RunRecord)
        .where(RunRecord.job_id == job_id)
        .order_by(RunRecord.created_at.desc(), RunRecord.id.desc())
        .limit(1)
    )
    return (await session.execute(statement)).scalars().first()


async def runs_for_sample(session: AsyncSession, sha256: str) -> list[RunRecord]:
    """Every run ever produced for these bytes, newest first."""
    statement = (
        select(RunRecord)
        .where(RunRecord.sample_sha256 == sha256)
        .order_by(RunRecord.created_at.desc(), RunRecord.id.desc())
    )
    return list((await session.execute(statement)).scalars().all())


async def outcome_counts(session: AsyncSession) -> dict[RunOutcome, int]:
    """How many runs reached each outcome - the Gap-1 headline distribution.

    Every one of the five outcomes is a key, including the ones with zero runs,
    because the point of the table is that ``no_activity_observed`` is a real and
    countable category. Reporting it only when non-empty would let it round to
    nothing on exactly the day it matters.
    """
    statement = select(RunRecord.outcome, func.count()).group_by(RunRecord.outcome)
    rows = (await session.execute(statement)).all()
    counts = {outcome: 0 for outcome in RunOutcome}
    for outcome, total in rows:
        counts[outcome] = total
    return counts


async def campaign_for_run(
    session: AsyncSession, parent_run_id: uuid.UUID
) -> EvasionCampaign | None:
    """The most recent evasion campaign for a silent run, or ``None``."""
    statement = (
        select(EvasionCampaign)
        .where(EvasionCampaign.parent_run_id == parent_run_id)
        .order_by(EvasionCampaign.created_at.desc(), EvasionCampaign.id.desc())
        .limit(1)
    )
    return (await session.execute(statement)).scalars().first()


async def campaigns_for_sample(session: AsyncSession, sha256: str) -> list[EvasionCampaign]:
    """Every evasion campaign ever run for these bytes, newest first."""
    statement = (
        select(EvasionCampaign)
        .where(EvasionCampaign.sample_sha256 == sha256)
        .order_by(EvasionCampaign.created_at.desc(), EvasionCampaign.id.desc())
    )
    return list((await session.execute(statement)).scalars().all())
