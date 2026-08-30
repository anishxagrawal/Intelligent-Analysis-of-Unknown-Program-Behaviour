"""Job status queries.

v1 supports fetching one job by id. Listing, filtering and pagination arrive
later, once there is a lifecycle worth filtering on.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session
from app.api.errors import JobNotFoundError, TriageReportNotFoundError
from app.domain.models import Job
from app.domain.schemas import JobRead, TriageReportRead
from app.security.auth import Caller, require_scope
from app.security.scopes import Scope
from app.services.intake import find_sample
from app.triage.store import latest_report

router = APIRouter(prefix="/jobs", tags=["jobs"])


@router.get("/{job_id}", response_model=JobRead, summary="Fetch one job")
async def read_job(
    job_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    caller: Caller = Depends(require_scope(Scope.JOBS_READ)),
) -> JobRead:
    """Return a single job, or a problem-details 404 if it does not exist."""
    job = await session.get(Job, job_id)
    if job is None:
        raise JobNotFoundError(f"No job with id {job_id}.")
    return JobRead.from_job(job)


@router.get(
    "/{job_id}/triage",
    response_model=TriageReportRead,
    summary="Fetch what static triage observed about this job's sample",
)
async def read_job_triage(
    job_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    caller: Caller = Depends(require_scope(Scope.TRIAGE_READ)),
) -> TriageReportRead:
    """Return the triage report for the sample this job refers to.

    The report belongs to the sample rather than to the job - the analysis is a
    property of the bytes - so two jobs for identical files answer here with the
    same report. That is the intent, not a coincidence.
    """
    job = await session.get(Job, job_id)
    if job is None:
        raise JobNotFoundError(f"No job with id {job_id}.")

    report = await latest_report(session, job.sample_sha256)
    if report is None:
        raise TriageReportNotFoundError(
            f"The sample for job {job_id} has not been triaged at the current analyzer version."
        )
    # The sample carries the format; the report is keyed by content and does not.
    sample = await find_sample(session, job.sample_sha256)
    if sample is None:  # pragma: no cover - a report cannot outlive its sample
        raise TriageReportNotFoundError(f"The sample for job {job_id} is missing.")
    return TriageReportRead.from_report(report, file_type=sample.file_type)
