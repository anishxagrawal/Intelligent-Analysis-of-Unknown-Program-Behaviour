"""Run analysis queries.

A run is one detonation of one sample. Its Stage 6 analysis - the verdict, its
confidence, and the evidence behind it - is read here. The analysis is a property
of the run rather than the sample, because behaviour is per run: the same bytes
run twice can behave differently, and each run gets its own verdict.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis.store import latest_report
from app.api.deps import get_session
from app.api.errors import AnalysisReportNotFoundError, RunNotFoundError
from app.domain.models import RunRecord
from app.domain.schemas import AnalysisReportRead
from app.security.auth import Caller, require_scope
from app.security.scopes import Scope

router = APIRouter(prefix="/runs", tags=["runs"])


@router.get(
    "/{run_id}/analysis",
    response_model=AnalysisReportRead,
    summary="Fetch what the analysis engine concluded about this run",
)
async def read_run_analysis(
    run_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
    caller: Caller = Depends(require_scope(Scope.ANALYSIS_READ)),
) -> AnalysisReportRead:
    """Return the current-version analysis for one run.

    A 404 distinguishes two things a caller must tell apart: no such run, and a run
    that exists but has not been analysed at the current engine version. Silence is
    never reported as a clean verdict here - an unanalysed run has no report, and an
    analysed silent run has an ``inconclusive`` band.
    """
    run = await session.get(RunRecord, run_id)
    if run is None:
        raise RunNotFoundError(f"No run with id {run_id}.")

    report = await latest_report(session, run_id)
    if report is None:
        raise AnalysisReportNotFoundError(
            f"Run {run_id} has not been analysed at the current analysis version."
        )
    return AnalysisReportRead.from_row(report)
