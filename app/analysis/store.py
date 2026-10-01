"""Reading and writing analysis reports.

Insert and look up; nothing here updates or deletes a report. A re-analysis on a
newer engine inserts another row and the earlier verdict stays, so "what did the
engine conclude at the time" always has an answer.

Lookup is by run and analysis version together. Dropping the version from the key
would mean a newer engine silently reusing an older engine's verdict, which is the
quiet failure that makes a re-analysis pointless.

The v20 behaviour views are written as ``None`` when a report does not carry them,
rather than as an empty document. A report from the v19 engine has no graph; a report
from the v20 engine over a silent run has an empty one. Those are different facts and
the column keeps them different.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis.report import ANALYSIS_VERSION
from app.analysis.report import AnalysisReport as AnalysisReportModel
from app.domain.models import AnalysisReport


async def save_report(
    session: AsyncSession,
    report: AnalysisReportModel,
) -> AnalysisReport:
    """Add an analysis report to the session. The caller commits.

    Not committed here on purpose: an analysis is stored inside the same
    transaction as whatever produced it, and a store that committed on its own
    would split that in two.
    """
    verdict = report.verdict
    row = AnalysisReport(
        run_id=report.run_id,
        sample_sha256=report.sample_sha256,
        analysis_version=report.analysis_version,
        run_outcome=report.run_outcome,
        dynamic_features=report.dynamic_features.model_dump(mode="json"),
        findings=[finding.model_dump(mode="json") for finding in report.findings],
        verdict=verdict.model_dump(mode="json"),
        verdict_band=verdict.band.name.lower(),
        events_analysed=report.events_analysed,
        stream_truncated=report.stream_truncated,
        graph_summary=(
            report.graph_summary.model_dump(mode="json")
            if report.graph_summary is not None
            else None
        ),
        sequence_summary=(
            report.sequence_summary.model_dump(mode="json")
            if report.sequence_summary is not None
            else None
        ),
        behaviour_embedding=(
            report.embedding.model_dump(mode="json") if report.embedding is not None else None
        ),
    )
    session.add(row)
    return row


async def latest_report(
    session: AsyncSession,
    run_id: uuid.UUID,
    *,
    analysis_version: str = ANALYSIS_VERSION,
) -> AnalysisReport | None:
    """The most recent analysis for one run at this analysis version.

    Most recent rather than only: a re-analysis keeps the earlier report, and a
    reader asking for "the" analysis means the current one.
    """
    statement = (
        select(AnalysisReport)
        .where(
            AnalysisReport.run_id == run_id,
            AnalysisReport.analysis_version == analysis_version,
        )
        .order_by(AnalysisReport.created_at.desc(), AnalysisReport.id.desc())
        .limit(1)
    )
    return (await session.execute(statement)).scalars().first()


async def report_versions(session: AsyncSession, run_id: uuid.UUID) -> list[AnalysisReport]:
    """Every analysis ever produced for one run, newest first.

    The history, including analyses written by engine versions no longer in use -
    what makes a months-old verdict explainable against the engine that reached it.
    """
    statement = (
        select(AnalysisReport)
        .where(AnalysisReport.run_id == run_id)
        .order_by(AnalysisReport.created_at.desc(), AnalysisReport.id.desc())
    )
    return list((await session.execute(statement)).scalars().all())
