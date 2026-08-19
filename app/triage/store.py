"""Reading and writing triage reports.

Two operations and no third. Reports are inserted and looked up; nothing here
updates or deletes one. Re-triage inserts a new row and the old one stays, so
the question "what did the analyzer say at the time" always has an answer.

Lookup is by content and analyzer version together. Dropping the version from
the key would mean a fixed analyzer never reaching anything already analysed,
which is the quiet failure mode that makes a corpus rot.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.models import StaticReport
from app.triage.base import ANALYZER_VERSION, AnalyzerResult, TriageReport


async def save_report(
    session: AsyncSession,
    report: TriageReport,
    *,
    duration_ms: int = 0,
) -> StaticReport:
    """Add a report to the session. The caller commits.

    Not committed here on purpose: the worker stores a report inside the same
    transaction as the job state it belongs with, and a store that commits on
    its own would split that in two.
    """
    row = StaticReport(
        sample_sha256=report.sha256,
        analyzer_version=report.analyzer_version,
        status=report.status,
        features=report.features,
        results=[_result_row(result) for result in report.results],
        failed_analyzers=list(report.failed_analyzers),
        caps_hit=list(report.caps_hit),
        duration_ms=duration_ms or sum(result.duration_ms for result in report.results),
        created_at=report.created_at,
    )
    session.add(row)
    return row


async def latest_report(
    session: AsyncSession,
    sha256: str,
    *,
    analyzer_version: str = ANALYZER_VERSION,
) -> StaticReport | None:
    """The most recent report for these bytes at this analyzer version.

    Most recent rather than only: re-triage keeps the earlier report, and a
    reader asking for "the" report means the current one.
    """
    statement = (
        select(StaticReport)
        .where(
            StaticReport.sample_sha256 == sha256,
            StaticReport.analyzer_version == analyzer_version,
        )
        .order_by(StaticReport.created_at.desc(), StaticReport.id.desc())
        .limit(1)
    )
    return (await session.execute(statement)).scalars().first()


async def report_versions(session: AsyncSession, sha256: str) -> list[StaticReport]:
    """Every report ever produced for these bytes, newest first.

    The history, including reports written by analyzer versions no longer in
    use. This is what makes a months-old result explainable.
    """
    statement = (
        select(StaticReport)
        .where(StaticReport.sample_sha256 == sha256)
        .order_by(StaticReport.created_at.desc(), StaticReport.id.desc())
    )
    return list((await session.execute(statement)).scalars().all())


def _result_row(result: AnalyzerResult) -> dict[str, Any]:
    """One analyzer's outcome, as stored.

    Features are left out here because they are already in the report's
    ``features`` document; storing them twice would let the two copies drift.
    """
    return {
        "name": result.name,
        "status": result.status.value,
        "reason": result.reason,
        "caps_hit": list(result.caps_hit),
        "duration_ms": result.duration_ms,
    }
