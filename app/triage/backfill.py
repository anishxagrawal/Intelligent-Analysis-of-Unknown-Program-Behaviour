"""Re-triaging samples whose newest report predates the current analyzer version.

When the analyzer version is bumped, every sample analysed under an older version
still has its old report and no new one. Reading "the" report for such a sample
returns nothing at the current version - correctly, because none exists - which
means a fixed or extended analyzer never reaches the corpus that most needs it.
This backfills that gap: it finds the samples with a report but none at the current
version, and re-triages each one.

It is deliberately conservative:

**It only touches samples that have been analysed before.** A sample with no report
at all is left alone. It was never triaged - perhaps triage was off when it arrived
- and manufacturing a report for it here would be a different decision from the one
this script is for, which is *re*-triage.

**It inserts, never updates.** Re-triage keeps the earlier report, so running this is
safe to repeat and never destroys the history that explains an older result.

**It commits per sample.** A failure partway through leaves the samples already done
done, rather than rolling back a day's work because the last one broke.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.config import Settings, get_settings
from app.db.session import create_engine, create_sessionmaker
from app.domain.models import Sample, StaticReport
from app.logging import configure_logging, get_logger
from app.storage.base import SampleStorage
from app.storage.factory import build_storage
from app.triage.base import ANALYZER_VERSION
from app.triage.service import build_triage_service

logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class BackfillResult:
    """What one backfill run did."""

    considered: int
    retriaged: int
    failed: int


async def find_stale_samples(
    session: AsyncSession, *, analyzer_version: str = ANALYZER_VERSION
) -> list[str]:
    """The digests with at least one report but none at ``analyzer_version``.

    A sample with no report at all is not stale - it was never triaged - so the
    outer set is samples that have been triaged, and the excluded set is those
    already current. What remains is exactly the work a version bump created.
    """
    current = select(StaticReport.sample_sha256).where(
        StaticReport.analyzer_version == analyzer_version
    )
    statement = (
        select(StaticReport.sample_sha256)
        .where(StaticReport.sample_sha256.not_in(current))
        .distinct()
    )
    return list((await session.execute(statement)).scalars().all())


async def backfill(
    sessionmaker: async_sessionmaker[AsyncSession],
    storage: SampleStorage,
    settings: Settings,
    *,
    analyzer_version: str = ANALYZER_VERSION,
    limit: int | None = None,
) -> BackfillResult:
    """Re-triage every stale sample, one transaction each.

    A fresh session per sample keeps a failure isolated to the sample that caused
    it: the report that did land is committed, and the next sample starts clean
    rather than inside a transaction the failure poisoned.
    """
    async with sessionmaker() as reader:
        digests = await find_stale_samples(reader, analyzer_version=analyzer_version)

    if limit is not None:
        digests = digests[:limit]

    retriaged = 0
    failed = 0
    for digest in digests:
        try:
            async with sessionmaker() as session:
                sample = await session.get(Sample, digest)
                if sample is None:  # pragma: no cover - a report's FK guarantees the sample
                    continue
                service = build_triage_service(
                    session=session, storage=storage, settings=settings
                )
                await service.triage(sample, force=True)
                await session.commit()
            retriaged += 1
        except Exception:
            # One sample failing must not stop the backfill; log and carry on, the
            # same containment the triage pipeline applies everywhere else.
            failed += 1
            logger.exception("backfill failed for a sample", extra={"sha256": digest})

    logger.info(
        "backfill complete",
        extra={"considered": len(digests), "retriaged": retriaged, "failed": failed},
    )
    return BackfillResult(considered=len(digests), retriaged=retriaged, failed=failed)


async def main(settings: Settings | None = None) -> BackfillResult:
    """Run a backfill against the configured database."""
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    engine = create_engine(settings)
    sessionmaker = create_sessionmaker(engine)
    storage = build_storage(settings)
    try:
        return await backfill(sessionmaker, storage, settings)
    finally:
        await engine.dispose()


if __name__ == "__main__":  # pragma: no cover - CLI entry
    asyncio.run(main())
