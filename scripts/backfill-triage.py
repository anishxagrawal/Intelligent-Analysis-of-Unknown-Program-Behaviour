"""Re-triage samples analysed by an older analyzer version.

    python scripts/backfill-triage.py           # analyse everything not current
    python scripts/backfill-triage.py --dry-run  # list what would run, change nothing

Analyzers improve, and a report is keyed by the analyzer version that produced
it. This script finds every stored sample that has no report at the *current*
version - because it was analysed by an older one, or never analysed at all - and
runs triage for it under today's build. The earlier reports are left untouched:
the triage store only ever inserts, so the history of what each build said
survives, and a result explained months later can still be traced to exactly the
analyzer that produced it.

It is deliberately idempotent. A sample already current is skipped, so the script
can be run repeatedly and after a partial run without doing the same work twice or
producing duplicate reports.
"""

from __future__ import annotations

import argparse
import asyncio

from sqlalchemy import select

from app.config import get_settings
from app.db.session import create_engine, create_sessionmaker
from app.domain.models import Sample
from app.storage.factory import build_storage
from app.triage.base import ANALYZER_VERSION
from app.triage.service import build_triage_service
from app.triage.store import latest_report


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="List the samples that would be re-triaged, and change nothing.",
    )
    return parser.parse_args(argv)


async def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    settings = get_settings()
    engine = create_engine(settings)
    storage = build_storage(settings)

    analysed = 0
    skipped = 0
    try:
        sessionmaker = create_sessionmaker(engine)
        async with sessionmaker() as read_session:
            digests = list(
                (await read_session.execute(select(Sample.sha256))).scalars().all()
            )

        for digest in digests:
            # A fresh session per sample so one failure cannot poison the rest,
            # and so a long backfill commits its progress as it goes.
            async with sessionmaker() as session:
                current = await latest_report(
                    session, digest, analyzer_version=ANALYZER_VERSION
                )
                if current is not None:
                    skipped += 1
                    continue

                if args.dry_run:
                    print(f"would re-triage {digest}")
                    analysed += 1
                    continue

                sample = await session.get(Sample, digest)
                if sample is None:  # pragma: no cover - the digest just came from Sample
                    continue

                service = build_triage_service(
                    session=session, storage=storage, settings=settings
                )
                report = await service.triage(sample)
                await session.commit()
                analysed += 1
                print(f"triaged {digest} -> {report.status.value}")
    finally:
        await engine.dispose()

    verb = "would re-triage" if args.dry_run else "re-triaged"
    print()
    print(f"{verb} {analysed} sample(s); {skipped} already at analyzer version {ANALYZER_VERSION}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
