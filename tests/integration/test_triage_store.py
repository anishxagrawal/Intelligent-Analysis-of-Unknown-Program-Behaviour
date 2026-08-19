"""Phase 6.5 - triage reports are stored, found again, and never overwritten.

Reports are keyed by content and analyzer version, which is what makes two
things work: resubmitting a file reuses the analysis instead of repeating it,
and "re-triage everything analysed before version X" is a query rather than an
excavation.

Nothing here overwrites. A report is a record of what an analyzer said at a
moment, and a record that can be edited answers no question worth asking - the
same argument the audit trail is built on.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.models import Sample
from app.filetypes.base import FileType
from app.triage.base import AnalyzerResult, TriageReport, TriageStatus
from app.triage.store import latest_report, report_versions, save_report

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

DIGEST = "b" * 64
OTHER_DIGEST = "c" * 64


async def _store_sample(session: AsyncSession, digest: str = DIGEST) -> Sample:
    sample = Sample(
        sha256=digest,
        sha1="a" * 40,
        md5="d" * 32,
        size_bytes=64,
        file_type=FileType.PE,
    )
    session.add(sample)
    await session.commit()
    return sample


def _report(
    digest: str = DIGEST,
    *,
    analyzer_version: str = "1",
    results: tuple[AnalyzerResult, ...] | None = None,
) -> TriageReport:
    return TriageReport.from_results(
        sha256=digest,
        analyzer_version=analyzer_version,
        results=results
        or (
            AnalyzerResult.ok("byte_profile", {"size_bytes": 64, "shannon_entropy": 1.5}),
            AnalyzerResult.skipped("pe_structure", "not implemented until v7"),
        ),
    )


class TestSaving:
    async def test_a_report_round_trips(self, session: AsyncSession) -> None:
        await _store_sample(session)

        await save_report(session, _report())
        await session.commit()

        stored = await latest_report(session, DIGEST, analyzer_version="1")

        assert stored is not None
        assert stored.status is TriageStatus.COMPLETE
        assert stored.features["byte_profile"]["shannon_entropy"] == 1.5

    async def test_per_analyzer_outcomes_survive_the_round_trip(
        self, session: AsyncSession
    ) -> None:
        """A stored report has to say which analyzer failed and why.

        Storing only the merged features would leave a report that is missing a
        section with no way to tell whether the analyzer broke, declined, or was
        never configured.
        """
        await _store_sample(session)
        await save_report(
            session,
            _report(
                results=(
                    AnalyzerResult.ok("byte_profile", {"size_bytes": 64}),
                    AnalyzerResult.failed("pe_structure", "ValueError: malformed header"),
                )
            ),
        )
        await session.commit()

        stored = await latest_report(session, DIGEST)

        assert stored is not None
        assert stored.status is TriageStatus.PARTIAL
        assert stored.failed_analyzers == ["pe_structure"]
        by_name = {entry["name"]: entry for entry in stored.results}
        assert by_name["pe_structure"]["status"] == "failed"
        assert by_name["pe_structure"]["reason"] == "ValueError: malformed header"

    async def test_cap_hits_are_stored(self, session: AsyncSession) -> None:
        await _store_sample(session)
        await save_report(
            session,
            _report(
                results=(
                    AnalyzerResult.ok("strings", {"count": 10}, caps_hit=("max_strings",)),
                )
            ),
        )
        await session.commit()

        stored = await latest_report(session, DIGEST)

        assert stored is not None
        assert stored.caps_hit == ["strings:max_strings"]

    async def test_the_analyzer_version_is_recorded(self, session: AsyncSession) -> None:
        await _store_sample(session)
        await save_report(session, _report(analyzer_version="7"))
        await session.commit()

        stored = await latest_report(session, DIGEST, analyzer_version="7")

        assert stored is not None
        assert stored.analyzer_version == "7"

    async def test_a_report_for_an_unknown_sample_is_refused(
        self, session: AsyncSession
    ) -> None:
        """The foreign key is the point: a report about nothing is not evidence."""
        from sqlalchemy.exc import IntegrityError

        await save_report(session, _report(digest="f" * 64))

        with pytest.raises(IntegrityError):
            await session.commit()


class TestLookup:
    async def test_nothing_stored_returns_none(self, session: AsyncSession) -> None:
        assert await latest_report(session, DIGEST) is None

    async def test_lookup_is_scoped_to_one_sample(self, session: AsyncSession) -> None:
        await _store_sample(session)
        await _store_sample(session, OTHER_DIGEST)
        await save_report(session, _report(DIGEST))
        await session.commit()

        assert await latest_report(session, OTHER_DIGEST) is None

    async def test_a_report_from_another_analyzer_version_is_not_reused(
        self, session: AsyncSession
    ) -> None:
        """The reason the version is part of the key.

        Reusing an older analysis because it exists would mean a fixed analyzer
        never gets applied to anything already in the corpus.
        """
        await _store_sample(session)
        await save_report(session, _report(analyzer_version="1"))
        await session.commit()

        assert await latest_report(session, DIGEST, analyzer_version="2") is None

    async def test_the_most_recent_report_wins(self, session: AsyncSession) -> None:
        """Re-triage in v10 keeps the old report. The reader wants the new one."""
        await _store_sample(session)
        earlier = _report(
            results=(AnalyzerResult.ok("byte_profile", {"generation": "first"}),)
        )
        object.__setattr__(earlier, "created_at", datetime(2020, 1, 1, tzinfo=UTC))
        await save_report(session, earlier)
        await save_report(
            session,
            _report(results=(AnalyzerResult.ok("byte_profile", {"generation": "second"}),)),
        )
        await session.commit()

        stored = await latest_report(session, DIGEST)

        assert stored is not None
        assert stored.features["byte_profile"]["generation"] == "second"

    async def test_re_triage_preserves_the_earlier_report(self, session: AsyncSession) -> None:
        await _store_sample(session)
        await save_report(session, _report())
        await save_report(session, _report())
        await session.commit()

        assert len(await report_versions(session, DIGEST)) == 2

    async def test_reports_carry_their_own_identity_and_timestamps(
        self, session: AsyncSession
    ) -> None:
        await _store_sample(session)
        await save_report(session, _report())
        await session.commit()

        stored = await latest_report(session, DIGEST)

        assert stored is not None
        assert isinstance(stored.id, uuid.UUID)
        assert stored.created_at.tzinfo is not None
