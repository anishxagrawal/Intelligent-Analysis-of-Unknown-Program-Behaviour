"""Phase 6.7 - reading a triage report over HTTP.

A report is descriptive, not dangerous: it is text about a file rather than the
file. So it gets its own scope, separate from ``samples:download``, and a
dashboard can be allowed to read what triage found without ever being allowed to
fetch the bytes it found it in.

The response is checked for two things. It must carry the per-analyzer detail,
because a report that only merges features cannot say what broke. And it must
contain no verdict, because Stage 2 does not have one to give.
"""

from __future__ import annotations

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.domain.models import Sample
from app.filetypes.base import FileType
from app.security.scopes import Scope
from app.triage.base import AnalyzerResult, TriageReport
from app.triage.store import save_report
from tests.integration.test_auth import issue_key

pytestmark = pytest.mark.integration

DIGEST = "1" * 64


async def _stored_report(
    sessionmaker: async_sessionmaker[AsyncSession],
    *,
    digest: str = DIGEST,
    results: tuple[AnalyzerResult, ...] | None = None,
) -> None:
    async with sessionmaker() as session:
        session.add(
            Sample(
                sha256=digest,
                sha1="a" * 40,
                md5="b" * 32,
                size_bytes=128,
                file_type=FileType.PE,
            )
        )
        await session.commit()

        await save_report(
            session,
            TriageReport.from_results(
                sha256=digest,
                analyzer_version="1",
                results=results
                or (
                    AnalyzerResult.ok(
                        "byte_profile", {"size_bytes": 128, "shannon_entropy": 6.25}
                    ),
                    AnalyzerResult.failed("chunk_entropy", "ValueError: unreadable"),
                ),
            ),
            duration_ms=17,
        )
        await session.commit()


async def _job_for(
    sessionmaker: async_sessionmaker[AsyncSession], digest: str = DIGEST
) -> uuid.UUID:
    from app.domain.models import Job

    async with sessionmaker() as session:
        job = Job(id=uuid.uuid4(), original_filename="invoice.exe", sample_sha256=digest)
        session.add(job)
        await session.commit()
        return job.id


class TestSampleTriage:
    async def test_it_returns_the_stored_report(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        await _stored_report(sessionmaker)

        response = await client.get(f"/api/v1/samples/{DIGEST}/triage")

        assert response.status_code == 200
        body = response.json()
        assert body["sha256"] == DIGEST
        assert body["analyzer_version"] == "1"
        assert body["status"] == "partial"
        assert body["features"]["byte_profile"]["shannon_entropy"] == 6.25

    async def test_it_says_which_analyzer_failed_and_why(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        await _stored_report(sessionmaker)

        body = (await client.get(f"/api/v1/samples/{DIGEST}/triage")).json()

        assert body["failed_analyzers"] == ["chunk_entropy"]
        failed = next(entry for entry in body["results"] if entry["name"] == "chunk_entropy")
        assert failed["status"] == "failed"
        assert failed["reason"] == "ValueError: unreadable"

    async def test_truncation_is_visible_to_the_reader(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        await _stored_report(
            sessionmaker,
            results=(AnalyzerResult.ok("strings", {"count": 5}, caps_hit=("max_strings",)),),
        )

        body = (await client.get(f"/api/v1/samples/{DIGEST}/triage")).json()

        assert body["caps_hit"] == ["strings:max_strings"]

    async def test_a_sample_with_no_report_is_a_404(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """Distinct from an unknown sample, and the message says which."""
        async with sessionmaker() as session:
            session.add(
                Sample(sha256="2" * 64, sha1="a" * 40, md5="b" * 32, size_bytes=4)
            )
            await session.commit()

        response = await client.get(f"/api/v1/samples/{'2' * 64}/triage")

        assert response.status_code == 404
        assert "not been triaged" in response.json()["detail"]

    async def test_an_unknown_sample_is_a_404(self, client: AsyncClient) -> None:
        response = await client.get(f"/api/v1/samples/{'3' * 64}/triage")

        assert response.status_code == 404
        assert response.json()["type"].endswith("sample-not-found")

    async def test_the_digest_is_matched_case_insensitively(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        await _stored_report(sessionmaker, digest="a" * 64)

        response = await client.get(f"/api/v1/samples/{'A' * 64}/triage")

        assert response.status_code == 200


class TestJobTriage:
    async def test_it_returns_the_report_for_the_job_s_sample(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        await _stored_report(sessionmaker)
        job_id = await _job_for(sessionmaker)

        response = await client.get(f"/api/v1/jobs/{job_id}/triage")

        assert response.status_code == 200
        assert response.json()["sha256"] == DIGEST

    async def test_an_unknown_job_is_a_404(self, client: AsyncClient) -> None:
        response = await client.get(f"/api/v1/jobs/{uuid.uuid4()}/triage")

        assert response.status_code == 404
        assert response.json()["type"].endswith("job-not-found")

    async def test_a_job_whose_sample_has_not_been_triaged_is_a_404(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        async with sessionmaker() as session:
            session.add(
                Sample(sha256="4" * 64, sha1="a" * 40, md5="b" * 32, size_bytes=4)
            )
            await session.commit()
        job_id = await _job_for(sessionmaker, "4" * 64)

        response = await client.get(f"/api/v1/jobs/{job_id}/triage")

        assert response.status_code == 404


class TestAccess:
    async def test_it_needs_a_credential(
        self, anonymous_client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        await _stored_report(sessionmaker)

        response = await anonymous_client.get(f"/api/v1/samples/{DIGEST}/triage")

        assert response.status_code == 401

    async def test_it_needs_the_triage_scope(
        self, anonymous_client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """Reading job state does not imply reading what triage found."""
        await _stored_report(sessionmaker)
        key = await issue_key(sessionmaker, Scope.JOBS_READ)

        response = await anonymous_client.get(
            f"/api/v1/samples/{DIGEST}/triage", headers={"X-API-Key": key}
        )

        assert response.status_code == 403

    async def test_the_triage_scope_does_not_grant_the_bytes(
        self, anonymous_client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """The separation that makes a triage-reading dashboard safe to deploy."""
        await _stored_report(sessionmaker)
        key = await issue_key(sessionmaker, Scope.TRIAGE_READ)

        allowed = await anonymous_client.get(
            f"/api/v1/samples/{DIGEST}/triage", headers={"X-API-Key": key}
        )
        refused = await anonymous_client.get(
            f"/api/v1/samples/{DIGEST}/download", headers={"X-API-Key": key}
        )

        assert allowed.status_code == 200
        assert refused.status_code == 403


class TestBoundary:
    async def test_the_response_contains_no_verdict(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """AC-41 at the edge of the system, where a leak would be visible."""
        await _stored_report(sessionmaker)

        text = (await client.get(f"/api/v1/samples/{DIGEST}/triage")).text.lower()

        for word in ("malicious", "benign", "clean", "infected", "verdict", "threat_score"):
            assert word not in text

    async def test_the_response_records_which_analyzer_version_produced_it(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        await _stored_report(sessionmaker)

        body = (await client.get(f"/api/v1/samples/{DIGEST}/triage")).json()

        assert body["analyzer_version"] == "1"
        assert body["app_version"]
        assert body["duration_ms"] == 17
