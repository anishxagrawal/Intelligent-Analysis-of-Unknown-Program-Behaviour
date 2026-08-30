"""v10 phase 4 - re-triage over HTTP.

Analyzers improve, so a sample examined by an older build must be re-examinable
under today's one. Re-triage is how that request is made, and its contract is the
whole point of AC-43: it inserts a new report and never disturbs the old, so the
history of what each build said about a sample survives intact.

The access rule is the other half. Re-triage spends work - it decrypts the bytes
and runs every analyzer again - so it is gated on ``triage:write``, a strictly
stronger credential than the ``triage:read`` that only observes a stored report.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.domain.models import Sample
from app.filetypes.base import FileType
from app.security.scopes import Scope
from app.triage.store import report_versions
from tests.integration.test_auth import issue_key

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

PAYLOAD = b"MZ" + b"\x00" * 126


async def _stored_sample(
    app: FastAPI,
    sessionmaker: async_sessionmaker[AsyncSession],
    tmp_path: Path,
) -> str:
    """Put the bytes in the app's storage and a row in the database."""
    digest = hashlib.sha256(PAYLOAD).hexdigest()
    source = tmp_path / "source.bin"
    source.write_bytes(PAYLOAD)
    await app.state.storage.put(digest, source)

    async with sessionmaker() as session:
        session.add(
            Sample(
                sha256=digest,
                sha1=hashlib.sha1(PAYLOAD).hexdigest(),
                md5=hashlib.md5(PAYLOAD).hexdigest(),
                size_bytes=len(PAYLOAD),
                file_type=FileType.PE,
            )
        )
        await session.commit()
    return digest


class TestRetriage:
    async def test_it_creates_a_new_report_and_preserves_the_old(
        self,
        app: FastAPI,
        client: AsyncClient,
        sessionmaker: async_sessionmaker[AsyncSession],
        tmp_path: Path,
    ) -> None:
        digest = await _stored_sample(app, sessionmaker, tmp_path)

        first = await client.post(f"/api/v1/samples/{digest}/triage")
        second = await client.post(f"/api/v1/samples/{digest}/triage")

        assert first.status_code == 201
        assert second.status_code == 201

        async with sessionmaker() as session:
            versions = await report_versions(session, digest)

        # AC-43: two reports now exist for the same bytes; the first survives.
        assert len(versions) == 2
        assert {report.analyzer_version for report in versions} == {"1"}

    async def test_the_response_carries_the_vector_signal_and_profile(
        self,
        app: FastAPI,
        client: AsyncClient,
        sessionmaker: async_sessionmaker[AsyncSession],
        tmp_path: Path,
    ) -> None:
        digest = await _stored_sample(app, sessionmaker, tmp_path)

        body = (await client.post(f"/api/v1/samples/{digest}/triage")).json()

        assert body["feature_vector"]["feature_vector_version"]
        assert body["feature_vector"]["file_type"] == "pe"
        assert body["triage_signal"]["priority"]
        assert body["detonation_profile"]["execution_method"] in {
            "direct",
            "host_process",
        }
        # Evidence for each decided field (AC-42).
        for field in ("execution_method", "arguments", "privilege", "timeout_multiplier"):
            assert body["detonation_profile"]["evidence"][field]

    async def test_an_unknown_sample_is_a_404(self, client: AsyncClient) -> None:
        response = await client.post(f"/api/v1/samples/{'9' * 64}/triage")

        assert response.status_code == 404
        assert response.json()["type"].endswith("sample-not-found")


class TestAccess:
    async def test_it_needs_a_credential(
        self,
        app: FastAPI,
        anonymous_client: AsyncClient,
        sessionmaker: async_sessionmaker[AsyncSession],
        tmp_path: Path,
    ) -> None:
        digest = await _stored_sample(app, sessionmaker, tmp_path)

        response = await anonymous_client.post(f"/api/v1/samples/{digest}/triage")

        assert response.status_code == 401

    async def test_read_scope_cannot_trigger_a_re_run(
        self,
        app: FastAPI,
        anonymous_client: AsyncClient,
        sessionmaker: async_sessionmaker[AsyncSession],
        tmp_path: Path,
    ) -> None:
        """Reading a report does not imply the right to spend work re-running it."""
        digest = await _stored_sample(app, sessionmaker, tmp_path)
        key = await issue_key(sessionmaker, Scope.TRIAGE_READ)

        response = await anonymous_client.post(
            f"/api/v1/samples/{digest}/triage", headers={"X-API-Key": key}
        )

        assert response.status_code == 403

    async def test_write_scope_is_sufficient(
        self,
        app: FastAPI,
        anonymous_client: AsyncClient,
        sessionmaker: async_sessionmaker[AsyncSession],
        tmp_path: Path,
    ) -> None:
        digest = await _stored_sample(app, sessionmaker, tmp_path)
        key = await issue_key(sessionmaker, Scope.TRIAGE_WRITE)

        response = await anonymous_client.post(
            f"/api/v1/samples/{digest}/triage", headers={"X-API-Key": key}
        )

        assert response.status_code == 201
