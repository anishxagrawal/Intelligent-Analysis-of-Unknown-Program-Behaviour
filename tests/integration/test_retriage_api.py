"""v10 - re-triaging a sample over HTTP.

Re-triage is a write: it does real work and inserts a report, so it has its own
scope and its own method. These tests cover the wiring that the service-level
AC-43 test does not: the endpoint exists, it is gated on ``triage:write`` rather
than ``triage:read``, it answers 404 for a sample it does not hold, and a full
round trip through submission and re-triage produces a fresh report with the v10
artifacts on it.
"""

from __future__ import annotations

import hashlib

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.security.scopes import Scope
from app.triage.store import report_versions
from tests.corpus import minimal_pe
from tests.integration.test_auth import issue_key

pytestmark = pytest.mark.integration


async def _submit(client: AsyncClient, payload: bytes) -> str:
    response = await client.post(
        "/api/v1/submissions",
        files={"file": ("sample.bin", payload, "application/octet-stream")},
    )
    assert response.status_code == 202, response.text
    return hashlib.sha256(payload).hexdigest()


class TestAuthorisation:
    async def test_an_unknown_sample_is_a_404(self, client: AsyncClient) -> None:
        response = await client.post(f"/api/v1/samples/{'3' * 64}/triage")
        assert response.status_code == 404

    async def test_a_read_only_key_cannot_re_triage(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        """triage:read is enough to view a report and not to re-run one."""
        reader = await issue_key(sessionmaker, Scope.TRIAGE_READ)

        response = await client.post(
            f"/api/v1/samples/{'3' * 64}/triage",
            headers={"X-API-Key": reader},
        )

        assert response.status_code == 403


class TestReTriage:
    async def test_it_produces_a_new_report_with_the_v10_artifacts(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        digest = await _submit(client, minimal_pe())

        response = await client.post(f"/api/v1/samples/{digest}/triage")

        assert response.status_code == 201, response.text
        body = response.json()
        assert body["sha256"] == digest
        assert body["feature_vector"]["feature_vector_version"]
        assert body["detonation_profile"]["execution_method"]
        assert body["triage_signal"]["priority"]

    async def test_it_keeps_the_previous_report(
        self, client: AsyncClient, sessionmaker: async_sessionmaker[AsyncSession]
    ) -> None:
        digest = await _submit(client, minimal_pe())

        # First re-triage forces analysis even if the worker never ran; the second
        # proves the earlier report is preserved rather than overwritten.
        await client.post(f"/api/v1/samples/{digest}/triage")
        await client.post(f"/api/v1/samples/{digest}/triage")

        async with sessionmaker() as session:
            history = await report_versions(session, digest)

        assert len(history) >= 2
