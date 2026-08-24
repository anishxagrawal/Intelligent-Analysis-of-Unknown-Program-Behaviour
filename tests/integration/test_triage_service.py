"""Phase 6.6 - the service that turns a stored sample into a stored report.

The service is where the pieces meet: storage hands over bytes, the isolation
harness runs the analyzers, and the store keeps what they said. Three properties
matter more than the analysis itself.

**Reuse.** The same bytes are analysed once per analyzer version.

**Containment.** Triage failing is not the job failing. A parser bug must not
turn into an outage, and a sample nobody can parse is still a sample worth
detonating later.

**Restraint.** Triage never finishes a job and never records a run outcome. All
five outcomes describe an execution, and static triage executes nothing.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings
from app.domain.enums import JobStatus
from app.domain.models import Job, Sample
from app.filetypes.base import FileType
from app.storage.base import SampleStorage
from app.storage.memory import InMemoryStorage
from app.triage.base import ANALYZER_VERSION, TriageStatus
from app.triage.isolation import IsolationLimits
from app.triage.registry import AnalyzerRegistry
from app.triage.service import TriageService
from app.triage.store import latest_report, report_versions
from tests.fakes import (
    CrashingAnalyzer,
    FilenameAnalyzer,
    HangingAnalyzer,
    WellBehavedAnalyzer,
)

pytestmark = [pytest.mark.integration, pytest.mark.asyncio]

PAYLOAD = b"MZ" + b"\x00" * 510


async def _store_sample(
    session: AsyncSession,
    storage: SampleStorage,
    tmp_path: Path,
    *,
    payload: bytes = PAYLOAD,
    file_type: FileType = FileType.PE,
) -> Sample:
    """Put bytes in storage and a matching row in the database."""
    import hashlib

    digest = hashlib.sha256(payload).hexdigest()
    source = tmp_path / f"{digest}.source"
    source.write_bytes(payload)
    await storage.put(digest, source)

    sample = Sample(
        sha256=digest,
        sha1=hashlib.sha1(payload).hexdigest(),
        md5=hashlib.md5(payload).hexdigest(),
        size_bytes=len(payload),
        file_type=file_type,
    )
    session.add(sample)
    await session.commit()
    return sample


def _service(
    session: AsyncSession,
    storage: SampleStorage,
    tmp_path: Path,
    *,
    registry: AnalyzerRegistry | None = None,
    limits: IsolationLimits | None = None,
    analyzer_version: str = ANALYZER_VERSION,
) -> TriageService:
    return TriageService(
        session=session,
        storage=storage,
        registry=registry or AnalyzerRegistry([WellBehavedAnalyzer(value=42)]),
        limits=limits or IsolationLimits(timeout_seconds=10.0),
        workspace=tmp_path / "workspace",
        analyzer_version=analyzer_version,
    )


@pytest.fixture
def storage() -> InMemoryStorage:
    return InMemoryStorage()


class TestAnalysing:
    async def test_it_produces_and_stores_a_report(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        sample = await _store_sample(session, storage, tmp_path)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        assert report.status is TriageStatus.COMPLETE
        assert report.features["well_behaved"]["value"] == 42
        assert await latest_report(session, sample.sha256) is not None

    async def test_the_analyzers_see_the_real_bytes(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """Decryption, materialisation and hand-off are all proved by this one."""
        sample = await _store_sample(session, storage, tmp_path)

        report = await _service(session, storage, tmp_path).triage(sample)

        assert report.features["well_behaved"]["size_bytes"] == len(PAYLOAD)

    async def test_the_working_copy_is_removed_afterwards(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """Decrypted samples must not accumulate on the worker's disk."""
        sample = await _store_sample(session, storage, tmp_path)
        workspace = tmp_path / "workspace"

        await _service(session, storage, tmp_path).triage(sample)

        assert list(workspace.rglob("*.bin")) == []

    async def test_the_working_copy_is_never_named_after_the_submission(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """The submitted filename is attacker-controlled and never touches disk.

        The working copy is named after the digest, exactly as v1 decided for
        stored samples.
        """
        sample = await _store_sample(session, storage, tmp_path)
        service = _service(
            session, storage, tmp_path, registry=AnalyzerRegistry([FilenameAnalyzer()])
        )

        report = await service.triage(sample)

        assert report.features["filename"]["filename"] == f"{sample.sha256}.bin"

    async def test_file_type_reaches_the_registry(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        from tests.fakes import PeOnlyAnalyzer

        sample = await _store_sample(session, storage, tmp_path, file_type=FileType.ELF)
        service = _service(
            session, storage, tmp_path, registry=AnalyzerRegistry([PeOnlyAnalyzer()])
        )

        report = await service.triage(sample)

        assert report.results[0]["status"] == "skipped"


class TestReuse:
    async def test_a_second_triage_reuses_the_stored_report(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """AC-27. Content-addressed analysis, for the same reason as storage."""
        sample = await _store_sample(session, storage, tmp_path)
        service = _service(session, storage, tmp_path)

        first = await service.triage(sample)
        await session.commit()
        second = await service.triage(sample)
        await session.commit()

        assert first.id == second.id
        assert len(await report_versions(session, sample.sha256)) == 1

    async def test_reuse_does_not_run_the_analyzers_again(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        sample = await _store_sample(session, storage, tmp_path)
        service = _service(session, storage, tmp_path)

        first = await service.triage(sample)
        await session.commit()
        second = await service.triage(sample)

        assert second.created_at == first.created_at

    async def test_a_new_analyzer_version_analyses_again(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        sample = await _store_sample(session, storage, tmp_path)

        await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        await _service(session, storage, tmp_path, analyzer_version="999").triage(sample)
        await session.commit()

        assert len(await report_versions(session, sample.sha256)) == 2


class TestContainment:
    async def test_a_crashing_analyzer_still_yields_a_report(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        sample = await _store_sample(session, storage, tmp_path)
        service = _service(
            session,
            storage,
            tmp_path,
            registry=AnalyzerRegistry([CrashingAnalyzer(), WellBehavedAnalyzer("after")]),
        )

        report = await service.triage(sample)
        await session.commit()

        assert report.status is TriageStatus.PARTIAL
        assert report.failed_analyzers == ["crashing"]
        assert report.features["after"]["value"] == 1

    async def test_every_analyzer_failing_is_a_failed_report_not_an_exception(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        sample = await _store_sample(session, storage, tmp_path)
        service = _service(
            session,
            storage,
            tmp_path,
            registry=AnalyzerRegistry([HangingAnalyzer(seconds=60)]),
            limits=IsolationLimits(timeout_seconds=1.0),
        )

        report = await service.triage(sample)

        assert report.status is TriageStatus.FAILED

    async def test_missing_bytes_are_reported_rather_than_raised(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """A record with no object behind it is an operational fault, not a sample
        property - but it still must not take the worker down."""
        sample = Sample(
            sha256="e" * 64, sha1="a" * 40, md5="b" * 32, size_bytes=10, file_type=FileType.PE
        )
        session.add(sample)
        await session.commit()

        report = await _service(session, storage, tmp_path).triage(sample)

        assert report.status is TriageStatus.FAILED
        assert "storage" in " ".join(entry["reason"] or "" for entry in report.results)


class TestBoundary:
    async def test_triage_never_finishes_a_job(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """AC-44. Every run outcome describes an execution; triage executes nothing."""
        sample = await _store_sample(session, storage, tmp_path)
        job = Job(id=uuid.uuid4(), original_filename="x.bin", sample_sha256=sample.sha256)
        job.status = JobStatus.RUNNING
        session.add(job)
        await session.commit()

        await _service(session, storage, tmp_path).triage(sample)
        await session.commit()
        await session.refresh(job)

        assert job.status is JobStatus.RUNNING
        assert job.run_outcome is None
        assert job.finished_at is None

    async def test_no_verdict_vocabulary_reaches_a_stored_report(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """AC-41, checked where it would actually leak: the stored document."""
        sample = await _store_sample(session, storage, tmp_path)

        report = await _service(session, storage, tmp_path).triage(sample)
        text = repr(report.features) + repr(report.results) + report.status.value

        for word in ("malicious", "benign", "clean", "infected"):
            assert word not in text.lower()


class TestConfiguredService:
    @pytest.mark.asyncio(loop_scope="function")
    async def test_it_is_built_from_settings(self, settings: Settings, tmp_path: Path) -> None:
        """One place turns configuration into a service, as with storage in v2."""
        from app.triage.service import build_triage_service

        service = build_triage_service(
            session=None,  # type: ignore[arg-type]
            storage=InMemoryStorage(),
            settings=settings,
        )

        assert service.analyzer_version == ANALYZER_VERSION
        # Everything that does not depend on a container format: byte
        # statistics, the two text analyzers, and the rule scan. Reputation is
        # not here - it is a hash lookup run by the service, not an analyzer in
        # the isolation registry.
        assert service.registry.applicable(FileType.UNKNOWN) == (
            "byte_profile",
            "chunk_entropy",
            "strings",
            "indicators",
            "rule_match",
        )
