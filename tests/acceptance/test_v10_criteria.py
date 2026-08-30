"""One test per v10 acceptance criterion.

v10 is where Stage 2 stops describing individual analyzers and starts emitting
the two artifacts the rest of the system consumes: a versioned feature vector for
Stage 6, and a detonation profile for Stage 3. The criteria here guard the two
lines that make those artifacts trustworthy - they are versioned and validated,
and they never cross into a verdict - and the one that makes re-analysis honest:
a re-run preserves what the previous run said.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from pathlib import Path

import pytest
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.enums import JobStatus
from app.domain.models import Job, Sample
from app.domain.schemas import TriageReportRead
from app.filetypes.base import FileType
from app.triage.isolation import IsolationLimits
from app.triage.profile import build_detonation_profile
from app.triage.service import TriageService
from app.triage.store import report_versions
from app.triage.vector import FEATURE_VECTOR_VERSION, StaticFeatureVector, build_feature_vector
from tests.corpus import minimal_pe

from app.storage.memory import InMemoryStorage  # isort: skip

pytestmark = [pytest.mark.acceptance, pytest.mark.asyncio]

#: The supported container formats a detonation profile must speak to (AC-42).
SUPPORTED_TYPES = (
    FileType.PE,
    FileType.ELF,
    FileType.MACH_O,
    FileType.SCRIPT,
    FileType.OLE,
    FileType.OOXML,
)

VERDICT_WORDS = ("malicious", "benign", "clean", "infected", "verdict", "threat_score")


@pytest.fixture
def storage() -> InMemoryStorage:
    return InMemoryStorage()


async def _sample(
    session: AsyncSession,
    storage: InMemoryStorage,
    tmp_path: Path,
    payload: bytes,
    file_type: FileType,
) -> Sample:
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


def _service(session: AsyncSession, storage: InMemoryStorage, tmp_path: Path) -> TriageService:
    return TriageService(
        session=session,
        storage=storage,
        workspace=tmp_path / "workspace",
        limits=IsolationLimits(timeout_seconds=30.0),
    )


async def test_ac40_the_feature_vector_is_versioned_and_schema_validated(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-40. Every vector carries its schema version, and an invalid one cannot exist."""
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)
    report = await _service(session, storage, tmp_path).triage(sample)
    await session.commit()

    vector = StaticFeatureVector.from_report(report, file_type=FileType.PE)
    assert vector.feature_vector_version == FEATURE_VECTOR_VERSION

    # Schema-validated by construction: a field of the wrong type is refused.
    with pytest.raises(ValidationError):
        build_feature_vector(
            sha256="a" * 64,
            analyzer_version="1",
            file_type="not-a-file-type",  # type: ignore[arg-type]
            features={},
        )


async def test_ac41_no_stage_2_output_contains_verdict_vocabulary(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-41. Vector, signal, profile and the assembled response are all verdict-free."""
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)
    report = await _service(session, storage, tmp_path).triage(sample)
    await session.commit()

    response = TriageReportRead.from_report(report, file_type=FileType.PE)
    blob = json.dumps(response.model_dump(mode="json")).lower()

    for word in VERDICT_WORDS:
        assert word not in blob, f"verdict word {word!r} leaked into a Stage 2 response"


async def test_ac42_a_detonation_profile_exists_for_every_supported_type_with_evidence(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-42. Each supported format gets a profile, and each field cites its evidence."""
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)
    report = await _service(session, storage, tmp_path).triage(sample)
    await session.commit()

    for file_type in SUPPORTED_TYPES:
        profile = build_detonation_profile(report, file_type)
        assert profile.execution_method != "none"
        for field in ("execution_method", "arguments", "privilege", "timeout_multiplier"):
            assert profile.evidence.get(field), f"{file_type} profile lacks evidence for {field}"


async def test_ac43_retriage_creates_a_new_report_and_preserves_the_previous(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-43. A forced re-run inserts a second report; the first survives unchanged."""
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)
    service = _service(session, storage, tmp_path)

    first = await service.triage(sample)
    await session.commit()
    first_id = first.id

    second = await service.triage(sample, force=True)
    await session.commit()

    assert second.id != first_id
    versions = await report_versions(session, sample.sha256)
    assert len(versions) == 2
    assert first_id in {report.id for report in versions}


async def test_ac44_triage_never_finishes_a_job_or_sets_a_run_outcome(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-44. Triage executes nothing, so it may not record an execution's result."""
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)
    job = Job(id=uuid.uuid4(), original_filename="invoice.exe", sample_sha256=sample.sha256)
    session.add(job)
    await session.commit()

    await _service(session, storage, tmp_path).triage(sample)
    await session.commit()
    await session.refresh(job)

    # The job is exactly where it started: static triage forms no part of a
    # run's outcome, and every RunOutcome describes an execution.
    assert job.status is JobStatus.QUEUED
    assert job.run_outcome is None
