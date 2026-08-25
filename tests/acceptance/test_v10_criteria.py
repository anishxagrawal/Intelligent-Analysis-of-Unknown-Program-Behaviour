"""One test per v10 acceptance criterion, and the pipeline they run in.

v10 turns the descriptions of v6-v9 into the two artifacts the rest of the system
consumes - a versioned feature vector and a detonation profile - plus the ordinal
signal that orders detonation. Each criterion is paired with the boundary it must
keep: a vector is versioned and total, a profile explains every field, re-triage
preserves history, and a signature can lower priority but never skip analysis.
"""

from __future__ import annotations

import datetime as dt
import hashlib
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509.oid import NameOID
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.models import Sample
from app.filetypes.base import FileType
from app.storage.memory import InMemoryStorage
from app.triage.features import FEATURE_VECTOR_VERSION, StaticFeatureVector
from app.triage.isolation import IsolationLimits
from app.triage.service import TriageService, default_registry
from app.triage.store import report_versions
from tests.corpus import PeBuilder, minimal_pe

pytestmark = [pytest.mark.acceptance, pytest.mark.asyncio]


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
        registry=default_registry(),
        limits=IsolationLimits(timeout_seconds=30.0),
    )


def _signed_pe(common_name: str = "Contoso Test Signer") -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime(2024, 1, 1, tzinfo=dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(0x0ABCDEF)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    der = (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(b"authenticode-fixture")
        .add_signer(cert, key, hashes.SHA256())
        .sign(Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
    )
    return PeBuilder().with_signature(der).build()


# -- AC-40: feature vector ---------------------------------------------------


async def test_ac40_the_feature_vector_is_versioned_and_schema_valid(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-40. A stored report carries a versioned vector that validates against the schema."""
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)

    report = await _service(session, storage, tmp_path).triage(sample)
    await session.commit()

    assert report.feature_vector is not None
    assert report.feature_vector["feature_vector_version"] == FEATURE_VECTOR_VERSION
    # Schema-valid by construction: the stored document re-validates.
    revalidated = StaticFeatureVector.model_validate(report.feature_vector)
    assert revalidated.sha256 == sample.sha256
    assert revalidated.file_type is FileType.PE


# -- AC-42: detonation profile -----------------------------------------------


async def test_ac42_a_detonation_profile_is_produced_with_evidence(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-42. Every profile field carries the evidence that chose it."""
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)

    report = await _service(session, storage, tmp_path).triage(sample)
    await session.commit()

    profile = report.detonation_profile
    assert profile is not None
    assert profile["execution_method"]
    for field_name in (
        "execution_method",
        "timeout_multiplier",
        "privilege_level",
        "suggested_arguments",
    ):
        assert profile["evidence"][field_name]


# -- AC-43: re-triage --------------------------------------------------------


async def test_ac43_re_triage_creates_a_new_report_and_keeps_the_old(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-43. Forcing a re-run inserts a report and preserves its predecessor."""
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)
    service = _service(session, storage, tmp_path)

    first = await service.triage(sample)
    await session.commit()

    second = await service.triage(sample, force=True)
    await session.commit()

    assert second.id != first.id
    history = await report_versions(session, sample.sha256)
    assert len(history) == 2
    # Newest first, so the forced re-run is the current report and the original
    # survives beneath it.
    assert history[0].id == second.id
    assert history[1].id == first.id


# -- AC-38 (priority half): a signature never skips analysis ------------------


async def test_ac38_priority_a_signature_never_reduces_priority_to_a_skip(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-38, v10 half: a signed sample still has a priority that keeps it in the queue."""
    sample = await _sample(session, storage, tmp_path, _signed_pe(), FileType.PE)

    report = await _service(session, storage, tmp_path).triage(sample)
    await session.commit()

    assert report.triage_signal is not None
    # The floor holds: even a signed file has a rank of at least ROUTINE (1).
    assert report.triage_priority is not None
    assert report.triage_priority >= 1


# -- The boundary re-checked -------------------------------------------------


async def test_no_verdict_vocabulary_in_the_v10_artifacts(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-41, across the vector, the signal and the profile."""
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)

    report = await _service(session, storage, tmp_path).triage(sample)
    await session.commit()

    text = (
        repr(report.feature_vector)
        + repr(report.triage_signal)
        + repr(report.detonation_profile)
    ).lower()
    for word in ("malicious", "benign", "clean", "infected", "verdict", "score"):
        assert word not in text
