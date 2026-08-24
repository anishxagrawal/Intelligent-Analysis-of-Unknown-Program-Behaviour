"""One test per v9 acceptance criterion, and the pipeline they run in.

v9 is the version where triage first reads its own measurements together - the
packing signals - and where it first looks outward - Authenticode and reputation.
Every criterion here is therefore paired with the boundary it must not cross: a
packing signal names no packer, a signature is never trust, and a reputation
lookup never reaches the network unless it was told it may.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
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
from app.triage.base import TriageStatus
from app.triage.isolation import IsolationLimits
from app.triage.reputation import (
    AllowlistEntry,
    AllowlistSource,
    ReputationRecord,
    ReputationSource,
)
from app.triage.service import TriageService, default_registry
from tests.corpus import RETURN_INSTRUCTION, SECTION_CODE, SECTION_DATA, PeBuilder, minimal_pe

pytestmark = [pytest.mark.acceptance, pytest.mark.asyncio]

#: Packer names a report must never contain: v9 reports the shape of packing, not
#: an identification that ages badly. The list is illustrative, not exhaustive;
#: the real guarantee is that the analyzer emits only its named signals.
_PACKER_NAMES = ("upx", "aspack", "themida", "vmprotect", "mpress", "petite")


@pytest.fixture
def storage() -> InMemoryStorage:
    return InMemoryStorage()


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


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


def _service(
    session: AsyncSession,
    storage: InMemoryStorage,
    tmp_path: Path,
    *,
    reputation_sources: list[ReputationSource] | None = None,
    allow_network: bool = False,
) -> TriageService:
    return TriageService(
        session=session,
        storage=storage,
        workspace=tmp_path / "workspace",
        registry=default_registry(),
        limits=IsolationLimits(timeout_seconds=30.0),
        reputation_sources=reputation_sources,
        allow_network=allow_network,
    )


def _packed_pe() -> bytes:
    """A PE with the shape of a packed file: a high-entropy section and few imports."""
    return (
        PeBuilder()
        .with_section(".text", RETURN_INSTRUCTION * 64, characteristics=SECTION_CODE)
        .with_section(".rsrc", os.urandom(8192), characteristics=SECTION_DATA)
        .with_imports({"kernel32.dll": ["LoadLibraryA", "GetProcAddress"]})
        .build()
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
        .serial_number(0x0C0FFEE)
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


class _RecordingNetworkSource:
    """A network reputation source that records whether it was consulted."""

    name = "recording_network"
    requires_network = True

    def __init__(self) -> None:
        self.called = False

    def lookup(self, sha256: str) -> ReputationRecord | None:
        self.called = True
        return ReputationRecord(self.name, present=True, provenance="a remote service")


# -- AC-37: packing signals --------------------------------------------------


async def test_ac37_packing_signals_are_computed_without_naming_a_packer(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-37. The shape of packing is reported; no packer is identified by name."""
    sample = await _sample(session, storage, tmp_path, _packed_pe(), FileType.PE)

    report = await _service(session, storage, tmp_path).triage(sample)
    await session.commit()

    packing = report.features["pe_packing"]
    assert "high_entropy_sections" in packing["indicators"]
    assert packing["sparse_import_table"] is True

    text = repr(packing).lower()
    for name in _PACKER_NAMES:
        assert name not in text


# -- AC-38: Authenticode -----------------------------------------------------


async def test_ac38_a_signature_is_recorded_and_never_treated_as_trust(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-38. Signature status is a fact on the report; the chain is not verified.

    The other half of AC-38 - that a valid signature never drives triage priority
    to zero - lands in v10, where priority exists. There is no priority in v9 to
    reduce, so the guarantee holds vacuously and is re-asserted there.
    """
    sample = await _sample(session, storage, tmp_path, _signed_pe(), FileType.PE)

    report = await _service(session, storage, tmp_path).triage(sample)
    await session.commit()

    authenticode = report.features["authenticode"]
    assert authenticode["signature_present"] is True
    assert authenticode["signer"]["subject_common_name"] == "Contoso Test Signer"
    # Presence is recorded; trust is not claimed.
    assert authenticode["chain_verified"] is False


async def test_ac38_an_unsigned_pe_reports_no_signature(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """The negative case: absence is a recorded fact, not missing data."""
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)

    report = await _service(session, storage, tmp_path).triage(sample)
    await session.commit()

    assert report.features["authenticode"]["signature_present"] is False


# -- AC-39: reputation is offline by default ---------------------------------


async def test_ac39_a_network_source_is_not_consulted_by_default(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """AC-39. With network lookups disabled, a network source is never asked."""
    network = _RecordingNetworkSource()
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)

    report = await _service(
        session,
        storage,
        tmp_path,
        reputation_sources=[AllowlistSource(), network],
        allow_network=False,
    ).triage(sample)
    await session.commit()

    assert network.called is False
    reputation = report.features["reputation"]
    assert "recording_network" in reputation["sources_skipped"]
    assert reputation["network_enabled"] is False


async def test_ac39_a_network_source_is_consulted_when_enabled(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """The gate opens only on explicit opt-in."""
    network = _RecordingNetworkSource()
    sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)

    await _service(
        session,
        storage,
        tmp_path,
        reputation_sources=[network],
        allow_network=True,
    ).triage(sample)
    await session.commit()

    assert network.called is True


async def test_ac39_an_allowlisted_sample_is_reported_with_provenance(
    session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
) -> None:
    """An offline allowlist match is a fact with a source, never a verdict."""
    payload = minimal_pe()
    digest = hashlib.sha256(payload).hexdigest()
    sample = await _sample(session, storage, tmp_path, payload, FileType.PE)

    allowlist = AllowlistSource(
        [AllowlistEntry(digest, provenance="vendor known-good set", reference="ref-1")]
    )
    report = await _service(
        session, storage, tmp_path, reputation_sources=[allowlist]
    ).triage(sample)
    await session.commit()

    reputation = report.features["reputation"]
    assert reputation["allowlisted"] is True
    assert reputation["records"][0]["provenance"] == "vendor known-good set"


# -- The pipeline these run in -----------------------------------------------


class TestEndToEnd:
    async def test_a_pe_report_carries_the_new_analyzers(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        assert report.status is TriageStatus.COMPLETE
        assert "pe_packing" in report.features
        assert "authenticode" in report.features
        assert "rule_match" in report.features
        assert "reputation" in report.features
        assert report.features["rule_match"]["rule_pack_version"]

    async def test_no_verdict_vocabulary_survives_the_v9_analyzers(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """AC-41, re-checked across packing, rules, Authenticode and reputation."""
        sample = await _sample(session, storage, tmp_path, _packed_pe(), FileType.PE)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        keys = repr(sorted(report.features)) + repr([entry["name"] for entry in report.results])
        for word in ("malicious", "benign", "clean", "verdict", "threat", "score"):
            assert word not in keys.lower()
