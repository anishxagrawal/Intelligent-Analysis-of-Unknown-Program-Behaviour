"""One test per v9 acceptance criterion, and the pipeline they run in.

v9 is the version that comes closest to the boundary this project exists to
defend. Packing signals, rule matches, code signatures and allowlists are all
things a careless system turns into a verdict, and all four are recorded here as
descriptions with the evidence attached.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.models import Sample
from app.filetypes.base import FileType
from app.storage.memory import InMemoryStorage
from app.triage.analyzers.packing import PackingSignalsAnalyzer
from app.triage.analyzers.reputation import ReputationAnalyzer
from app.triage.analyzers.signing import CodeSigningAnalyzer
from app.triage.base import TriageStatus
from app.triage.isolation import IsolationLimits
from app.triage.reputation.allowlist import Allowlist
from app.triage.reputation.base import NetworkDisabledError, NetworkReputationSource
from app.triage.reputation.local import AllowlistSource
from app.triage.service import TriageService
from tests.corpus import PeBuilder, minimal_pe, signed_pe

pytestmark = [pytest.mark.acceptance, pytest.mark.asyncio]

HIGH_ENTROPY = bytes(range(256)) * 8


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


def _service(session: AsyncSession, storage: InMemoryStorage, tmp_path: Path) -> TriageService:
    return TriageService(
        session=session,
        storage=storage,
        workspace=tmp_path / "workspace",
        limits=IsolationLimits(timeout_seconds=30.0),
    )


async def test_ac37_packing_signals_are_reported_without_naming_a_packer(
    tmp_path: Path,
) -> None:
    """AC-37. The evidence is reported; the product is not guessed at."""
    data = (
        PeBuilder()
        .with_section("UPX1", HIGH_ENTROPY, characteristics=0xE0000020)
        .with_imports({"kernel32.dll": ["LoadLibraryA"]})
        .build()
    )

    features = PackingSignalsAnalyzer().analyze(_write(tmp_path, data)).features

    assert features["packing_indication"] in {"medium", "high"}
    assert "high_entropy_sections" in features["contributing_signals"]
    assert features["rules_version"]

    # What the analyzer *says*, as opposed to what it quotes. Section names in
    # the evidence come from the file and are reported verbatim - the section
    # really is called UPX1 - but no signal name or description may name a
    # product, because that is the conclusion this analyzer refuses to draw.
    import re

    narrative = " ".join(
        f"{signal['name']} {signal['detail']}" for signal in features["signals"]
    ).lower()

    for product in ("upx", "aspack", "themida", "vmprotect", "mpress", "petite"):
        assert not re.search(rf"\b{product}\b", narrative)


async def test_ac37_an_ordinary_file_produces_no_packing_indication(
    tmp_path: Path,
) -> None:
    """The other half of the criterion: it has to stay quiet on ordinary files."""
    data = (
        PeBuilder()
        .with_section(".text", b"\xc3\x90" * 512)
        .with_imports(
            {
                "kernel32.dll": [
                    "CreateFileA",
                    "ReadFile",
                    "WriteFile",
                    "CloseHandle",
                    "GetLastError",
                    "ExitProcess",
                ]
            }
        )
        .build()
    )

    features = PackingSignalsAnalyzer().analyze(_write(tmp_path, data)).features

    assert features["packing_indication"] == "none"


async def test_ac38_authenticode_status_is_recorded_with_what_was_not_checked(
    tmp_path: Path,
) -> None:
    """AC-38. A signature is recorded, and never described as trust."""
    features = CodeSigningAnalyzer().analyze(_write(tmp_path, signed_pe())).features

    assert features["signature_present"] is True
    assert features["certificates"][0]["subject"]
    assert features["chain_verified"] is False
    assert features["digest_verified"] is False

    rendered = repr(features).lower()
    for word in ("trusted", "safe", "legitimate", "clean"):
        assert word not in rendered


async def test_ac38_a_signature_does_not_suppress_any_other_finding(
    tmp_path: Path,
) -> None:
    """The failure mode the criterion guards against: signed files getting a pass.

    A signed file with packing signals reports both. Nothing in this stage lets
    a certificate remove a finding, because a certificate says who signed a
    file and nothing about what is in it.
    """
    data = signed_pe()
    signing = CodeSigningAnalyzer().analyze(_write(tmp_path, data)).features
    packing = PackingSignalsAnalyzer().analyze(_write(tmp_path, data)).features

    assert signing["signature_present"] is True
    # The packing analyzer has never heard of the signature and reports what it
    # sees regardless.
    assert "no_import_directory" in packing["contributing_signals"]


async def test_ac39_no_reputation_source_reaches_the_network_by_default(
    tmp_path: Path,
) -> None:
    """AC-39, at the analyzer: the default configuration consults nothing remote."""
    path = _write(tmp_path, minimal_pe())

    features = ReputationAnalyzer().analyze(path).features

    assert features["network_used"] is False
    assert features["sources_consulted"] == ["allowlist"]


async def test_ac39_a_network_source_refuses_until_it_is_enabled(
    tmp_path: Path,
) -> None:
    """And at the source, which is where the guarantee actually lives."""

    class Probe(NetworkReputationSource):
        name = "probe"

        def __init__(self, *, enabled: bool = False) -> None:
            super().__init__(enabled=enabled)
            self.attempts = 0

        def fetch(self, sha256: str) -> None:
            self.attempts += 1
            return None

    probe = Probe()

    with pytest.raises(NetworkDisabledError):
        probe.lookup("a" * 64)

    assert probe.attempts == 0

    features = ReputationAnalyzer(sources=[probe]).analyze(_write(tmp_path, b"bytes")).features

    assert features["sources_skipped"] == ["probe"]
    assert probe.attempts == 0


class TestEndToEnd:
    async def test_a_pe_gets_packing_signing_rule_and_reputation_results(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        payload = signed_pe()
        sample = await _sample(session, storage, tmp_path, payload, FileType.PE)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        assert report.status is TriageStatus.COMPLETE
        assert report.features["packing_signals"]["rules_version"]
        assert report.features["code_signing"]["signature_present"] is True
        assert report.features["rule_matches"]["rule_pack_version"]
        assert report.features["reputation"]["network_used"] is False

    async def test_an_allowlisted_sample_is_recorded_as_listed(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        payload = minimal_pe()
        digest = hashlib.sha256(payload).hexdigest()
        allowlist = Allowlist.from_dict(
            {
                "version": "acceptance-1",
                "entries": [
                    {
                        "sha256": digest,
                        "source": "test-corpus",
                        "added_at": "2026-02-01",
                        "note": "generated fixture",
                    }
                ],
            }
        )
        sample = await _sample(session, storage, tmp_path, payload, FileType.PE)

        service = TriageService(
            session=session,
            storage=storage,
            workspace=tmp_path / "workspace",
            sources=[AllowlistSource(allowlist)],
            limits=IsolationLimits(timeout_seconds=30.0),
        )
        report = await service.triage(sample)
        await session.commit()

        reputation = report.features["reputation"]
        assert reputation["allowlisted"] is True
        assert reputation["records"][0]["provenance"] == "test-corpus"

    async def test_being_allowlisted_removes_nothing_from_the_report(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """The allowlist records a fact; it does not stop the analysis.

        A file that stops being trustworthy - a compromised signing pipeline, a
        mis-scoped corpus - must still have a full report, or the day the entry
        turns out to be wrong there is nothing to look at.
        """
        payload = PeBuilder().with_section("UPX1", HIGH_ENTROPY).build()
        digest = hashlib.sha256(payload).hexdigest()
        allowlist = Allowlist.from_dict(
            {
                "version": "acceptance-1",
                "entries": [
                    {"sha256": digest, "source": "test-corpus", "added_at": "2026-02-01"}
                ],
            }
        )
        sample = await _sample(session, storage, tmp_path, payload, FileType.PE)

        service = TriageService(
            session=session,
            storage=storage,
            workspace=tmp_path / "workspace",
            sources=[AllowlistSource(allowlist)],
            limits=IsolationLimits(timeout_seconds=30.0),
        )
        report = await service.triage(sample)
        await session.commit()

        assert report.features["reputation"]["allowlisted"] is True
        assert report.features["packing_signals"]["contributing_signals"]
        assert report.features["byte_profile"]["size_bytes"] == len(payload)

    async def test_a_document_gets_document_scoped_rules(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """The reason the registry is built per sample rather than once."""
        from tests.corpus import macro_ole

        sample = await _sample(session, storage, tmp_path, macro_ole(), FileType.OLE)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        matched = {entry["rule"] for entry in report.features["rule_matches"]["matches"]}
        assert "vba_auto_execution" in matched

    async def test_no_verdict_vocabulary_survives_the_v9_analyzers(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """AC-41 again, now with the four analyzers most likely to breach it."""
        sample = await _sample(session, storage, tmp_path, signed_pe(), FileType.PE)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        keys = repr(sorted(report.features)) + repr([entry["name"] for entry in report.results])
        for word in ("malicious", "benign", "clean", "verdict", "threat", "trusted"):
            assert word not in keys.lower()
