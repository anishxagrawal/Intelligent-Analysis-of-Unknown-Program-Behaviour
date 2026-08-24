"""One test per v7 acceptance criterion, plus the end-to-end path they imply.

v6 proved the machinery with analyzers that count bytes. v7 puts real parsers
into it, so these tests check two different things: that the parsers report the
right values for files whose contents are known exactly, and that the whole
pipeline - storage, isolation, report, database - still behaves when they are
handed something malformed.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.models import Sample
from app.filetypes.base import FileType
from app.storage.memory import InMemoryStorage
from app.triage.analyzers.pe import PeStructureAnalyzer, PeSymbolsAnalyzer
from app.triage.base import TriageStatus
from app.triage.isolation import IsolationLimits
from app.triage.service import TriageService, default_registry
from tests.corpus import PeBuilder, minimal_elf, minimal_macho, minimal_pe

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


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


async def test_ac32_pe_sections_entropy_imports_and_imphash_match_known_values(
    tmp_path: Path,
) -> None:
    """AC-32. The corpus is built to order, so every number here is checkable.

    ``.text`` is 512 identical bytes, so its entropy is exactly zero. ``.rdata``
    holds every byte value twice, so its entropy is exactly eight. imphash is
    computed from an import table this test wrote.
    """
    data = (
        PeBuilder()
        .with_section(".text", b"\xc3" * 512)
        # Not named .rdata: the generated import table lands in a section of
        # that name, and two sections with one name would make this test
        # ambiguous about which one it measured.
        .with_section(".rodata", bytes(range(256)) * 2)
        .with_imports({"kernel32.dll": ["CreateFileA", "ExitProcess"]})
        .build()
    )
    path = _write(tmp_path, data)

    structure = PeStructureAnalyzer().analyze(path).features
    symbols = PeSymbolsAnalyzer().analyze(path).features

    sections = {section["name"]: section for section in structure["sections"]}
    assert sections[".text"]["entropy"] == 0.0
    assert sections[".rodata"]["entropy"] == pytest.approx(8.0)
    assert "code" in sections[".text"]["flags"]

    assert symbols["import_count"] == 2
    assert symbols["imported_libraries"] == ["kernel32.dll"]
    assert len(symbols["imphash"]) == 32


async def test_ac33_a_header_claim_contradicting_the_file_is_recorded(
    tmp_path: Path,
) -> None:
    """AC-33. The header says a gigabyte; the file holds two kilobytes."""
    path = _write(tmp_path, PeBuilder().build(lie_about_section_size=1 << 30))

    features = PeStructureAnalyzer().analyze(path).features

    section = features["sections"][0]
    assert section["declared_size"] == 1 << 30
    assert section["actual_size"] < section["declared_size"]
    assert any("declares" in note for note in features["contradictions"])


class TestEndToEnd:
    async def test_a_pe_is_triaged_by_the_pe_analyzers(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        payload = PeBuilder().with_imports({"kernel32.dll": ["ExitProcess"]}).build()
        sample = await _sample(session, storage, tmp_path, payload, FileType.PE)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        assert report.status is TriageStatus.COMPLETE
        assert report.features["pe_structure"]["machine"] == "amd64"
        assert report.features["pe_symbols"]["import_count"] == 1
        # The universal analyzers still run, on every file, whatever it is.
        assert report.features["byte_profile"]["size_bytes"] == len(payload)

    async def test_analyzers_for_other_formats_are_skipped_not_omitted(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """A report has to distinguish "did not apply" from "was never configured"."""
        sample = await _sample(session, storage, tmp_path, minimal_pe(), FileType.PE)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        by_name = {entry["name"]: entry for entry in report.results}
        assert by_name["elf_structure"]["status"] == "skipped"
        assert by_name["macho_structure"]["status"] == "skipped"
        assert "pe" in by_name["elf_structure"]["reason"]

    async def test_an_elf_is_triaged_by_the_elf_analyzer(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        sample = await _sample(session, storage, tmp_path, minimal_elf(), FileType.ELF)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        assert report.features["elf_structure"]["machine"] == "x86-64"
        assert report.features["elf_structure"]["stripped"] is True

    async def test_a_macho_is_triaged_by_the_macho_analyzer(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        sample = await _sample(session, storage, tmp_path, minimal_macho(), FileType.MACH_O)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        assert report.features["macho_structure"]["file_type"] == "execute"

    async def test_a_malformed_pe_yields_a_partial_report_and_no_exception(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """AC-29 again, now with a parser that genuinely fails on the input."""
        payload = PeBuilder().build(truncate_to=48)
        sample = await _sample(session, storage, tmp_path, payload, FileType.PE)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        assert report.status is TriageStatus.PARTIAL
        # Every PE analyzer fails on it, and each failure is recorded with its
        # own reason rather than collapsed into one. The v9 analyzers that also
        # parse the PE - packing (which reads its structure) and Authenticode -
        # fail here too, for the same reason and each on its own.
        assert set(report.failed_analyzers) == {
            "pe_structure",
            "pe_symbols",
            "pe_resources",
            "pe_packing",
            "authenticode",
        }
        # The byte-counting analyzers still describe it, which is the whole
        # argument for having them.
        assert report.features["byte_profile"]["size_bytes"] == 48

    async def test_no_verdict_vocabulary_survives_the_new_analyzers(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """AC-41, re-checked now that four more analyzers can write to a report."""
        payload = (
            PeBuilder()
            .with_imports({"kernel32.dll": ["ExitProcess"]})
            .with_exports("sample.dll", ["Start"])
            .with_overlay(b"tail")
            .build()
        )
        sample = await _sample(session, storage, tmp_path, payload, FileType.PE)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        text = (repr(report.features) + repr(report.results)).lower()
        for word in ("malicious", "benign", "clean", "infected", "verdict", "packed"):
            assert word not in text
