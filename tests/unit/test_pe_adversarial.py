"""Phase 7.4 - what the PE analyzers do when the file is lying to them.

Every other test in v7 asks whether a well-formed file is described correctly.
These ask the question that actually matters for a malware analysis platform:
when the file is deliberately malformed, does the analyzer produce a recorded
result, and does the worker survive?

The bar is deliberately low and absolute. For any input at all:

* the analyzer either returns features or raises - it never hangs, and it never
  returns a structure that looks complete when it is not
* run through the harness, every one of these becomes ``ok`` or ``failed`` with
  a reason, and the process running them is still alive afterwards

A parse failure is not a defect here. Malformation is common in this domain and
frequently deliberate, so a recorded failure is a finding. What would be a
defect is a crash that takes the worker with it, or a silent partial answer.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.pe import PeStructureAnalyzer, PeSymbolsAnalyzer
from app.triage.base import AnalyzerStatus
from app.triage.isolation import IsolationLimits, run_analyzers_isolated
from app.triage.registry import AnalyzerRegistry, run_analyzers
from tests.corpus import PeBuilder, minimal_pe

pytestmark = pytest.mark.unit


def _zip_bytes() -> bytes:
    """A real, tiny ZIP archive, built in memory."""
    import io
    import zipfile

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("readme.txt", "harmless")
    return buffer.getvalue()


#: One name per malformation, so a failure report says which file broke.
MALFORMED: dict[str, bytes] = {
    "empty": b"",
    "dos_header_only": minimal_pe()[:64],
    "truncated_mid_header": PeBuilder().build(truncate_to=100),
    "truncated_mid_section_table": PeBuilder().build(truncate_to=300),
    "half_a_file": PeBuilder().build(truncate_to=len(minimal_pe()) // 2),
    "section_claims_a_gigabyte": PeBuilder().build(lie_about_section_size=1 << 30),
    "section_claims_the_maximum": PeBuilder().build(lie_about_section_size=0xFFFFFFFF),
    "sixty_thousand_sections": PeBuilder().build(lie_about_section_count=60_000),
    "no_sections_declared": PeBuilder().build(lie_about_section_count=0),
    "import_directory_points_nowhere": PeBuilder()
    .with_imports({"kernel32.dll": ["ExitProcess"]})
    .build(lie_about_import_directory=0x7FFF0000),
    "entry_point_past_the_image": PeBuilder().build(lie_about_entry_point=0x7FFFFFFF),
    "section_offset_past_the_end": PeBuilder().build(lie_about_section_offset=0x7FFF0000),
    "pe_with_a_zip_appended": minimal_pe() + _zip_bytes(),
    "zip_with_a_pe_appended": _zip_bytes() + minimal_pe(),
    "mz_and_nothing_else": b"MZ",
    "nulls": b"\x00" * 4096,
}


@pytest.fixture(params=sorted(MALFORMED), ids=sorted(MALFORMED))
def malformed(request: pytest.FixtureRequest, tmp_path: Path) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(MALFORMED[request.param])
    return path


class TestAnalyzersSurvive:
    def test_the_structure_analyzer_returns_or_raises(self, malformed: Path) -> None:
        try:
            output = PeStructureAnalyzer().analyze(malformed)
        except Exception:
            return  # A recorded failure is a valid outcome for a malformed file.

        assert output.features["format"] == "pe"

    def test_the_symbols_analyzer_returns_or_raises(self, malformed: Path) -> None:
        try:
            output = PeSymbolsAnalyzer().analyze(malformed)
        except Exception:
            return

        assert output.features["import_count"] >= 0

    def test_the_registry_records_a_result_either_way(self, malformed: Path) -> None:
        """Never an exception escaping into the caller: a status and a reason."""
        registry = AnalyzerRegistry([PeStructureAnalyzer(), PeSymbolsAnalyzer()])

        results = run_analyzers(registry, malformed, FileType.PE)

        assert len(results) == 2
        for result in results:
            assert result.status in {AnalyzerStatus.OK, AnalyzerStatus.FAILED}
            if result.status is AnalyzerStatus.FAILED:
                assert result.reason


class TestReportedFacts:
    def test_a_gigabyte_claim_is_contradicted_rather_than_believed(
        self, tmp_path: Path
    ) -> None:
        path = tmp_path / "sample.bin"
        path.write_bytes(MALFORMED["section_claims_a_gigabyte"])

        features = PeStructureAnalyzer().analyze(path).features

        assert features["sections"][0]["actual_size"] < features["sections"][0]["declared_size"]
        assert features["contradictions"]

    def test_an_entry_point_outside_every_section_is_reported(self, tmp_path: Path) -> None:
        path = tmp_path / "sample.bin"
        path.write_bytes(MALFORMED["entry_point_past_the_image"])

        features = PeStructureAnalyzer().analyze(path).features

        assert any("entry point" in note for note in features["contradictions"])

    def test_a_section_offset_past_the_end_measures_nothing(self, tmp_path: Path) -> None:
        """No exception, no invented bytes: a size of zero and a contradiction."""
        path = tmp_path / "sample.bin"
        path.write_bytes(MALFORMED["section_offset_past_the_end"])

        features = PeStructureAnalyzer().analyze(path).features

        assert features["sections"][0]["actual_size"] == 0
        assert features["contradictions"]

    def test_a_pe_with_an_archive_appended_is_still_described_as_a_pe(
        self, tmp_path: Path
    ) -> None:
        """A polyglot is one file that answers to two formats.

        Stage 1 identified it from its leading bytes, and this analyzer accepts
        that and describes the PE. The appended archive appears where it
        actually is - in the overlay - rather than changing what the file is
        called.
        """
        path = tmp_path / "sample.bin"
        path.write_bytes(MALFORMED["pe_with_a_zip_appended"])

        features = PeStructureAnalyzer().analyze(path).features

        assert features["format"] == "pe"
        assert features["overlay"]["size_bytes"] == len(_zip_bytes())


class TestUnderIsolation:
    def test_the_whole_battery_runs_without_taking_the_process_down(
        self, tmp_path: Path
    ) -> None:
        """The v6 guarantee, now with parsers that can genuinely fail.

        One child, one pass over the worst files this project can build, and a
        recorded result for each.
        """
        registry = AnalyzerRegistry([PeStructureAnalyzer(), PeSymbolsAnalyzer()])
        limits = IsolationLimits(timeout_seconds=20.0)

        for name, data in MALFORMED.items():
            path = tmp_path / f"{name}.bin"
            path.write_bytes(data)

            results = run_analyzers_isolated(registry, path, FileType.PE, limits)

            assert len(results) == 2, name
            for result in results:
                assert result.status in {AnalyzerStatus.OK, AnalyzerStatus.FAILED}, name
                if result.status is AnalyzerStatus.FAILED:
                    assert result.reason, name
