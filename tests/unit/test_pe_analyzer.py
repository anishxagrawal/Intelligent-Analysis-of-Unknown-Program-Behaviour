"""Phase 7.2 - reading the structure of a PE.

The first analyzer in this project that parses a format, which makes it the
first one that can be lied to. Every test here is written from that position:
the header is a claim, the file is the evidence, and where they disagree the
analyzer reports both rather than picking one.

Nothing in this phase reads the import table. That is phase 7.3, kept separate
so a failure here means the headers are wrong rather than the imports.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.pe import PeStructureAnalyzer
from app.triage.base import Findings
from tests.corpus import DEFAULT_TIMESTAMP, PeBuilder, minimal_pe

pytestmark = pytest.mark.unit


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> dict:
    output = PeStructureAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    return dict(output.features) if isinstance(output, Findings) else dict(output)


class TestIdentity:
    def test_it_only_claims_pe_files(self) -> None:
        assert PeStructureAnalyzer().applies_to == frozenset({FileType.PE})

    def test_its_name_is_stable(self) -> None:
        assert PeStructureAnalyzer().name == "pe_structure"


class TestHeaders:
    def test_it_reports_the_machine_and_format(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_pe())

        assert features["format"] == "pe"
        assert features["machine"] == "amd64"

    def test_an_unknown_machine_is_reported_as_a_number_not_a_guess(
        self, tmp_path: Path
    ) -> None:
        """v4's rule, applied one level down: unknown is an answer."""
        data = bytearray(minimal_pe())
        pe_offset = int.from_bytes(data[0x3C:0x40], "little")
        data[pe_offset + 4 : pe_offset + 6] = (0x1234).to_bytes(2, "little")

        features = _analyse(tmp_path, bytes(data))

        assert features["machine"] == "0x1234"

    def test_it_reports_the_entry_point_and_subsystem(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_pe())

        assert features["entry_point"] == 0x1000
        assert features["subsystem"] == "windows_cui"

    def test_it_reports_the_compile_timestamp_both_ways(self, tmp_path: Path) -> None:
        """The raw value is what matches a corpus; the date is what a human reads."""
        features = _analyse(tmp_path, minimal_pe())

        assert features["compile_timestamp"] == DEFAULT_TIMESTAMP
        assert features["compile_timestamp_iso"].startswith("2020-09-13")

    def test_a_future_timestamp_is_recorded_as_a_contradiction(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, PeBuilder(timestamp=4_000_000_000).build())

        assert any("future" in note for note in features["contradictions"])

    def test_a_zero_timestamp_is_reported_rather_than_hidden(self, tmp_path: Path) -> None:
        """Reproducible builds zero it deliberately, so it is a fact, not a fault."""
        features = _analyse(tmp_path, PeBuilder(timestamp=0).build())

        assert features["compile_timestamp"] == 0
        assert features["compile_timestamp_iso"] is None

    def test_it_reports_whether_the_image_is_a_library(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_pe())

        assert features["is_dll"] is False


class TestSections:
    def test_every_section_is_listed_with_its_measured_entropy(self, tmp_path: Path) -> None:
        data = (
            PeBuilder()
            .with_section(".text", b"\xc3" * 512)
            .with_section(".rsrc", bytes(range(256)) * 2)
            .build()
        )

        features = _analyse(tmp_path, data)

        names = [section["name"] for section in features["sections"]]
        assert names == [".text", ".rsrc"]
        assert features["sections"][0]["entropy"] == 0.0
        assert features["sections"][1]["entropy"] > 7.0

    def test_section_flags_are_words_rather_than_a_bit_field(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_pe())

        assert "code" in features["sections"][0]["flags"]
        assert "execute" in features["sections"][0]["flags"]

    def test_a_section_name_from_the_file_is_sanitised(self, tmp_path: Path) -> None:
        """Section names are attacker-controlled text and are treated as data."""
        features = _analyse(tmp_path, PeBuilder().with_section(".t\x01xt", b"\xc3" * 64).build())

        assert features["sections"][0]["name"] == ".t\\x01xt"

    def test_a_section_declaring_more_than_the_file_holds_is_contradicted(
        self, tmp_path: Path
    ) -> None:
        """AC-33. The parser reports the claim; the analyzer checks it."""
        data = PeBuilder().with_section(".text", b"\xc3" * 64).build(
            lie_about_section_size=1 << 30
        )

        features = _analyse(tmp_path, data)

        section = features["sections"][0]
        assert section["declared_size"] == 1 << 30
        assert section["actual_size"] < section["declared_size"]
        assert any("declares" in note for note in features["contradictions"])

    def test_the_declared_section_count_is_reported_beside_the_real_one(
        self, tmp_path: Path
    ) -> None:
        features = _analyse(tmp_path, PeBuilder().build(lie_about_section_count=60_000))

        assert features["declared_section_count"] == 60_000
        assert features["section_count"] < 60_000
        assert any("declares 60000 sections" in note for note in features["contradictions"])

    def test_too_many_sections_hits_a_cap_rather_than_filling_the_report(
        self, tmp_path: Path
    ) -> None:
        builder = PeBuilder()
        for index in range(12):
            builder = builder.with_section(f".s{index}", b"\x00" * 16)

        output = PeStructureAnalyzer(max_sections=4).analyze(_write(tmp_path, builder.build()))

        assert isinstance(output, Findings)
        assert output.caps_hit == ("max_sections",)
        assert len(output.features["sections"]) == 4
        # The count survives the cap. A truncated list must never stand as the
        # total, or a capped report reads as a small file.
        assert output.features["section_count"] == 12
        assert output.features["sections_listed"] == 4


class TestOverlay:
    def test_an_overlay_is_measured(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, PeBuilder().with_overlay(bytes(range(256)) * 4).build())

        assert features["overlay"]["size_bytes"] == 1024
        assert features["overlay"]["entropy"] > 7.0

    def test_no_overlay_is_reported_as_none_rather_than_zero(self, tmp_path: Path) -> None:
        """Zero bytes of overlay and no overlay at all are different statements."""
        features = _analyse(tmp_path, minimal_pe())

        assert features["overlay"] is None


class TestMalformed:
    def test_a_truncated_file_raises_rather_than_returning_half_an_answer(
        self, tmp_path: Path
    ) -> None:
        """The harness records the failure. A partial structure would be worse:
        it reads as a complete description of a file nobody could parse."""
        with pytest.raises(Exception, match=r"(?i)pe|format|dos"):
            PeStructureAnalyzer().analyze(_write(tmp_path, PeBuilder().build(truncate_to=48)))

    def test_a_file_that_is_not_a_pe_at_all_raises(self, tmp_path: Path) -> None:
        with pytest.raises(Exception, match=r"(?i)pe|format|dos"):
            PeStructureAnalyzer().analyze(_write(tmp_path, b"not an executable"))

    def test_parser_warnings_are_kept(self, tmp_path: Path) -> None:
        """pefile's warnings are observations about the file and belong in the report."""
        features = _analyse(tmp_path, PeBuilder().build(lie_about_section_count=60_000))

        assert features["parser_warnings"]


class TestBoundary:
    def test_the_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        features = _analyse(tmp_path, PeBuilder().with_overlay(b"tail").build())

        assert json.loads(json.dumps(features))["format"] == "pe"

    def test_nothing_in_the_output_judges_the_file(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, PeBuilder().with_overlay(b"tail").build())

        text = repr(features).lower()
        for word in ("malicious", "benign", "clean", "suspicious", "packed", "verdict"):
            assert word not in text
