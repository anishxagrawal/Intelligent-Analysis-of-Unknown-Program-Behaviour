"""Phase 7.6 - reading the structure of a Mach-O image.

Neither pefile nor pyelftools covers this format, so the reader is written here.
That is a deliberate choice and a bounded one: it reads the header and walks the
load commands, and it stops at the first thing it cannot account for. A
hand-written parser that tries to be thorough is a liability; one that reports a
short, checkable set of facts and refuses the rest is not.

The universal ("fat") binary is where the refusal shows. A fat file holds
several images, and picking one to describe would mean answering a question
nobody asked - so it is reported as a fat file, with what is inside it listed,
and no pretence that one of them stands for the whole.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.macho import MachOStructureAnalyzer
from app.triage.base import Findings
from tests.corpus import MachOBuilder, fat_macho, minimal_macho

pytestmark = pytest.mark.unit


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> Findings:
    output = MachOStructureAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    assert isinstance(output, Findings)
    return output


class TestCorpus:
    def test_the_detector_from_v4_identifies_it(self) -> None:
        from app.filetypes.base import HEADER_SIZE
        from app.filetypes.registry import DetectorRegistry

        assert DetectorRegistry().detect(minimal_macho()[:HEADER_SIZE]) is FileType.MACH_O
        assert DetectorRegistry().detect(fat_macho()[:HEADER_SIZE]) is FileType.MACH_O

    def test_two_builds_are_identical(self) -> None:
        assert minimal_macho() == minimal_macho()


class TestIdentity:
    def test_it_claims_mach_o_files_only(self) -> None:
        assert MachOStructureAnalyzer().applies_to == frozenset({FileType.MACH_O})
        assert MachOStructureAnalyzer().name == "macho_structure"


class TestHeader:
    def test_it_reports_the_format_architecture_and_type(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_macho()).features

        assert features["format"] == "mach_o"
        assert features["machine"] == "x86-64"
        assert features["file_type"] == "execute"
        assert features["is_fat"] is False

    def test_an_unknown_cpu_type_is_reported_as_a_number(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, MachOBuilder(cpu_type=0x999).build()).features

        assert features["machine"] == "0x999"

    def test_the_entry_offset_is_reported_when_the_file_declares_one(
        self, tmp_path: Path
    ) -> None:
        features = _analyse(tmp_path, MachOBuilder(entry_offset=0x2000).build()).features

        assert features["entry_point"] == 0x2000

    def test_a_file_with_no_entry_command_reports_none(self, tmp_path: Path) -> None:
        """A library has no entry point, and inventing zero would say it does."""
        features = _analyse(tmp_path, MachOBuilder(entry_offset=None).build()).features

        assert features["entry_point"] is None


class TestSegmentsAndSections:
    def test_segments_and_their_sections_are_listed(self, tmp_path: Path) -> None:
        data = (
            MachOBuilder()
            .with_segment("__TEXT", {"__text": b"\xc3" * 256})
            .with_segment("__DATA", {"__data": bytes(range(256))})
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert [segment["name"] for segment in features["segments"]] == ["__TEXT", "__DATA"]
        assert [section["name"] for section in features["sections"]] == [
            "__TEXT,__text",
            "__DATA,__data",
        ]

    def test_section_entropy_is_measured_from_the_file(self, tmp_path: Path) -> None:
        data = MachOBuilder().with_segment("__TEXT", {"__text": bytes(range(256))}).build()

        features = _analyse(tmp_path, data).features

        assert features["sections"][0]["entropy"] > 7.0

    def test_a_section_claiming_more_than_the_file_holds_is_contradicted(
        self, tmp_path: Path
    ) -> None:
        data = MachOBuilder().build(lie_about_section_size=1 << 30)

        features = _analyse(tmp_path, data).features

        assert any("declares" in note for note in features["contradictions"])


class TestDynamicLinking:
    def test_linked_libraries_are_listed(self, tmp_path: Path) -> None:
        data = (
            MachOBuilder()
            .with_libraries(["/usr/lib/libSystem.B.dylib", "/usr/lib/libz.1.dylib"])
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert features["linked_libraries"] == [
            "/usr/lib/libSystem.B.dylib",
            "/usr/lib/libz.1.dylib",
        ]

    def test_a_library_name_from_the_file_is_sanitised(self, tmp_path: Path) -> None:
        data = MachOBuilder().with_libraries(["/usr/lib/lib\x01.dylib"]).build()

        features = _analyse(tmp_path, data).features

        assert features["linked_libraries"] == ["/usr/lib/lib\\x01.dylib"]

    def test_load_commands_are_named(self, tmp_path: Path) -> None:
        """What a file asks the loader to do is the most useful part of the format."""
        data = MachOBuilder().with_libraries(["/usr/lib/libSystem.B.dylib"]).build()

        features = _analyse(tmp_path, data).features

        assert "LC_SEGMENT_64" in features["load_commands"]
        assert "LC_LOAD_DYLIB" in features["load_commands"]

    def test_an_unrecognised_load_command_is_reported_by_number(
        self, tmp_path: Path
    ) -> None:
        data = MachOBuilder().with_unknown_command(0x7654).build()

        features = _analyse(tmp_path, data).features

        assert "0x7654" in features["load_commands"]


class TestFatBinaries:
    def test_a_fat_binary_is_declined_rather_than_guessed_at(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, fat_macho()).features

        assert features["is_fat"] is True
        assert features["architecture_count"] == 2
        assert features["sections"] == []

    def test_the_architectures_inside_are_listed(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, fat_macho()).features

        machines = [entry["machine"] for entry in features["architectures"]]
        assert machines == ["x86-64", "arm64"]

    def test_the_reason_for_declining_is_recorded(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, fat_macho()).features

        assert any("fat" in note.lower() for note in features["contradictions"])


class TestMalformed:
    @pytest.mark.parametrize(
        "name", ["empty", "magic_only", "truncated_header", "truncated_commands", "not_macho"]
    )
    def test_a_malformed_file_returns_or_raises_but_never_hangs(
        self, tmp_path: Path, name: str
    ) -> None:
        whole = minimal_macho()
        broken = {
            "empty": b"",
            "magic_only": b"\xcf\xfa\xed\xfe",
            "truncated_header": whole[:16],
            "truncated_commands": whole[:40],
            "not_macho": b"MZ" + b"\x00" * 256,
        }[name]

        try:
            output = MachOStructureAnalyzer().analyze(_write(tmp_path, broken))
        except Exception:
            return

        assert output.features["format"] == "mach_o"

    def test_a_command_count_larger_than_the_file_stops_at_the_end(
        self, tmp_path: Path
    ) -> None:
        """The reader walks what is there and records that it ran out."""
        data = MachOBuilder().build(lie_about_command_count=5_000)

        output = _analyse(tmp_path, data)

        assert output.features["declared_command_count"] == 5_000
        assert output.features["command_count"] < 5_000
        assert output.features["contradictions"]

    def test_a_command_claiming_zero_length_does_not_loop_forever(
        self, tmp_path: Path
    ) -> None:
        """The oldest bug in every load-command walker."""
        data = MachOBuilder().build(lie_about_command_size=0)

        output = _analyse(tmp_path, data)

        assert output.features["contradictions"]

    def test_too_many_commands_hits_a_cap(self, tmp_path: Path) -> None:
        builder = MachOBuilder()
        for index in range(12):
            builder = builder.with_unknown_command(0x1000 + index)

        output = _analyse(tmp_path, builder.build(), max_commands=4)

        assert output.caps_hit == ("max_commands",)


class TestBoundary:
    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        data = MachOBuilder().with_libraries(["/usr/lib/libSystem.B.dylib"]).build()

        assert json.loads(json.dumps(_analyse(tmp_path, data).features))["format"] == "mach_o"

    def test_nothing_in_the_output_judges_the_file(self, tmp_path: Path) -> None:
        text = repr(_analyse(tmp_path, minimal_macho()).features).lower()

        for word in ("malicious", "benign", "clean", "suspicious", "verdict"):
            assert word not in text
