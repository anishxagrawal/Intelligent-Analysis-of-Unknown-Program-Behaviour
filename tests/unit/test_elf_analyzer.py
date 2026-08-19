"""Phase 7.5 - reading the structure of an ELF.

Same rules as the PE analyzer, a different format: header fields are claims,
names are data, and nothing is judged. Two things are specific to ELF and worth
their own tests.

**The interpreter and the needed libraries are the interesting part.** They are
the closest ELF equivalent of a PE import table, and their absence has the same
meaning: a statically linked or packed binary asks the loader for nothing.

**Stripped or not is a fact about the file, not about intent.** Release builds
are stripped as a matter of course, so it is recorded and left alone.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.elf import ElfStructureAnalyzer
from app.triage.base import Findings
from tests.corpus import ElfBuilder, minimal_elf

pytestmark = pytest.mark.unit


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> Findings:
    output = ElfStructureAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    assert isinstance(output, Findings)
    return output


class TestCorpus:
    def test_the_builder_produces_something_pyelftools_reads(self) -> None:
        import io

        from elftools.elf.elffile import ELFFile

        parsed = ELFFile(io.BytesIO(minimal_elf()))

        assert parsed.elfclass == 64
        assert parsed.header["e_type"] == "ET_EXEC"

    def test_the_detector_from_v4_identifies_it_as_an_elf(self) -> None:
        from app.filetypes.base import HEADER_SIZE
        from app.filetypes.registry import DetectorRegistry

        assert DetectorRegistry().detect(minimal_elf()[:HEADER_SIZE]) is FileType.ELF

    def test_two_builds_are_identical(self) -> None:
        assert minimal_elf() == minimal_elf()


class TestIdentity:
    def test_it_claims_elf_files_only(self) -> None:
        assert ElfStructureAnalyzer().applies_to == frozenset({FileType.ELF})
        assert ElfStructureAnalyzer().name == "elf_structure"


class TestHeaders:
    def test_it_reports_the_format_class_and_machine(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_elf()).features

        assert features["format"] == "elf"
        assert features["machine"] == "x86-64"
        assert features["elf_class"] == 64
        assert features["endianness"] == "little"

    def test_it_reports_the_object_type_and_entry_point(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_elf()).features

        assert features["elf_type"] == "ET_EXEC"
        assert features["entry_point"] == 0x401000

    def test_an_unknown_machine_is_reported_as_a_number(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, ElfBuilder(machine=0x7777).build()).features

        # Whatever pyelftools hands back for an unrecognised value is passed
        # through unchanged. An invented name would be a guess presented as
        # knowledge, which is the rule v4 settled for file types.
        assert features["machine"] in {"0x7777", str(0x7777)}


class TestSections:
    def test_sections_are_listed_with_measured_entropy(self, tmp_path: Path) -> None:
        data = (
            ElfBuilder()
            .with_section(".text", b"\xc3" * 512, flags=("alloc", "execute"))
            .with_section(".rodata", bytes(range(256)) * 2, flags=("alloc",))
            .build()
        )

        features = _analyse(tmp_path, data).features

        names = [section["name"] for section in features["sections"]]
        assert ".text" in names and ".rodata" in names
        text = next(section for section in features["sections"] if section["name"] == ".text")
        rodata = next(section for section in features["sections"] if section["name"] == ".rodata")
        assert text["entropy"] == 0.0
        assert rodata["entropy"] > 7.0

    def test_section_flags_are_words(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_elf()).features

        text = next(section for section in features["sections"] if section["name"] == ".text")
        assert "execute" in text["flags"]
        assert "alloc" in text["flags"]

    def test_segments_are_reported_beside_sections(self, tmp_path: Path) -> None:
        """Sections are for linking; segments are what the loader actually maps."""
        features = _analyse(tmp_path, minimal_elf()).features

        assert features["segment_count"] >= 1
        assert features["segments"][0]["type"] == "PT_LOAD"

    def test_too_many_sections_hits_a_cap(self, tmp_path: Path) -> None:
        builder = ElfBuilder()
        for index in range(12):
            builder = builder.with_section(f".s{index}", b"\x00" * 16)

        output = _analyse(tmp_path, builder.build(), max_sections=4)

        assert output.caps_hit == ("max_sections",)
        assert len(output.features["sections"]) == 4
        assert output.features["section_count"] > 4


class TestDynamicLinking:
    def test_needed_libraries_are_listed(self, tmp_path: Path) -> None:
        data = ElfBuilder().with_needed(["libc.so.6", "libssl.so.3"]).build()

        features = _analyse(tmp_path, data).features

        assert features["needed_libraries"] == ["libc.so.6", "libssl.so.3"]

    def test_the_interpreter_is_reported(self, tmp_path: Path) -> None:
        data = ElfBuilder().with_interpreter("/lib64/ld-linux-x86-64.so.2").build()

        features = _analyse(tmp_path, data).features

        assert features["interpreter"] == "/lib64/ld-linux-x86-64.so.2"

    def test_a_static_binary_reports_no_interpreter_and_no_libraries(
        self, tmp_path: Path
    ) -> None:
        """Statically linked and packed binaries look alike here, and both are facts."""
        features = _analyse(tmp_path, minimal_elf()).features

        assert features["interpreter"] is None
        assert features["needed_libraries"] == []
        assert features["dynamic_section_present"] is False

    def test_a_library_name_from_the_file_is_sanitised(self, tmp_path: Path) -> None:
        data = ElfBuilder().with_needed(["lib\x01evil.so"]).build()

        features = _analyse(tmp_path, data).features

        assert features["needed_libraries"] == ["lib\\x01evil.so"]


class TestSymbols:
    def test_a_binary_with_no_symbol_table_is_reported_as_stripped(
        self, tmp_path: Path
    ) -> None:
        features = _analyse(tmp_path, minimal_elf()).features

        assert features["stripped"] is True
        assert features["symbol_count"] == 0

    def test_a_binary_with_a_symbol_table_is_not_stripped(self, tmp_path: Path) -> None:
        data = ElfBuilder().with_symbols(["main", "helper"]).build()

        features = _analyse(tmp_path, data).features

        assert features["stripped"] is False
        assert features["symbol_count"] == 2


class TestMalformed:
    @pytest.mark.parametrize(
        "name",
        ["empty", "magic_only", "truncated_header", "truncated_body", "not_an_elf"],
    )
    def test_a_malformed_file_returns_or_raises_but_never_hangs(
        self, tmp_path: Path, name: str
    ) -> None:
        whole = minimal_elf()
        broken = {
            "empty": b"",
            "magic_only": b"\x7fELF",
            "truncated_header": whole[:32],
            "truncated_body": whole[: len(whole) // 2],
            "not_an_elf": b"MZ" + b"\x00" * 512,
        }[name]

        try:
            output = ElfStructureAnalyzer().analyze(_write(tmp_path, broken))
        except Exception:
            return

        assert output.features["format"] == "elf"

    def test_a_section_claiming_more_than_the_file_holds_is_contradicted(
        self, tmp_path: Path
    ) -> None:
        data = ElfBuilder().build(lie_about_section_size=1 << 30)

        features = _analyse(tmp_path, data).features

        assert any("declares" in note for note in features["contradictions"])


class TestBoundary:
    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        data = ElfBuilder().with_needed(["libc.so.6"]).with_symbols(["main"]).build()

        assert json.loads(json.dumps(_analyse(tmp_path, data).features))["format"] == "elf"

    def test_nothing_in_the_output_judges_the_file(self, tmp_path: Path) -> None:
        text = repr(_analyse(tmp_path, minimal_elf()).features).lower()

        for word in ("malicious", "benign", "clean", "suspicious", "verdict"):
            assert word not in text
