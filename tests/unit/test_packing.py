"""v9 phase 1 - reading structure together for the signs of packing.

The point of these tests is the boundary as much as the arithmetic: a packing
signal is a measurement and a named indicator, never a verdict and never a
packer's name. So alongside "a high-entropy section is counted" there are tests
that the output contains no aggregate "packed" boolean and no vocabulary that
would turn a description into a judgement.

Files are built by :mod:`tests.corpus`, so a section's entropy is the entropy of
bytes actually placed in the file rather than a number asserted into a fixture.
High-entropy content is random bytes; low-entropy content is a repeated byte.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.base import Findings
from app.triage.packing import (
    HIGH_ENTROPY_THRESHOLD,
    SIGNAL_ENTRY_OUTSIDE_SECTIONS,
    SIGNAL_HIGH_ENTROPY_CODE,
    SIGNAL_HIGH_ENTROPY_SECTIONS,
    SIGNAL_SPARSE_IMPORTS,
    SIGNAL_WRITABLE_EXECUTABLE,
    ElfPackingAnalyzer,
    MachOPackingAnalyzer,
    PePackingAnalyzer,
    compute_packing_signals,
)
from tests.corpus import (
    RETURN_INSTRUCTION,
    SECTION_CODE,
    SECTION_DATA,
    PeBuilder,
    minimal_elf,
    minimal_macho,
    minimal_pe,
)

pytestmark = pytest.mark.unit

#: A section characteristic with both write and execute set - the shape a
#: self-modifying or self-decrypting stub leaves behind. CODE | EXECUTE | READ |
#: WRITE.
SECTION_CODE_WRITABLE = SECTION_CODE | 0x80000000


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(analyzer: object, tmp_path: Path, data: bytes) -> dict[str, object]:
    output = analyzer.analyze(_write(tmp_path, data))  # type: ignore[attr-defined]
    assert isinstance(output, Findings)
    return dict(output.features)


def _high_entropy(size: int = 4096) -> bytes:
    """Bytes with entropy close to 8: nothing compresses or predicts them."""
    return os.urandom(size)


def _low_entropy(size: int = 4096) -> bytes:
    """Bytes with entropy 0: one value repeated."""
    return b"\x00" * size


# -- The pure computation ----------------------------------------------------


class TestComputeSignals:
    def _section(
        self,
        name: str,
        entropy: float,
        *,
        flags: tuple[str, ...] = (),
        virtual_address: int = 0x1000,
        virtual_size: int = 0x100,
        actual_size: int = 0x100,
    ) -> dict[str, object]:
        return {
            "name": name,
            "entropy": entropy,
            "flags": list(flags),
            "virtual_address": virtual_address,
            "virtual_size": virtual_size,
            "declared_size": actual_size,
            "actual_size": actual_size,
        }

    def test_a_high_entropy_section_is_counted_and_named(self) -> None:
        signals = compute_packing_signals(
            [
                self._section(".text", 3.0, flags=("code", "execute")),
                self._section(".packed", 7.9, flags=("read",)),
            ],
            entry_point=None,
            imported_symbol_count=None,
        )

        assert signals.high_entropy_section_count == 1
        assert signals.high_entropy_sections == (".packed",)
        assert SIGNAL_HIGH_ENTROPY_SECTIONS in signals.indicators

    def test_the_threshold_is_a_boundary_not_a_strict_inequality(self) -> None:
        signals = compute_packing_signals(
            [self._section(".x", HIGH_ENTROPY_THRESHOLD, flags=("read",))],
            entry_point=None,
            imported_symbol_count=None,
        )

        assert signals.high_entropy_sections == (".x",)

    def test_an_empty_section_is_not_measured(self) -> None:
        """A section with no bytes in the file has no entropy to report."""
        signals = compute_packing_signals(
            [self._section(".bss", 0.0, actual_size=0)],
            entry_point=None,
            imported_symbol_count=None,
        )

        assert signals.high_entropy_section_count == 0
        assert signals.max_section_entropy == 0.0
        assert signals.mean_section_entropy == 0.0
        # The section still counts towards the total: it exists, it just holds
        # nothing measurable.
        assert signals.section_count == 1

    def test_a_high_entropy_executable_section_is_its_own_signal(self) -> None:
        signals = compute_packing_signals(
            [self._section(".text", 7.8, flags=("code", "execute"))],
            entry_point=None,
            imported_symbol_count=None,
        )

        assert signals.high_entropy_executable_sections == (".text",)
        assert SIGNAL_HIGH_ENTROPY_CODE in signals.indicators
        assert SIGNAL_HIGH_ENTROPY_SECTIONS in signals.indicators

    def test_a_writable_executable_section_is_flagged(self) -> None:
        signals = compute_packing_signals(
            [self._section(".text", 4.0, flags=("execute", "write"))],
            entry_point=None,
            imported_symbol_count=None,
        )

        assert signals.writable_executable_sections == (".text",)
        assert SIGNAL_WRITABLE_EXECUTABLE in signals.indicators

    def test_a_sparse_import_table_is_flagged_with_the_count(self) -> None:
        signals = compute_packing_signals(
            [self._section(".text", 4.0, flags=("execute",))],
            entry_point=None,
            imported_symbol_count=2,
        )

        assert signals.imported_symbol_count == 2
        assert signals.sparse_import_table is True
        assert SIGNAL_SPARSE_IMPORTS in signals.indicators

    def test_a_full_import_table_is_not_sparse(self) -> None:
        signals = compute_packing_signals(
            [self._section(".text", 4.0, flags=("execute",))],
            entry_point=None,
            imported_symbol_count=50,
        )

        assert signals.sparse_import_table is False
        assert SIGNAL_SPARSE_IMPORTS not in signals.indicators

    def test_an_uncounted_import_table_leaves_the_signal_absent(self) -> None:
        """None is not zero: a format whose imports were never counted says so."""
        signals = compute_packing_signals(
            [self._section(".text", 4.0, flags=("execute",))],
            entry_point=None,
            imported_symbol_count=None,
        )

        assert signals.imported_symbol_count is None
        assert signals.sparse_import_table is None
        assert SIGNAL_SPARSE_IMPORTS not in signals.indicators

    def test_an_entry_point_inside_a_section_is_not_flagged(self) -> None:
        signals = compute_packing_signals(
            [self._section(".text", 4.0, virtual_address=0x1000, virtual_size=0x200)],
            entry_point=0x1050,
            imported_symbol_count=None,
        )

        assert signals.entry_point_outside_sections is False
        assert SIGNAL_ENTRY_OUTSIDE_SECTIONS not in signals.indicators

    def test_an_entry_point_outside_every_section_is_flagged(self) -> None:
        signals = compute_packing_signals(
            [self._section(".text", 4.0, virtual_address=0x1000, virtual_size=0x200)],
            entry_point=0x9999,
            imported_symbol_count=None,
        )

        assert signals.entry_point_outside_sections is True
        assert SIGNAL_ENTRY_OUTSIDE_SECTIONS in signals.indicators

    def test_an_absent_entry_point_leaves_the_signal_unanswered(self) -> None:
        signals = compute_packing_signals(
            [self._section(".text", 4.0)],
            entry_point=None,
            imported_symbol_count=None,
        )

        assert signals.entry_point_outside_sections is None

    def test_no_sections_leaves_entropy_at_zero_without_error(self) -> None:
        signals = compute_packing_signals(
            [], entry_point=None, imported_symbol_count=None
        )

        assert signals.section_count == 0
        assert signals.indicators == ()


class TestBoundary:
    """The line v9 must not cross: signals describe, they do not judge."""

    def test_there_is_no_aggregate_packed_boolean(self) -> None:
        signals = compute_packing_signals(
            [
                {
                    "name": ".packed",
                    "entropy": 7.99,
                    "flags": ["execute", "write"],
                    "virtual_address": 0x1000,
                    "virtual_size": 0x100,
                    "declared_size": 0x100,
                    "actual_size": 0x100,
                }
            ],
            entry_point=0xFFFF,
            imported_symbol_count=1,
        )
        features = signals.as_features()

        # Every packing indicator fires, and still nothing calls the file packed.
        assert "packed" not in features
        assert "is_packed" not in features
        assert set(features["indicators"]) == {
            SIGNAL_HIGH_ENTROPY_SECTIONS,
            SIGNAL_HIGH_ENTROPY_CODE,
            SIGNAL_WRITABLE_EXECUTABLE,
            SIGNAL_SPARSE_IMPORTS,
            SIGNAL_ENTRY_OUTSIDE_SECTIONS,
        }

    def test_no_verdict_vocabulary_appears_in_the_features(self) -> None:
        signals = compute_packing_signals(
            [
                {
                    "name": ".packed",
                    "entropy": 7.99,
                    "flags": ["execute", "write"],
                    "virtual_address": 0x1000,
                    "virtual_size": 0x100,
                    "declared_size": 0x100,
                    "actual_size": 0x100,
                }
            ],
            entry_point=0xFFFF,
            imported_symbol_count=1,
        )

        text = repr(signals.as_features()).lower()
        for word in ("malicious", "benign", "clean", "infected", "verdict", "score"):
            assert word not in text


# -- The PE analyzer over built files ----------------------------------------


class TestPePackingAnalyzer:
    def test_it_claims_pe_files_only(self) -> None:
        assert PePackingAnalyzer().name == "pe_packing"
        assert PePackingAnalyzer().applies_to == frozenset({FileType.PE})

    def test_an_ordinary_pe_shows_no_packing_signals(self, tmp_path: Path) -> None:
        features = _analyse(PePackingAnalyzer(), tmp_path, minimal_pe())

        # minimal_pe is low-entropy code and data with a normal entry point; it
        # imports little, so a sparse table is expected, but nothing else is.
        assert SIGNAL_HIGH_ENTROPY_SECTIONS not in features["indicators"]
        assert SIGNAL_HIGH_ENTROPY_CODE not in features["indicators"]
        assert SIGNAL_WRITABLE_EXECUTABLE not in features["indicators"]
        assert features["entry_point_outside_sections"] is False

    def test_a_high_entropy_section_is_seen_through_the_real_parser(
        self, tmp_path: Path
    ) -> None:
        data = (
            PeBuilder()
            .with_section(".text", RETURN_INSTRUCTION * 64, characteristics=SECTION_CODE)
            .with_section(".rsrc", _high_entropy(), characteristics=SECTION_DATA)
            .with_imports({"kernel32.dll": ["LoadLibraryA", "GetProcAddress"]})
            .build()
        )

        features = _analyse(PePackingAnalyzer(), tmp_path, data)

        assert ".rsrc" in features["high_entropy_sections"]
        assert SIGNAL_HIGH_ENTROPY_SECTIONS in features["indicators"]
        assert features["max_section_entropy"] >= HIGH_ENTROPY_THRESHOLD

    def test_import_poverty_is_measured_from_the_real_import_table(
        self, tmp_path: Path
    ) -> None:
        data = (
            PeBuilder()
            .with_imports({"kernel32.dll": ["LoadLibraryA", "GetProcAddress"]})
            .build()
        )

        features = _analyse(PePackingAnalyzer(), tmp_path, data)

        assert features["imported_symbol_count"] == 2
        assert features["sparse_import_table"] is True
        assert SIGNAL_SPARSE_IMPORTS in features["indicators"]

    def test_a_writable_executable_section_is_seen(self, tmp_path: Path) -> None:
        data = (
            PeBuilder()
            .with_section(
                ".text", RETURN_INSTRUCTION * 64, characteristics=SECTION_CODE_WRITABLE
            )
            .with_section(".data", b"harmless\x00", characteristics=SECTION_DATA)
            .build()
        )

        features = _analyse(PePackingAnalyzer(), tmp_path, data)

        assert ".text" in features["writable_executable_sections"]
        assert SIGNAL_WRITABLE_EXECUTABLE in features["indicators"]

    def test_an_entry_point_outside_the_sections_is_seen(self, tmp_path: Path) -> None:
        data = PeBuilder().build(lie_about_entry_point=0x7FFFFFF0)

        features = _analyse(PePackingAnalyzer(), tmp_path, data)

        assert features["entry_point_outside_sections"] is True
        assert SIGNAL_ENTRY_OUTSIDE_SECTIONS in features["indicators"]

    def test_a_torn_pe_raises_so_the_harness_records_it(self, tmp_path: Path) -> None:
        with pytest.raises(Exception):  # noqa: B017 - any parse failure is recorded upstream
            PePackingAnalyzer().analyze(_write(tmp_path, minimal_pe()[:64]))


class TestElfPackingAnalyzer:
    def test_it_claims_elf_files_only(self) -> None:
        assert ElfPackingAnalyzer().name == "elf_packing"
        assert ElfPackingAnalyzer().applies_to == frozenset({FileType.ELF})

    def test_an_ordinary_elf_reports_sections_without_import_poverty(
        self, tmp_path: Path
    ) -> None:
        features = _analyse(ElfPackingAnalyzer(), tmp_path, minimal_elf())

        # ELF import poverty is deliberately not measured: the signal is absent,
        # not a misleading zero.
        assert features["imported_symbol_count"] is None
        assert features["sparse_import_table"] is None
        assert SIGNAL_SPARSE_IMPORTS not in features["indicators"]


class TestMachOPackingAnalyzer:
    def test_it_claims_macho_files_only(self) -> None:
        assert MachOPackingAnalyzer().name == "macho_packing"
        assert MachOPackingAnalyzer().applies_to == frozenset({FileType.MACH_O})

    def test_the_entry_point_signal_is_absent_because_it_is_an_offset(
        self, tmp_path: Path
    ) -> None:
        features = _analyse(MachOPackingAnalyzer(), tmp_path, minimal_macho())

        # LC_MAIN gives a file offset, not an address, so the comparison is not
        # made rather than made against the wrong number.
        assert features["entry_point_outside_sections"] is None
