"""Reading the structure of an image *together*, for the signs of packing.

Every analyzer before this one describes one thing about a file: its sections,
its imports, its entry point. v7 was careful to record each as a measurement and
to interpret none of them - a section entropy of 7.99 and an import table with
two entries were facts sitting side by side, and reading them together was
deliberately left for here.

This is where they are read together. A packer compresses or encrypts the real
program and prepends a small stub that restores it at run time, and that leaves a
recognisable shape: most of the file is high-entropy because it is compressed,
the code the loader can see is tiny because the real code is not there yet, and
the import table is nearly empty because everything the program needs is resolved
after it unpacks itself. None of those is conclusive alone - an installer
compresses its payload too - so what is recorded here is the *shape*, signal by
signal, with the measurement behind each one.

Two boundaries hold, and both are the reason this is its own module rather than a
branch inside every structure analyzer.

**Signals are described, never named after a tool.** "High-entropy sections and a
sparse import table" is supportable from what the file contains. "Packed with UPX
3.96" needs a signature that ages badly and claims more than the evidence does,
which is the mistake v4 refused for file types and this module refuses for
packers. There is no packer name anywhere in what this produces.

**A signal is not a verdict.** This module counts indicators and lists which ones
are present. It does not add them up into "packed" or "not", and it says nothing
about whether the file is safe: an indicator is a reason to look, and confirming
what a file does needs the dynamic evidence that Stage 4 collects. The count is
the honest coarse answer; the judgement is not Stage 2's to make.

The computation is deliberately format-agnostic. It runs over the normalised
section shape that PE, ELF and Mach-O already produce through
:class:`app.triage.structure.ExecutableStructure`, so a packed ELF and a packed
PE are described in the same words rather than through two divergent branches.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.filetypes.base import FileType
from app.triage.analyzers.elf import ElfStructureAnalyzer
from app.triage.analyzers.macho import MachOStructureAnalyzer
from app.triage.analyzers.pe import PeStructureAnalyzer, PeSymbolsAnalyzer
from app.triage.base import Findings

#: Entropy at or above which a section's bytes look compressed or encrypted
#: rather than authored. Shannon entropy runs 0-8 for a byte stream; ordinary
#: code and data sit well below 7, and compressed or encrypted data sits close to
#: 8. Seven is the conventional dividing line, and it is a *heuristic*, recorded
#: with the measured value beside it so a reader can disagree with the threshold
#: without losing the number.
HIGH_ENTROPY_THRESHOLD = 7.0

#: An import count at or below which the table is called sparse. A packed file
#: typically resolves its real imports after unpacking and so declares only the
#: handful it needs to do that - commonly ``LoadLibrary`` and
#: ``GetProcAddress``. Six leaves room for that handful without catching an
#: ordinary small program. Heuristic, and reported with the real count.
SPARSE_IMPORT_THRESHOLD = 6

#: Names given to each recognised signal. Kept as a table so the set is listed in
#: one place and every name is checkable against the report that carries it.
SIGNAL_HIGH_ENTROPY_SECTIONS = "high_entropy_sections"
SIGNAL_HIGH_ENTROPY_CODE = "high_entropy_executable_section"
SIGNAL_WRITABLE_EXECUTABLE = "writable_executable_section"
SIGNAL_SPARSE_IMPORTS = "sparse_import_table"
SIGNAL_ENTRY_OUTSIDE_SECTIONS = "entry_point_outside_sections"


@dataclass(frozen=True, slots=True)
class PackingSignals:
    """The packing indicators present in one image, and the numbers behind them.

    Every field is a measurement or a list of names. There is no aggregate
    boolean and no confidence: :attr:`indicators` names which signals fired, and
    a reader - or the feature vector in v10 - decides what that amounts to.
    """

    section_count: int
    high_entropy_section_count: int
    high_entropy_sections: tuple[str, ...]
    max_section_entropy: float
    mean_section_entropy: float
    writable_executable_sections: tuple[str, ...]
    high_entropy_executable_sections: tuple[str, ...]
    entry_point_outside_sections: bool | None
    imported_symbol_count: int | None
    sparse_import_table: bool | None
    high_entropy_threshold: float
    sparse_import_threshold: int

    @property
    def indicators(self) -> tuple[str, ...]:
        """The signals that fired, in a stable order.

        A list rather than a total: naming which indicators are present says more
        than counting them, and it never rounds several weak signs into one
        confident-looking number.
        """
        present: list[str] = []
        if self.high_entropy_sections:
            present.append(SIGNAL_HIGH_ENTROPY_SECTIONS)
        if self.high_entropy_executable_sections:
            present.append(SIGNAL_HIGH_ENTROPY_CODE)
        if self.writable_executable_sections:
            present.append(SIGNAL_WRITABLE_EXECUTABLE)
        if self.sparse_import_table:
            present.append(SIGNAL_SPARSE_IMPORTS)
        if self.entry_point_outside_sections:
            present.append(SIGNAL_ENTRY_OUTSIDE_SECTIONS)
        return tuple(present)

    def as_features(self) -> dict[str, Any]:
        """The report document for these signals.

        Both the summary and the evidence: the indicator list is what a later
        stage reads quickly, and the counts and thresholds are what make each
        entry on that list checkable.
        """
        return {
            "indicators": list(self.indicators),
            "indicator_count": len(self.indicators),
            "section_count": self.section_count,
            "high_entropy_section_count": self.high_entropy_section_count,
            "high_entropy_sections": list(self.high_entropy_sections),
            "high_entropy_executable_sections": list(self.high_entropy_executable_sections),
            "writable_executable_sections": list(self.writable_executable_sections),
            "entry_point_outside_sections": self.entry_point_outside_sections,
            "max_section_entropy": self.max_section_entropy,
            "mean_section_entropy": self.mean_section_entropy,
            "imported_symbol_count": self.imported_symbol_count,
            "sparse_import_table": self.sparse_import_table,
            "high_entropy_threshold": self.high_entropy_threshold,
            "sparse_import_threshold": self.sparse_import_threshold,
        }


def compute_packing_signals(
    sections: Sequence[Mapping[str, Any]],
    *,
    entry_point: int | None,
    imported_symbol_count: int | None,
    high_entropy_threshold: float = HIGH_ENTROPY_THRESHOLD,
    sparse_import_threshold: int = SPARSE_IMPORT_THRESHOLD,
) -> PackingSignals:
    """Derive packing signals from normalised sections and a few whole-file facts.

    ``sections`` are the dicts produced by
    :meth:`app.triage.structure.SectionInfo.as_dict`, so this function is the
    same for every format that produces them.

    ``entry_point`` is a *virtual address* to be compared against section virtual
    ranges, or ``None`` where that comparison does not apply - a Mach-O entry
    point is a file offset, not an address, so its analyzer passes ``None`` and
    the entry-point signal is simply absent rather than computed wrongly.

    ``imported_symbol_count`` is the number of imported symbols, or ``None`` for a
    format where import poverty is not the meaningful measure. ``None`` keeps the
    signal absent instead of reporting ``0`` for a file whose imports were never
    counted.
    """
    measured = [section for section in sections if int(section.get("actual_size", 0)) > 0]

    entropies = [float(section["entropy"]) for section in measured]
    high_entropy = tuple(
        _name(section)
        for section in measured
        if float(section["entropy"]) >= high_entropy_threshold
    )
    high_entropy_code = tuple(
        _name(section)
        for section in measured
        if float(section["entropy"]) >= high_entropy_threshold and _is_executable(section)
    )
    writable_executable = tuple(
        _name(section)
        for section in sections
        if _is_executable(section) and "write" in _flags(section)
    )

    if imported_symbol_count is None:
        sparse_imports: bool | None = None
    else:
        sparse_imports = imported_symbol_count <= sparse_import_threshold

    return PackingSignals(
        section_count=len(sections),
        high_entropy_section_count=len(high_entropy),
        high_entropy_sections=high_entropy,
        max_section_entropy=round(max(entropies), 6) if entropies else 0.0,
        mean_section_entropy=round(sum(entropies) / len(entropies), 6) if entropies else 0.0,
        writable_executable_sections=writable_executable,
        high_entropy_executable_sections=high_entropy_code,
        entry_point_outside_sections=_entry_outside(sections, entry_point),
        imported_symbol_count=imported_symbol_count,
        sparse_import_table=sparse_imports,
        high_entropy_threshold=high_entropy_threshold,
        sparse_import_threshold=sparse_import_threshold,
    )


def _entry_outside(sections: Sequence[Mapping[str, Any]], entry_point: int | None) -> bool | None:
    """Whether the entry point falls outside every declared section.

    ``None`` when there is no entry point to place or no section to place it in:
    the question has no answer for a data-only object or an entry point given as
    an offset, and ``None`` says so rather than defaulting to a misleading
    ``False``. The range test mirrors the one the structure model uses for its
    contradictions, so the two never disagree.
    """
    if entry_point is None or not sections:
        return None
    return not any(
        int(section["virtual_address"])
        <= entry_point
        < int(section["virtual_address"])
        + max(int(section["virtual_size"]), int(section["declared_size"]), 1)
        for section in sections
    )


def _flags(section: Mapping[str, Any]) -> frozenset[str]:
    return frozenset(section.get("flags", ()))


def _is_executable(section: Mapping[str, Any]) -> bool:
    """Whether a section is executable, however its format spells it.

    PE marks code with a ``code`` characteristic and executability with
    ``execute``; ELF and Mach-O use ``execute`` alone. Either is enough to call
    the section one the processor can run.
    """
    flags = _flags(section)
    return "execute" in flags or "code" in flags


def _name(section: Mapping[str, Any]) -> str:
    return str(section.get("name", ""))


def _structure_features(output: Mapping[str, Any] | Findings) -> Mapping[str, Any]:
    """The feature mapping from a structure analyzer's output, whichever shape."""
    return output.features if isinstance(output, Findings) else output


class PePackingAnalyzer:
    """Packing signals for a PE, including import-table poverty.

    Runs the structure and symbol readers rather than reaching into pefile a
    third way, so packing sees exactly the sections and imports the rest of the
    report does, and any fix to those readers reaches here for free. The double
    parse costs microseconds on these files and buys one source of truth.
    """

    name = "pe_packing"
    applies_to: frozenset[FileType] | None = frozenset({FileType.PE})

    def __init__(
        self,
        *,
        high_entropy_threshold: float = HIGH_ENTROPY_THRESHOLD,
        sparse_import_threshold: int = SPARSE_IMPORT_THRESHOLD,
    ) -> None:
        self._high_entropy_threshold = high_entropy_threshold
        self._sparse_import_threshold = sparse_import_threshold

    def analyze(self, path: Path) -> Findings:
        structure = _structure_features(PeStructureAnalyzer().analyze(path))
        symbols = _structure_features(PeSymbolsAnalyzer().analyze(path))
        signals = compute_packing_signals(
            structure["sections"],
            entry_point=structure["entry_point"],
            imported_symbol_count=int(symbols["import_count"]),
            high_entropy_threshold=self._high_entropy_threshold,
            sparse_import_threshold=self._sparse_import_threshold,
        )
        return Findings(signals.as_features())


class ElfPackingAnalyzer:
    """Packing signals for an ELF.

    Import poverty is left unmeasured here: an ELF resolves symbols through a
    dynamic table whose emptiness means something different from an empty PE
    import table, and reporting a PE-shaped count for it would be a false
    equivalence. The entropy and section signals carry across unchanged, because
    a compressed section looks the same whatever wraps it.
    """

    name = "elf_packing"
    applies_to: frozenset[FileType] | None = frozenset({FileType.ELF})

    def __init__(
        self, *, high_entropy_threshold: float = HIGH_ENTROPY_THRESHOLD
    ) -> None:
        self._high_entropy_threshold = high_entropy_threshold

    def analyze(self, path: Path) -> Findings:
        structure = _structure_features(ElfStructureAnalyzer().analyze(path))
        signals = compute_packing_signals(
            structure["sections"],
            entry_point=structure["entry_point"],
            imported_symbol_count=None,
            high_entropy_threshold=self._high_entropy_threshold,
        )
        return Findings(signals.as_features())


class MachOPackingAnalyzer:
    """Packing signals for a Mach-O.

    The entry point is not compared against sections: LC_MAIN gives it as a file
    offset, not a virtual address, so the analyzer passes ``None`` and the
    entry-point signal is absent rather than computed against the wrong number.
    A fat binary has no sections here - the reader lists its architectures rather
    than describing one - so it produces an empty set of signals honestly.
    """

    name = "macho_packing"
    applies_to: frozenset[FileType] | None = frozenset({FileType.MACH_O})

    def __init__(
        self, *, high_entropy_threshold: float = HIGH_ENTROPY_THRESHOLD
    ) -> None:
        self._high_entropy_threshold = high_entropy_threshold

    def analyze(self, path: Path) -> Findings:
        structure = _structure_features(MachOStructureAnalyzer().analyze(path))
        signals = compute_packing_signals(
            structure["sections"],
            entry_point=None,
            imported_symbol_count=None,
            high_entropy_threshold=self._high_entropy_threshold,
        )
        return Findings(signals.as_features())
