"""One normalised shape for a parsed executable.

PE, ELF and Mach-O are described differently by the libraries that read them.
Without a common model, everything downstream - the packing signals in v9, the
feature vector in v10 - would need a branch per format, and those branches
would drift apart.

Two rules live here rather than in each analyzer, because an analyzer will
eventually forget one of them:

**A name taken from a file is data.** Section names, library names and symbol
names are chosen by whoever built the file. They are escaped and bounded on the
way in, they are stored as text, and they are never used as a filesystem path or
interpolated into a command.

**A header claim is a claim, not a measurement.** A section header can declare a
gigabyte inside a two-kilobyte file. What the header says and what the file
holds are recorded as separate numbers, and where they disagree the
disagreement is itself a feature - deliberate malformation is common enough in
this domain to be worth reporting.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.triage.analyzers.universal import shannon_entropy

#: Longest name kept from a file. Section names are eight bytes, but symbol and
#: library names are not bounded by the format, and a report is not the place to
#: store a megabyte someone chose to call a function.
MAX_NAME_LENGTH = 256

#: How much of a declared range is read at a time when measuring it.
_CHUNK_SIZE = 1 << 20


def sanitise_name(raw: bytes | str) -> str:
    """Turn a name found in a file into text that is safe to store and show.

    Escaped rather than stripped: dropping control characters would make
    ``.te\\x01xt`` and ``.text`` indistinguishable, and a sample that names a
    section with a control character has done something worth being able to see.
    """
    data = raw.encode("utf-8", "surrogateescape") if isinstance(raw, str) else raw
    text = data.rstrip(b"\x00").decode("utf-8", "backslashreplace")

    escaped = "".join(
        character if character.isprintable() or character == " " else f"\\x{ord(character):02x}"
        for character in text
    )
    return escaped[:MAX_NAME_LENGTH]


@dataclass(frozen=True, slots=True)
class MeasuredRange:
    """What a declared region of a file actually contains."""

    offset: int
    declared_size: int
    actual_size: int
    entropy: float

    @property
    def beyond_end(self) -> bool:
        """Whether the declared region extends past the end of the file."""
        return self.actual_size < self.declared_size


def measure_range(path: Path, *, offset: int, declared_size: int) -> MeasuredRange:
    """Measure the bytes a header claims are at ``offset``.

    Clamped to the real file, always. The offset and size come from a parser
    reading attacker-controlled structures, so they are treated as requests
    rather than facts: a range starting past the end measures nothing, and a
    range running past the end measures what is there and says so.
    """
    if offset < 0 or declared_size < 0:
        raise ValueError(
            f"A range must have a non-negative offset and size: {offset=} {declared_size=}"
        )

    file_size = path.stat().st_size
    available = max(0, min(declared_size, file_size - offset))

    counts = [0] * 256
    if available:
        with path.open("rb") as handle:
            handle.seek(offset)
            remaining = available
            while remaining:
                chunk = handle.read(min(_CHUNK_SIZE, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
                for value in set(chunk):
                    counts[value] += chunk.count(value)
            available -= remaining

    return MeasuredRange(
        offset=offset,
        declared_size=declared_size,
        actual_size=available,
        entropy=round(shannon_entropy(counts), 6),
    )


@dataclass(frozen=True, slots=True)
class SectionInfo:
    """One section or segment, however the format spells it."""

    name: str
    virtual_address: int
    virtual_size: int
    raw_offset: int

    #: What the header says the section holds.
    declared_size: int

    #: What the file actually holds at that offset.
    actual_size: int

    entropy: float

    #: Format-independent descriptions: code, execute, read, write. Kept as
    #: words rather than a bit field so a reader does not need the format's
    #: specification to know what a section is for.
    flags: tuple[str, ...] = ()

    @property
    def contradicts_file(self) -> bool:
        return self.actual_size < self.declared_size

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "virtual_address": self.virtual_address,
            "virtual_size": self.virtual_size,
            "raw_offset": self.raw_offset,
            "declared_size": self.declared_size,
            "actual_size": self.actual_size,
            "entropy": self.entropy,
            "flags": list(self.flags),
        }


@dataclass(frozen=True, slots=True)
class ImportedSymbol:
    """One symbol a file says it needs from somewhere else.

    ``name`` is ``None`` for an import by ordinal, which is a real and
    deliberate choice by whoever built the file rather than missing data.
    """

    library: str
    name: str | None = None
    ordinal: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"library": self.library, "name": self.name, "ordinal": self.ordinal}


@dataclass(frozen=True, slots=True)
class ExportedSymbol:
    """One symbol a file offers to others."""

    name: str | None
    ordinal: int | None = None
    address: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {"name": self.name, "ordinal": self.ordinal, "address": self.address}


@dataclass(frozen=True, slots=True)
class ExecutableStructure:
    """What one parsed executable looks like, whatever format it is.

    Descriptive throughout. Nothing here is a judgement: an entry point outside
    every section is recorded as a contradiction because it is one, not because
    it is bad.
    """

    format: str
    machine: str
    entry_point: int | None
    sections: tuple[SectionInfo, ...] = ()
    imports: tuple[ImportedSymbol, ...] = ()
    exports: tuple[ExportedSymbol, ...] = ()

    #: Format-specific facts with no place in the common model: subsystem,
    #: compile timestamp, imphash, interpreter, and so on.
    details: dict[str, Any] = field(default_factory=dict)

    #: Notes from the parser itself - a warning, a structure it declined to
    #: follow. Collected beside the contradictions this model derives.
    parser_notes: tuple[str, ...] = ()

    def contradictions(self) -> list[str]:
        """Every place where the file disagrees with itself.

        Phrased as observations. "Section .text declares 1073741824 bytes and
        the file holds 512" is a fact a reader can check; "suspicious section"
        is an opinion Stage 2 has no standing to offer.
        """
        notes = [
            f"section {section.name!r} declares {section.declared_size} bytes "
            f"and the file holds {section.actual_size}"
            for section in self.sections
            if section.contradicts_file
        ]

        if self.entry_point is not None and self.sections and not self._entry_in_a_section():
            notes.append(
                f"entry point {self.entry_point:#x} falls outside every declared section"
            )

        notes.extend(self.parser_notes)
        return notes

    def _entry_in_a_section(self) -> bool:
        entry = self.entry_point
        if entry is None:
            return False
        return any(
            section.virtual_address
            <= entry
            < section.virtual_address + max(section.virtual_size, section.declared_size, 1)
            for section in self.sections
        )

    def as_features(self) -> dict[str, Any]:
        """The report document for this structure.

        Both a summary and the evidence behind it: counts are what later
        versions compute over, and the lists are what makes a count checkable.
        """
        libraries = sorted({symbol.library for symbol in self.imports})
        return {
            "format": self.format,
            "machine": self.machine,
            "entry_point": self.entry_point,
            "section_count": len(self.sections),
            "sections": [section.as_dict() for section in self.sections],
            "import_count": len(self.imports),
            "imported_libraries": libraries,
            "imports": [symbol.as_dict() for symbol in self.imports],
            "export_count": len(self.exports),
            "exports": [symbol.as_dict() for symbol in self.exports],
            "contradictions": self.contradictions(),
            **self.details,
        }


def sections_from(measurements: Sequence[tuple[str, MeasuredRange]]) -> tuple[str, ...]:
    """Names of the measured ranges that ran past the end of the file."""
    return tuple(name for name, measured in measurements if measured.beyond_end)
