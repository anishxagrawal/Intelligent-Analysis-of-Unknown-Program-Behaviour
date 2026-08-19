"""Reading the structure of a Windows PE image.

The first analyzer in this project that parses a format rather than counting
bytes, which makes it the first one that can be lied to. Three habits follow
from that, and they are worth stating because every format analyzer after this
one inherits them.

**A header field is a claim.** ``SizeOfRawData`` is what the file says a section
holds. What the file actually holds at that offset is measured separately, and
the two are reported side by side. Where they disagree the disagreement is a
feature: deliberate malformation is common in this domain and is worth seeing.

**Names are data.** Section names are eight bytes chosen by whoever built the
file. They are escaped and bounded by :func:`app.triage.structure.sanitise_name`,
stored as text, and never used as a path.

**Nothing is judged.** A section with an entropy of 7.99, an entry point outside
every section and an overlay twice the size of the image are all recorded as
measurements. Reading them as evidence of packing is v9's job, and calling the
file bad is Stage 6's.

pefile is pure Python. That is why it is here rather than a native library: this
code is handed malformed input on purpose, and a failure that is an exception
gets recorded by the triage harness, while a failure that is a memory-safety
fault only gets contained by it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pefile

from app.filetypes.base import FileType
from app.triage.base import Findings
from app.triage.structure import (
    ExecutableStructure,
    ExportedSymbol,
    ImportedSymbol,
    SectionInfo,
    measure_range,
    sanitise_name,
)

#: How many sections are described in full before the cap is recorded. Real
#: images have a handful; a file declaring hundreds is describing something
#: other than a normal build, and the count is kept even when the list is not.
DEFAULT_MAX_SECTIONS = 64

#: Machine types worth naming. Anything else is reported as its number, because
#: a name invented for an unrecognised value would be a guess presented as
#: knowledge - the rule v4 settled for file types.
MACHINE_NAMES = {
    0x014C: "i386",
    0x0166: "mips",
    0x01C0: "arm",
    0x01C4: "armnt",
    0x0200: "ia64",
    0x8664: "amd64",
    0xAA64: "arm64",
}

SUBSYSTEM_NAMES = {
    1: "native",
    2: "windows_gui",
    3: "windows_cui",
    7: "posix_cui",
    9: "windows_ce_gui",
    10: "efi_application",
    16: "boot_application",
}

#: Section characteristics, as words. A reader should not need the PE
#: specification to know what a section is for.
SECTION_FLAGS = {
    0x00000020: "code",
    0x00000040: "initialised_data",
    0x00000080: "uninitialised_data",
    0x02000000: "discardable",
    0x04000000: "not_cached",
    0x08000000: "not_paged",
    0x10000000: "shared",
    0x20000000: "execute",
    0x40000000: "read",
    0x80000000: "write",
}

IMAGE_FILE_DLL = 0x2000

#: A compile timestamp beyond this is reported as being in the future. A day of
#: slack, because clock skew between a build machine and this one is not
#: evidence of anything.
_FUTURE_TOLERANCE_SECONDS = 86_400


class PeStructureAnalyzer:
    """Headers, sections, entropy and overlay of a PE image.

    Imports and exports are deliberately not here; they are phase 7.3, so that a
    failure in this analyzer means the headers are wrong rather than the import
    table.
    """

    name = "pe_structure"
    applies_to: frozenset[FileType] | None = frozenset({FileType.PE})

    def __init__(self, *, max_sections: int = DEFAULT_MAX_SECTIONS) -> None:
        self._max_sections = max_sections

    def analyze(self, path: Path) -> Findings:
        """Parse the image and describe it, or raise and let the harness record why."""
        # fast_load: headers and sections only. The data directories are parsed
        # in 7.3, where the cost is justified by what they contain.
        image = pefile.PE(str(path), fast_load=True)
        try:
            return self._describe(image, path)
        finally:
            image.close()

    def _describe(self, image: pefile.PE, path: Path) -> Findings:
        declared_sections = int(image.FILE_HEADER.NumberOfSections)
        sections = list(image.sections)
        caps_hit: list[str] = []

        if len(sections) > self._max_sections:
            caps_hit.append("max_sections")
            sections = sections[: self._max_sections]

        notes: list[str] = []
        if declared_sections != len(image.sections):
            notes.append(
                f"the header declares {declared_sections} sections and "
                f"{len(image.sections)} are present in the file"
            )

        timestamp = int(image.FILE_HEADER.TimeDateStamp)
        timestamp_iso = _timestamp_iso(timestamp)
        if timestamp_iso is not None and _is_future(timestamp):
            notes.append(f"compile timestamp {timestamp_iso} is in the future")

        structure = ExecutableStructure(
            format="pe",
            machine=MACHINE_NAMES.get(image.FILE_HEADER.Machine, hex(image.FILE_HEADER.Machine)),
            entry_point=int(image.OPTIONAL_HEADER.AddressOfEntryPoint),
            sections=tuple(_section(section, path) for section in sections),
            details={
                "subsystem": SUBSYSTEM_NAMES.get(
                    image.OPTIONAL_HEADER.Subsystem, str(image.OPTIONAL_HEADER.Subsystem)
                ),
                "is_dll": bool(image.FILE_HEADER.Characteristics & IMAGE_FILE_DLL),
                "image_base": int(image.OPTIONAL_HEADER.ImageBase),
                "size_of_image": int(image.OPTIONAL_HEADER.SizeOfImage),
                "size_of_headers": int(image.OPTIONAL_HEADER.SizeOfHeaders),
                "pe_type": (
                    "pe32+"
                    if image.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS
                    else "pe32"
                ),
                "declared_section_count": declared_sections,
                # The real count of sections in the file, which survives the
                # cap: a report may list fewer than it counted, and it has to
                # say so rather than let the shorter list stand as the total.
                "section_count": len(image.sections),
                "sections_listed": len(sections),
                "compile_timestamp": timestamp,
                "compile_timestamp_iso": timestamp_iso,
                "overlay": _overlay(image, path),
                "parser_warnings": [sanitise_name(warning) for warning in image.get_warnings()],
            },
            parser_notes=tuple(notes),
        )

        return Findings(structure.as_features(), caps_hit=tuple(caps_hit))


def _section(section: pefile.SectionStructure, path: Path) -> SectionInfo:
    """One section, with its entropy measured from the file rather than trusted."""
    declared_size = int(section.SizeOfRawData)
    offset = int(section.PointerToRawData)
    measured = measure_range(path, offset=max(offset, 0), declared_size=max(declared_size, 0))

    characteristics = int(section.Characteristics)
    flags = tuple(name for bit, name in SECTION_FLAGS.items() if characteristics & bit)

    return SectionInfo(
        name=sanitise_name(section.Name),
        virtual_address=int(section.VirtualAddress),
        virtual_size=int(section.Misc_VirtualSize),
        raw_offset=offset,
        declared_size=declared_size,
        actual_size=measured.actual_size,
        entropy=measured.entropy,
        flags=flags,
    )


def _overlay(image: pefile.PE, path: Path) -> dict[str, Any] | None:
    """Bytes appended past the end of the last section, if there are any.

    ``None`` rather than a zero-sized record when there is no overlay: "nothing
    was appended" and "something of length zero was appended" are different
    statements, and only one of them is true of an ordinary file.
    """
    start = image.get_overlay_data_start_offset()
    if start is None:
        return None

    size = path.stat().st_size - start
    if size <= 0:
        return None

    measured = measure_range(path, offset=start, declared_size=size)
    return {
        "offset": start,
        "size_bytes": measured.actual_size,
        "entropy": measured.entropy,
    }


def _timestamp_iso(timestamp: int) -> str | None:
    """The compile timestamp as a date, or ``None`` where it says nothing.

    Zero is left as ``None`` rather than rendered as 1970: reproducible builds
    zero it deliberately, and printing an epoch date implies a build that never
    happened.
    """
    if timestamp <= 0:
        return None
    try:
        return datetime.fromtimestamp(timestamp, tz=UTC).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def _is_future(timestamp: int) -> bool:
    return timestamp > datetime.now(UTC).timestamp() + _FUTURE_TOLERANCE_SECONDS


#: Imports and exports listed in full before the cap is recorded. Generous,
#: because the list is the evidence behind every import-based feature later
#: versions compute, and bounded, because a report is not a disassembly.
DEFAULT_MAX_SYMBOLS = 2048


class PeSymbolsAnalyzer:
    """What a PE says it needs from elsewhere, and what it offers to others.

    Separate from :class:`PeStructureAnalyzer` so that a malformed import table
    costs the imports and leaves the headers: the containment rule from v6,
    applied inside one format.

    Imports are the most useful thing static analysis gets from a PE, and their
    *absence* is equally informative - a packed file typically imports two or
    three functions because everything it really uses is resolved after it
    unpacks itself. So "no imports" is recorded as a count of zero with the
    directory reported absent, never as missing data.
    """

    name = "pe_symbols"
    applies_to: frozenset[FileType] | None = frozenset({FileType.PE})

    def __init__(
        self,
        *,
        max_imports: int = DEFAULT_MAX_SYMBOLS,
        max_exports: int = DEFAULT_MAX_SYMBOLS,
    ) -> None:
        self._max_imports = max_imports
        self._max_exports = max_exports

    def analyze(self, path: Path) -> Findings:
        """Parse the import and export directories, and nothing else."""
        image = pefile.PE(str(path), fast_load=True)
        try:
            image.parse_data_directories(
                directories=[
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                ]
            )
            return self._describe(image)
        finally:
            image.close()

    def _describe(self, image: pefile.PE) -> Findings:
        caps_hit: list[str] = []

        imports = _imports(image)
        import_count = len(imports)
        if import_count > self._max_imports:
            caps_hit.append("max_imports")
            imports = imports[: self._max_imports]

        exports, export_name = _exports(image)
        export_count = len(exports)
        if export_count > self._max_exports:
            caps_hit.append("max_exports")
            exports = exports[: self._max_exports]

        features: dict[str, Any] = {
            "format": "pe",
            "import_directory_present": hasattr(image, "DIRECTORY_ENTRY_IMPORT"),
            "import_count": import_count,
            "imported_libraries": sorted({symbol.library for symbol in imports}),
            "imports": [symbol.as_dict() for symbol in imports],
            "imports_listed": len(imports),
            "imphash": _imphash(image),
            "export_directory_present": hasattr(image, "DIRECTORY_ENTRY_EXPORT"),
            "export_count": export_count,
            "export_name": export_name,
            "exports": [symbol.as_dict() for symbol in exports],
            "exports_listed": len(exports),
            "parser_warnings": [sanitise_name(warning) for warning in image.get_warnings()],
        }
        return Findings(features, caps_hit=tuple(caps_hit))


def _imports(image: pefile.PE) -> list[ImportedSymbol]:
    """Every imported symbol, with the library it comes from.

    An import by ordinal has no name, and that is recorded as ``None`` rather
    than as an invented one: importing by ordinal is a deliberate choice by
    whoever built the file, and it is worth being able to see.
    """
    entries = getattr(image, "DIRECTORY_ENTRY_IMPORT", None)
    if not entries:
        return []

    symbols: list[ImportedSymbol] = []
    for entry in entries:
        library = sanitise_name(entry.dll or b"")
        for imported in entry.imports:
            symbols.append(
                ImportedSymbol(
                    library=library,
                    name=sanitise_name(imported.name) if imported.name else None,
                    ordinal=int(imported.ordinal) if imported.ordinal is not None else None,
                )
            )
    return symbols


def _exports(image: pefile.PE) -> tuple[list[ExportedSymbol], str | None]:
    """Every exported symbol, and the name the library gives itself.

    That name comes from inside the file rather than from the filesystem, so it
    is a statement by the sample about itself and need not match what it was
    saved as.
    """
    directory = getattr(image, "DIRECTORY_ENTRY_EXPORT", None)
    if directory is None:
        return [], None

    name = sanitise_name(directory.name) if getattr(directory, "name", None) else None
    symbols = [
        ExportedSymbol(
            name=sanitise_name(symbol.name) if symbol.name else None,
            ordinal=int(symbol.ordinal) if symbol.ordinal is not None else None,
            address=int(symbol.address) if symbol.address is not None else None,
        )
        for symbol in directory.symbols
    ]
    return symbols, name


def _imphash(image: pefile.PE) -> str | None:
    """The import hash, or ``None`` when there is nothing to hash.

    pefile returns an empty string for a file with no imports, and an empty
    string in a report reads like a value that was computed. ``None`` says what
    is true: there was no import table to fingerprint.
    """
    try:
        digest = image.get_imphash()
    except Exception:  # pragma: no cover - pefile raising here is itself rare
        return None
    return digest or None
