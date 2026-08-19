"""Reading the structure of an ELF image.

The same three habits as the PE analyzer, because the reasons for them are not
PE-specific: header fields are claims and are checked against the file, names
taken from the file are data and are escaped, and nothing here judges anything.

Two things are ELF-specific and worth saying out loud.

**The interpreter and the DT_NEEDED list are this format's import table.** They
are what the binary asks the loader for, and their absence carries the same
meaning as an empty PE import table: either the binary is statically linked, or
it intends to resolve what it needs later. Static triage cannot tell those
apart, so it reports the absence and stops there.

**Sections and segments answer different questions.** Sections are what the
linker used; segments are what the loader maps. A file can have a perfectly
ordinary section table and segments that map something else entirely, so both
are recorded rather than one standing in for the other.

pyelftools is pure Python, chosen for the reason pefile was: this code is handed
malformed input deliberately, and a failure that is an exception gets recorded
rather than merely contained.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from elftools.elf.elffile import ELFFile

from app.filetypes.base import FileType
from app.triage.base import Findings
from app.triage.structure import (
    ExecutableStructure,
    SectionInfo,
    measure_range,
    sanitise_name,
)

DEFAULT_MAX_SECTIONS = 64
DEFAULT_MAX_SEGMENTS = 64

#: Machine names worth spelling out. Anything else is reported as pyelftools
#: reports it - unknown stays unknown rather than becoming a guess.
MACHINE_NAMES = {
    "EM_X86_64": "x86-64",
    "EM_386": "i386",
    "EM_ARM": "arm",
    "EM_AARCH64": "aarch64",
    "EM_MIPS": "mips",
    "EM_RISCV": "riscv",
    "EM_PPC64": "ppc64",
}

#: Section header flags, as words.
SECTION_FLAGS = {0x1: "write", 0x2: "alloc", 0x4: "execute", 0x20: "strings"}

#: Segment permission bits, as words.
SEGMENT_FLAGS = {0x1: "execute", 0x2: "write", 0x4: "read"}

SHT_NOBITS = "SHT_NOBITS"


class ElfStructureAnalyzer:
    """Header, sections, segments, dynamic linking and symbols of an ELF."""

    name = "elf_structure"
    applies_to: frozenset[FileType] | None = frozenset({FileType.ELF})

    def __init__(
        self,
        *,
        max_sections: int = DEFAULT_MAX_SECTIONS,
        max_segments: int = DEFAULT_MAX_SEGMENTS,
    ) -> None:
        self._max_sections = max_sections
        self._max_segments = max_segments

    def analyze(self, path: Path) -> Findings:
        """Parse the image and describe it, or raise and let the harness record why."""
        with path.open("rb") as handle:
            image = ELFFile(handle)
            return self._describe(image, path)

    def _describe(self, image: ELFFile, path: Path) -> Findings:
        caps_hit: list[str] = []

        sections = list(image.iter_sections())
        section_count = len(sections)
        if section_count > self._max_sections:
            caps_hit.append("max_sections")
            sections = sections[: self._max_sections]

        segments = list(image.iter_segments())
        segment_count = len(segments)
        if segment_count > self._max_segments:
            caps_hit.append("max_segments")
            segments = segments[: self._max_segments]

        header = image.header
        machine = str(header["e_machine"])
        symbol_count = _symbol_count(image)

        structure = ExecutableStructure(
            format="elf",
            machine=MACHINE_NAMES.get(machine, machine),
            entry_point=int(header["e_entry"]),
            sections=tuple(_section(section, path) for section in sections),
            details={
                "elf_class": image.elfclass,
                "endianness": "little" if image.little_endian else "big",
                "elf_type": str(header["e_type"]),
                "section_count": section_count,
                "sections_listed": len(sections),
                "segment_count": segment_count,
                "segments": [_segment(segment) for segment in segments],
                "interpreter": _interpreter(image),
                "needed_libraries": _needed(image),
                "dynamic_section_present": image.get_section_by_name(".dynamic") is not None,
                "symbol_count": symbol_count,
                # Stripped is a fact about the file and nothing more: release
                # builds are stripped as a matter of routine.
                "stripped": symbol_count == 0,
            },
        )

        return Findings(structure.as_features(), caps_hit=tuple(caps_hit))


def _section(section: Any, path: Path) -> SectionInfo:
    """One section, with its entropy measured from the file rather than trusted.

    ``SHT_NOBITS`` - ``.bss`` and its relatives - occupies no space in the file
    however large it says it is, so it is measured as empty rather than being
    read from an offset that means nothing.
    """
    header = section.header
    declared_size = int(header["sh_size"])
    offset = int(header["sh_offset"])
    occupies_file = str(header["sh_type"]) != SHT_NOBITS

    if occupies_file and offset >= 0:
        measured = measure_range(path, offset=offset, declared_size=max(declared_size, 0))
        actual_size, entropy = measured.actual_size, measured.entropy
    else:
        actual_size, entropy = 0, 0.0

    flags = int(header["sh_flags"])
    return SectionInfo(
        name=sanitise_name(section.name or ""),
        virtual_address=int(header["sh_addr"]),
        virtual_size=declared_size,
        raw_offset=offset,
        declared_size=declared_size if occupies_file else 0,
        actual_size=actual_size,
        entropy=entropy,
        flags=tuple(name for bit, name in SECTION_FLAGS.items() if flags & bit),
    )


def _segment(segment: Any) -> dict[str, Any]:
    """One program header: what the loader is told to map, and how."""
    header = segment.header
    flags = int(header["p_flags"])
    return {
        "type": str(header["p_type"]),
        "offset": int(header["p_offset"]),
        "virtual_address": int(header["p_vaddr"]),
        "file_size": int(header["p_filesz"]),
        "memory_size": int(header["p_memsz"]),
        "flags": [name for bit, name in SEGMENT_FLAGS.items() if flags & bit],
    }


def _interpreter(image: ELFFile) -> str | None:
    """The dynamic loader this binary asks for, if it asks for one."""
    section = image.get_section_by_name(".interp")
    if section is None:
        return None
    return sanitise_name(section.data()) or None


def _needed(image: ELFFile) -> list[str]:
    """Libraries named by DT_NEEDED, in the order the file lists them.

    Order is kept rather than sorted: it is the order the loader will use, and
    it is a property of how the binary was built.
    """
    section = image.get_section_by_name(".dynamic")
    # Checked by capability rather than by type: a file can name a section
    # ".dynamic" without it being a dynamic section, and pyelftools then hands
    # back something with no tags to iterate.
    if section is None or not hasattr(section, "iter_tags"):
        return []

    libraries: list[str] = []
    for tag in section.iter_tags():
        if str(tag.entry.d_tag) == "DT_NEEDED":
            libraries.append(sanitise_name(str(tag.needed)))
    return libraries


def _symbol_count(image: ELFFile) -> int:
    """How many symbols the static symbol table holds.

    ``.symtab`` rather than ``.dynsym``: the dynamic table survives stripping,
    so counting it would report every stripped binary as unstripped.
    """
    section = image.get_section_by_name(".symtab")
    if section is None or not hasattr(section, "num_symbols"):
        return 0
    # The first entry is the reserved null symbol and is not a symbol.
    return max(int(section.num_symbols()) - 1, 0)
