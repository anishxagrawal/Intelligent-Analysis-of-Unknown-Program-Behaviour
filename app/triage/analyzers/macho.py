"""Reading the structure of a Mach-O image.

Neither of this project's parser dependencies covers Mach-O, so this reader is
written here. That is a deliberate choice with a deliberate limit: it reads the
header, walks the load commands, and reports what it recognises. It does not
follow symbol tables, does not decode code signatures, and does not resolve
anything into memory. A hand-written parser that tries to be thorough about a
format this size is a liability; one that reports a short, checkable set of
facts and declines the rest is not.

Three things this reader will not do, each because doing them would produce an
answer that looks better than it is:

**It does not pick an architecture out of a fat binary.** A universal binary
holds several complete images. Describing one of them as though it were the file
answers a question nobody asked, so the file is reported as fat, its contents
are listed, and the sections stay empty.

**It does not trust the command count.** ``ncmds`` is a number in a header. The
walk stops at the end of the file whatever that number says, and the difference
is recorded.

**It does not trust a command's length.** A command declaring a size of zero is
the oldest way to hang a load-command walker, so a command that does not advance
the cursor ends the walk with a note rather than looping.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, BinaryIO

from app.filetypes.base import FileType
from app.triage.base import Findings
from app.triage.structure import (
    ExecutableStructure,
    SectionInfo,
    measure_range,
    sanitise_name,
)

#: The magic bytes as they appear in the file, mapped to what they mean.
#: Written as byte sequences rather than as integers because the whole point of
#: the magic number is which order the bytes are in, and an integer has already
#: lost that.
MAGICS: dict[bytes, tuple[str, bool]] = {
    b"\xcf\xfa\xed\xfe": ("<", True),  # 64-bit, little-endian
    b"\xfe\xed\xfa\xcf": (">", True),  # 64-bit, big-endian
    b"\xce\xfa\xed\xfe": ("<", False),  # 32-bit, little-endian
    b"\xfe\xed\xfa\xce": (">", False),  # 32-bit, big-endian
}

#: Universal binaries. Their headers are always big-endian, whatever the images
#: inside them are.
FAT_MAGICS = {b"\xca\xfe\xba\xbe": False, b"\xca\xfe\xba\xbf": True}

HEADER_SIZE_64 = 32
HEADER_SIZE_32 = 28
SEGMENT_COMMAND_SIZE_64 = 72
SECTION_SIZE_64 = 80

LC_SEGMENT_64 = 0x19
LC_SEGMENT_32 = 0x01
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x18
LC_REEXPORT_DYLIB = 0x8000001F
LC_MAIN = 0x80000028
LC_UUID = 0x1B

#: Load commands worth naming. Anything else is reported by number, which is
#: more useful than a name this project invented.
COMMAND_NAMES = {
    LC_SEGMENT_32: "LC_SEGMENT",
    LC_SEGMENT_64: "LC_SEGMENT_64",
    LC_LOAD_DYLIB: "LC_LOAD_DYLIB",
    LC_LOAD_WEAK_DYLIB: "LC_LOAD_WEAK_DYLIB",
    LC_REEXPORT_DYLIB: "LC_REEXPORT_DYLIB",
    LC_MAIN: "LC_MAIN",
    LC_UUID: "LC_UUID",
    0x02: "LC_SYMTAB",
    0x0B: "LC_DYSYMTAB",
    0x0E: "LC_LOAD_DYLINKER",
    0x1D: "LC_CODE_SIGNATURE",
    0x22: "LC_DYLD_INFO",
    0x80000022: "LC_DYLD_INFO_ONLY",
    0x26: "LC_FUNCTION_STARTS",
    0x29: "LC_DATA_IN_CODE",
    0x32: "LC_BUILD_VERSION",
}

CPU_NAMES = {
    0x01000007: "x86-64",
    0x00000007: "i386",
    0x0100000C: "arm64",
    0x0000000C: "arm",
    0x01000012: "ppc64",
}

FILE_TYPES = {
    1: "object",
    2: "execute",
    3: "fvmlib",
    4: "core",
    5: "preload",
    6: "dylib",
    7: "dylinker",
    8: "bundle",
    9: "dylib_stub",
    10: "dsym",
    11: "kext_bundle",
}

DEFAULT_MAX_COMMANDS = 256

#: Enough for the header of any Mach-O this reader accepts.
_MINIMUM_HEADER = 28


class MachOStructureAnalyzer:
    """Header, segments, sections and linked libraries of a Mach-O image."""

    name = "macho_structure"
    applies_to: frozenset[FileType] | None = frozenset({FileType.MACH_O})

    def __init__(self, *, max_commands: int = DEFAULT_MAX_COMMANDS) -> None:
        self._max_commands = max_commands

    def analyze(self, path: Path) -> Findings:
        """Describe the image, or raise so the harness records why it could not."""
        with path.open("rb") as handle:
            magic = handle.read(4)
            if len(magic) < 4:
                raise ValueError("File is too short to contain a Mach-O magic number.")

            if magic in FAT_MAGICS:
                return _describe_fat(handle, wide=FAT_MAGICS[magic])

            if magic not in MAGICS:
                raise ValueError(f"Not a Mach-O image: leading bytes are {magic.hex()}.")

            endian, wide = MAGICS[magic]
            return self._describe_thin(handle, path, endian=endian, wide=wide)

    def _describe_thin(
        self, handle: BinaryIO, path: Path, *, endian: str, wide: bool
    ) -> Findings:
        handle.seek(0)
        header_size = HEADER_SIZE_64 if wide else HEADER_SIZE_32
        raw = handle.read(header_size)
        if len(raw) < _MINIMUM_HEADER:
            raise ValueError("File is too short to contain a Mach-O header.")

        _, cpu_type, _, file_type, declared_commands, _, _ = struct.unpack(
            f"{endian}IIIIIII", raw[:28]
        )

        walk = _walk_commands(
            handle,
            start=header_size,
            declared=declared_commands,
            endian=endian,
            limit=self._max_commands,
        )

        sections = tuple(
            _section(entry, path, endian=endian) for entry in walk.sections
        )

        structure = ExecutableStructure(
            format="mach_o",
            machine=CPU_NAMES.get(cpu_type, hex(cpu_type)),
            entry_point=walk.entry_offset,
            sections=sections,
            details={
                "is_fat": False,
                "bits": 64 if wide else 32,
                "endianness": "little" if endian == "<" else "big",
                "file_type": FILE_TYPES.get(file_type, str(file_type)),
                "declared_command_count": declared_commands,
                "command_count": len(walk.commands),
                "load_commands": walk.commands,
                "segments": walk.segments,
                "segment_count": len(walk.segments),
                "linked_libraries": walk.libraries,
                "uuid": walk.uuid,
            },
            parser_notes=tuple(walk.notes),
        )

        return Findings(structure.as_features(), caps_hit=tuple(walk.caps_hit))


class _Walk:
    """What one pass over the load commands found."""

    def __init__(self) -> None:
        self.commands: list[str] = []
        self.segments: list[dict[str, Any]] = []
        self.sections: list[dict[str, Any]] = []
        self.libraries: list[str] = []
        self.notes: list[str] = []
        self.caps_hit: list[str] = []
        self.entry_offset: int | None = None
        self.uuid: str | None = None


def _walk_commands(
    handle: BinaryIO, *, start: int, declared: int, endian: str, limit: int
) -> _Walk:
    """Walk the load commands, stopping at the file's end rather than at ``ncmds``.

    Every exit from this loop is deliberate: running out of file, a command that
    does not advance the cursor, and the configured cap. A walker with only the
    declared count as its bound is one crafted header away from reading past
    everything.
    """
    walk = _Walk()
    handle.seek(0, 2)
    file_size = handle.tell()
    cursor = start

    while len(walk.commands) < declared:
        if len(walk.commands) >= limit:
            walk.caps_hit.append("max_commands")
            walk.notes.append(f"stopped after {limit} load commands")
            break

        handle.seek(cursor)
        raw = handle.read(8)
        if len(raw) < 8:
            walk.notes.append(
                f"the header declares {declared} load commands and the file ends after "
                f"{len(walk.commands)}"
            )
            break

        command, size = struct.unpack(f"{endian}II", raw)
        if size < 8 or cursor + size > file_size:
            walk.notes.append(
                f"load command {COMMAND_NAMES.get(command, hex(command))} declares a size of "
                f"{size}, which the file cannot contain"
            )
            break

        body = handle.read(size - 8)
        walk.commands.append(COMMAND_NAMES.get(command, hex(command)))
        _interpret(command, body, endian=endian, walk=walk)
        cursor += size

    if len(walk.commands) < declared and not walk.notes:
        walk.notes.append(
            f"the header declares {declared} load commands and {len(walk.commands)} were read"
        )

    return walk


def _interpret(command: int, body: bytes, *, endian: str, walk: _Walk) -> None:
    """Pull out the few commands this reader claims to understand."""
    try:
        if command == LC_SEGMENT_64:
            _segment_64(body, endian=endian, walk=walk)
        elif command in {LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB}:
            walk.libraries.append(_dylib_name(body))
        elif command == LC_MAIN and len(body) >= 8:
            walk.entry_offset = int(struct.unpack(f"{endian}Q", body[:8])[0])
        elif command == LC_UUID and len(body) >= 16:
            walk.uuid = body[:16].hex()
    except (struct.error, ValueError, IndexError) as exc:
        # One unreadable command costs that command. The walk continues,
        # because the commands after it are independent of it.
        walk.notes.append(
            f"could not read {COMMAND_NAMES.get(command, hex(command))}: {type(exc).__name__}"
        )


def _segment_64(body: bytes, *, endian: str, walk: _Walk) -> None:
    """One LC_SEGMENT_64 and the section headers that follow it."""
    fixed = struct.unpack(f"{endian}16sQQQQIIII", body[:64])
    name = sanitise_name(fixed[0])
    section_count = int(fixed[7])

    walk.segments.append(
        {
            "name": name,
            "virtual_address": int(fixed[1]),
            "virtual_size": int(fixed[2]),
            "file_offset": int(fixed[3]),
            "file_size": int(fixed[4]),
            "max_protection": int(fixed[5]),
            "initial_protection": int(fixed[6]),
            "section_count": section_count,
        }
    )

    offset = 64
    for _ in range(section_count):
        raw = body[offset : offset + SECTION_SIZE_64]
        if len(raw) < SECTION_SIZE_64:
            walk.notes.append(f"segment {name!r} declares more sections than it contains")
            return

        section = struct.unpack(f"{endian}16s16sQQIIIIIIII", raw)
        walk.sections.append(
            {
                "name": f"{sanitise_name(section[1])},{sanitise_name(section[0])}",
                "address": int(section[2]),
                "size": int(section[3]),
                "offset": int(section[4]),
                "flags": int(section[8]),
            }
        )
        offset += SECTION_SIZE_64


def _dylib_name(body: bytes) -> str:
    """The path in an LC_LOAD_DYLIB, which is a string chosen by the file."""
    text = body[16:] if len(body) > 16 else b""
    return sanitise_name(text.split(b"\x00", 1)[0])


def _section(entry: dict[str, Any], path: Path, *, endian: str) -> SectionInfo:
    """Measure one section against the file it claims to live in."""
    measured = measure_range(
        path, offset=max(int(entry["offset"]), 0), declared_size=max(int(entry["size"]), 0)
    )
    return SectionInfo(
        name=entry["name"],
        virtual_address=int(entry["address"]),
        virtual_size=int(entry["size"]),
        raw_offset=int(entry["offset"]),
        declared_size=int(entry["size"]),
        actual_size=measured.actual_size,
        entropy=measured.entropy,
        flags=("execute",) if int(entry["flags"]) & 0x80000400 else (),
    )


def _describe_fat(handle: BinaryIO, *, wide: bool) -> Findings:
    """List what a universal binary contains, and describe none of it.

    Deliberately shallow. Each architecture inside is a complete image, and
    picking one to stand for the file would produce a report about something the
    caller did not submit.
    """
    handle.seek(4)
    count = int(struct.unpack(">I", handle.read(4))[0])

    architectures: list[dict[str, Any]] = []
    entry_format = ">IIQQI" if wide else ">IIIII"
    entry_size = struct.calcsize(entry_format)

    for _ in range(min(count, DEFAULT_MAX_COMMANDS)):
        raw = handle.read(entry_size)
        if len(raw) < entry_size:
            break
        cpu_type, _, offset, size, _ = struct.unpack(entry_format, raw)
        architectures.append(
            {
                "machine": CPU_NAMES.get(cpu_type, hex(cpu_type)),
                "offset": int(offset),
                "size": int(size),
            }
        )

    structure = ExecutableStructure(
        format="mach_o",
        machine="fat",
        entry_point=None,
        details={
            "is_fat": True,
            "architecture_count": count,
            "architectures": architectures,
        },
        parser_notes=(
            "fat binary: it contains several complete images, and none of them is "
            "described here because none of them is the file",
        ),
    )
    return Findings(structure.as_features())


