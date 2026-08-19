"""Compound files, and the macros inside them.

A legacy Office document is a small filesystem in a file: storages, streams and
a directory tree describing them. What triage needs from it is short - which
streams exist, whether there is a VBA project, and what the macro source says.

The macro source is the sharp edge in this module. It is attacker-written code,
recovered from an attacker-supplied container, destined for an analyst's screen
and eventually for a language model. Three rules therefore hold:

**It is decompressed, never executed.** Nothing in this system compiles,
evaluates, or interprets VBA. The output is a string in a report.

**It is bounded.** A module can declare any amount of source, so recovery stops
at a configured limit and says that it stopped.

**A failure to recover it is recorded.** A module whose source cannot be read is
still a module, and "there is a macro here that we could not decompress" is a
finding rather than an absence.

Nothing else from any stream is copied into the report. Stream names and sizes
describe the document; stream contents are the document, and a report is not a
copy of its subject.
"""

from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any

import olefile

from app.filetypes.base import FileType
from app.triage.base import Findings
from app.triage.structure import sanitise_name

DEFAULT_MAX_STREAMS = 512

#: Longest macro source kept per module.
DEFAULT_MAX_MACRO_BYTES = 256 << 10

#: Hard ceiling on what one compressed container may expand to, whatever the
#: caller asked for. The same refusal an archive gets, for the same reason.
ABSOLUTE_MAX_MACRO_BYTES = 16 << 20

#: Storages that hold a VBA project. Both spellings occur, and Excel uses the
#: second.
_VBA_STORAGES = ("vba", "_vba_project_cur", "macros")

#: Streams whose presence says a project exists even when the storage is named
#: something else.
_VBA_MARKERS = ("_vba_project", "vba/dir")

#: Streams that are project metadata rather than module source.
_NOT_MODULES = ("dir", "_vba_project", "projectwm", "project")

#: An embedded file packaged inside a document.
_EMBEDDED_MARKERS = ("\x01ole10native", "\x01compobj")

#: Encrypted Office documents keep their content here.
_ENCRYPTION_MARKERS = ("encryptedpackage", "encryptioninfo")

#: Procedure names Office runs without being asked. Reported as facts: a
#: document that runs code on open is doing something worth recording, and
#: whether that is bad is not a question static triage answers.
AUTO_EXECUTION_NAMES = (
    "AutoOpen",
    "AutoClose",
    "AutoExec",
    "AutoNew",
    "AutoExit",
    "Document_Open",
    "Document_Close",
    "Workbook_Open",
    "Workbook_BeforeClose",
    "Workbook_Activate",
)

_SIGNATURE = 0x01
_CHUNK_HEADER_SIZE = 2
_CHUNK_SIZE = 4096


class OleStructureAnalyzer:
    """Streams, macros and embedded objects of a compound file."""

    name = "ole_structure"
    applies_to: frozenset[FileType] | None = frozenset({FileType.OLE})

    def __init__(
        self,
        *,
        max_streams: int = DEFAULT_MAX_STREAMS,
        max_macro_bytes: int = DEFAULT_MAX_MACRO_BYTES,
    ) -> None:
        self._max_streams = max_streams
        self._max_macro_bytes = min(max_macro_bytes, ABSOLUTE_MAX_MACRO_BYTES)

    def analyze(self, path: Path) -> Findings:
        """Describe the container, or raise so the harness records why not."""
        if not olefile.isOleFile(str(path)):
            raise ValueError("Not a compound file: the OLE signature is absent.")

        document = olefile.OleFileIO(str(path))
        try:
            return self._describe(document)
        finally:
            document.close()

    def _describe(self, document: olefile.OleFileIO) -> Findings:
        caps_hit: list[str] = []
        paths = document.listdir(streams=True, storages=False)

        streams = [
            {
                "name": sanitise_name("/".join(parts)),
                "size_bytes": int(document.get_size(parts)),
            }
            for parts in paths
        ]

        listed = streams
        if len(streams) > self._max_streams:
            caps_hit.append("max_streams")
            listed = streams[: self._max_streams]

        vba_streams = [parts for parts in paths if _is_vba(parts)]
        modules, module_caps = self._modules(document, vba_streams)
        caps_hit.extend(module_caps)

        sources = " ".join(module["source"] or "" for module in modules)
        features: dict[str, Any] = {
            "format": "ole",
            "stream_count": len(streams),
            "streams_listed": len(listed),
            "streams": listed,
            "macros_present": bool(vba_streams),
            "vba_streams": [sanitise_name("/".join(parts)) for parts in vba_streams],
            "macro_modules": modules,
            "auto_execution_names": _auto_execution_names(sources),
            "embedded_object_count": sum(
                1 for parts in paths if _matches(parts, _EMBEDDED_MARKERS)
            ),
            "encrypted": any(_matches(parts, _ENCRYPTION_MARKERS) for parts in paths),
        }
        return Findings(features, caps_hit=tuple(sorted(set(caps_hit))))

    def _modules(
        self, document: olefile.OleFileIO, vba_streams: list[list[str]]
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Recover what source can be recovered, and record what cannot."""
        modules: list[dict[str, Any]] = []
        caps_hit: list[str] = []

        for parts in vba_streams:
            if parts[-1].lower() in _NOT_MODULES:
                continue

            name = sanitise_name("/".join(parts))
            try:
                raw = document.openstream(parts).read()
            except Exception as exc:
                modules.append(_module(name, None, f"{type(exc).__name__}: {exc}", False))
                continue

            try:
                # Decompressed against the absolute ceiling rather than the
                # configured one: a module longer than the report keeps is
                # truncated below, and refusing it outright would lose the
                # beginning of a macro because of its end.
                source = decompress_vba(raw, max_output=ABSOLUTE_MAX_MACRO_BYTES)
            except ValueError as exc:
                # Not a failure of the analyzer: plenty of streams inside a VBA
                # storage are not compressed source at all.
                modules.append(_module(name, None, str(exc), False))
                continue

            text = sanitise_source(source)
            truncated = len(text) > self._max_macro_bytes
            if truncated:
                caps_hit.append("max_macro_bytes")
                text = text[: self._max_macro_bytes]

            modules.append(_module(name, text, None, truncated))

        return modules, caps_hit


def _module(
    name: str, source: str | None, reason: str | None, truncated: bool
) -> dict[str, Any]:
    return {"name": name, "source": source, "reason": reason, "truncated": truncated}


def _is_vba(parts: list[str]) -> bool:
    lowered = [part.lower() for part in parts]
    joined = "/".join(lowered)
    return any(part in _VBA_STORAGES for part in lowered[:-1]) or any(
        marker in joined for marker in _VBA_MARKERS
    )


def _matches(parts: list[str], markers: tuple[str, ...]) -> bool:
    return any(part.lower() in markers for part in parts)


def _auto_execution_names(source: str) -> list[str]:
    """Which auto-run procedure names appear in the recovered source.

    A list of names, not a judgement. Legitimate documents use ``Document_Open``
    too; what matters is that a reader can see it without reading every line.
    """
    return [name for name in AUTO_EXECUTION_NAMES if re.search(rf"\b{name}\b", source)]


def sanitise_source(data: bytes) -> str:
    """Decode recovered source as text, keeping its shape and losing nothing else.

    Line structure is preserved because source is read by people, and a macro
    flattened to one line is far harder to read than one with its newlines. Every
    other control character is escaped, and the result is a string that is never
    interpreted by anything in this system.
    """
    text = data.decode("utf-8", "backslashreplace")
    return "".join(
        character
        if character.isprintable() or character in "\n\r\t"
        else f"\\x{ord(character):02x}"
        for character in text
    )


def decompress_vba(data: bytes, *, max_output: int = ABSOLUTE_MAX_MACRO_BYTES) -> bytes:
    """Decompress a VBA compressed container, per MS-OVBA section 2.4.1.

    The format is a signature byte, then chunks. Each chunk header gives its
    size and whether its data is stored or compressed; compressed data is a
    sequence of flag bytes, each governing eight following tokens that are
    either a literal byte or a back-reference into what has been produced so
    far.

    Bounded output, deliberately. A back-reference can repeat previous output,
    so a small container can describe a very large expansion - the same shape of
    problem as a decompression bomb, and refused the same way.
    """
    if not data or data[0] != _SIGNATURE:
        raise ValueError("not a VBA compressed container: the signature byte is absent")

    output = bytearray()
    position = 1

    while position + _CHUNK_HEADER_SIZE <= len(data):
        header = struct.unpack_from("<H", data, position)[0]
        position += _CHUNK_HEADER_SIZE

        size = (header & 0x0FFF) + 1
        compressed = bool(header & 0x8000)
        chunk = data[position : position + size]
        position += size

        if not chunk:
            break

        if not compressed:
            output += chunk
        else:
            _expand_chunk(chunk, output, max_output)

        if len(output) > max_output:
            raise ValueError(f"decompressed output exceeds the {max_output}-byte limit")

    if not output:
        raise ValueError("not a VBA compressed container: no chunk could be read")

    return bytes(output)


def _expand_chunk(chunk: bytes, output: bytearray, max_output: int) -> None:
    """Expand one compressed chunk into ``output``.

    Token widths depend on how much has already been produced within the chunk,
    which is what makes this algorithm awkward to implement and easy to get
    subtly wrong; the chunk-relative position is therefore tracked explicitly
    rather than inferred from the output length.
    """
    start = len(output)
    position = 0

    while position < len(chunk):
        flags = chunk[position]
        position += 1

        for bit in range(8):
            if position >= len(chunk):
                return

            if not flags & (1 << bit):
                output.append(chunk[position])
                position += 1
            else:
                if position + 1 >= len(chunk):
                    return
                token = struct.unpack_from("<H", chunk, position)[0]
                position += 2

                produced = len(output) - start
                bits = _copy_token_bits(produced)
                length = (token & ((1 << (16 - bits)) - 1)) + 3
                offset = (token >> (16 - bits)) + 1

                if offset > produced:
                    raise ValueError("copy token points before the start of the chunk")

                for _ in range(length):
                    output.append(output[len(output) - offset])
                    if len(output) > max_output:
                        raise ValueError(
                            f"decompressed output exceeds the {max_output}-byte limit"
                        )


def _copy_token_bits(produced: int) -> int:
    """How many bits of a copy token hold the offset, per MS-OVBA 2.4.1.3.19.1.

    The split moves as the chunk fills: early in a chunk there is little to
    point back at, so most of the token is length.
    """
    bits = 4
    while (1 << bits) < produced:
        bits += 1
    return max(4, min(bits, 12))
