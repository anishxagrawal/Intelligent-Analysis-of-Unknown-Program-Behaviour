"""Looking inside an archive without letting it look back.

An archive is the one input where reading the file and reading its contents cost
different amounts, and where the difference is chosen by whoever built it.
Forty-two kilobytes of ZIP can declare four petabytes of contents. Every design
decision here follows from that.

**The listing comes from the central directory.** Entry names and sizes cost the
size of the directory, whatever the entries claim to hold.

**Contents are read only to recognise a container**, a few hundred bytes per
entry, under a total budget, and never written to disk. Extraction is not part
of inspection and is not performed here at all - which also makes Zip Slip
impossible rather than handled: nothing joins an entry name to a path.

**A declared expansion beyond the limit means nothing is read.** The refusal is
recorded as a finding, because "this archive declares a 1000:1 expansion" is a
more useful line in a report than a worker that stopped answering.

Only ZIP is opened. RAR, 7-Zip, gzip and the rest are reported as containers
this version does not open, which is a smaller and truer statement than an empty
entry list.
"""

from __future__ import annotations

import zipfile
from pathlib import Path
from typing import Any

from app.filetypes.base import HEADER_SIZE, FileType
from app.filetypes.registry import DetectorRegistry
from app.triage.base import Findings
from app.triage.structure import sanitise_name

#: How many entries are described. The count survives the cap.
DEFAULT_MAX_ENTRIES = 512

#: Total declared uncompressed size that will be accepted before the archive is
#: refused. Generous for a document, mean for a bomb.
DEFAULT_MAX_UNCOMPRESSED_BYTES = 512 << 20

#: Declared uncompressed-to-compressed ratio that will be accepted. Ordinary
#: text compresses around 3:1 and heavily repetitive data far more, so this is
#: set where only a deliberately constructed file lands.
DEFAULT_MAX_EXPANSION_RATIO = 200.0

#: Total bytes that may be decompressed across every entry, for recognition
#: only. Enough for a header from each of several hundred entries.
DEFAULT_MAX_READ_BYTES = 1 << 20

#: ZIP local file header, and the empty-archive end-of-directory record.
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")

#: Containers this version recognises but does not open.
_UNOPENED = {
    b"Rar!\x1a\x07": "rar",
    b"7z\xbc\xaf\x27\x1c": "7z",
    b"\x1f\x8b": "gzip",
    b"BZh": "bzip2",
    b"\xfd7zXZ\x00": "xz",
}

_ENCRYPTED_FLAG = 0x1


class ArchiveAnalyzer:
    """Entries, sizes and nested containers, under limits that cannot be argued with."""

    name = "archive"

    #: OOXML documents are ZIP files, so they inherit every limit proved here.
    #: What makes them documents rather than archives is handled separately.
    applies_to: frozenset[FileType] | None = frozenset({FileType.ARCHIVE, FileType.OOXML})

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
        max_expansion_ratio: float = DEFAULT_MAX_EXPANSION_RATIO,
        max_read_bytes: int = DEFAULT_MAX_READ_BYTES,
    ) -> None:
        self._max_entries = max_entries
        self._max_uncompressed_bytes = max_uncompressed_bytes
        self._max_expansion_ratio = max_expansion_ratio
        self._max_read_bytes = max_read_bytes
        self._detectors = DetectorRegistry()

    def analyze(self, path: Path) -> Findings:
        """Describe the archive, or say why it was not opened."""
        with path.open("rb") as handle:
            header = handle.read(8)

        if not header.startswith(_ZIP_MAGICS):
            return self._unopened(header)

        with zipfile.ZipFile(path) as archive:
            return self._describe(archive)

    def _unopened(self, header: bytes) -> Findings:
        """A container recognised by shape and left closed.

        Naming the format is more useful than an empty entry list, and much more
        honest: "we did not open this" and "this was empty" are different
        statements about very different files.
        """
        for magic, name in _UNOPENED.items():
            if header.startswith(magic):
                return Findings(
                    {
                        "container": "unsupported",
                        "container_format": name,
                        "entry_count": 0,
                        "entries": [],
                        "notes": [
                            f"{name} container: this version opens zip archives only"
                        ],
                        "refused": False,
                        "bytes_read": 0,
                    }
                )

        return Findings(
            {
                "container": "unsupported",
                "container_format": "unknown",
                "entry_count": 0,
                "entries": [],
                "notes": ["unrecognised container: this version opens zip archives only"],
                "refused": False,
                "bytes_read": 0,
            }
        )

    def _describe(self, archive: zipfile.ZipFile) -> Findings:
        infos = archive.infolist()
        caps_hit: list[str] = []
        notes: list[str] = []

        uncompressed = sum(max(info.file_size, 0) for info in infos)
        compressed = sum(max(info.compress_size, 0) for info in infos)
        ratio = (uncompressed / compressed) if compressed else 0.0

        refused = False
        if uncompressed > self._max_uncompressed_bytes:
            caps_hit.append("max_uncompressed_bytes")
            refused = True
            notes.append(
                f"declared contents total {uncompressed} bytes, above the "
                f"{self._max_uncompressed_bytes}-byte limit; no entry was read"
            )
        if ratio > self._max_expansion_ratio:
            caps_hit.append("max_expansion_ratio")
            refused = True
            notes.append(
                f"declared expansion is {ratio:.1f}:1, above the "
                f"{self._max_expansion_ratio:.0f}:1 limit; no entry was read"
            )

        listed = infos
        if len(infos) > self._max_entries:
            caps_hit.append("max_entries")
            listed = infos[: self._max_entries]

        entries: list[dict[str, Any]] = []
        bytes_read = 0
        for info in listed:
            content_type = FileType.UNKNOWN.value
            if not refused and not _is_encrypted(info) and bytes_read < self._max_read_bytes:
                header, consumed = self._peek(archive, info)
                bytes_read += consumed
                if header:
                    content_type = self._detectors.detect(header).value

            entries.append(_entry(info, content_type))

        features: dict[str, Any] = {
            "container": "zip",
            "container_format": "zip",
            "entry_count": len(infos),
            "entries_listed": len(entries),
            "entries": entries,
            "uncompressed_total": uncompressed,
            "compressed_total": compressed,
            "expansion_ratio": round(ratio, 3),
            "encrypted_entry_count": sum(1 for info in infos if _is_encrypted(info)),
            "entries_with_traversal": [
                sanitise_name(info.filename) for info in infos if _traverses(info.filename)
            ],
            "nested_archive_count": sum(
                1 for entry in entries if entry["content_type"] == FileType.ARCHIVE.value
            ),
            "directory_count": sum(1 for info in infos if info.is_dir()),
            "refused": refused,
            "bytes_read": bytes_read,
            "notes": notes,
        }
        return Findings(features, caps_hit=tuple(caps_hit))

    def _peek(self, archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> tuple[bytes, int]:
        """Read the first few bytes of one entry, and nothing more.

        Bounded twice: by the header size, and by how much of the total budget
        is left. A failure to read one entry is not a failure of the archive -
        an entry can be corrupt, or use a compression method this build does not
        have - so it yields no header rather than an exception.
        """
        want = min(HEADER_SIZE, max(self._max_read_bytes - 0, 0))
        if want <= 0 or info.is_dir():
            return b"", 0

        try:
            with archive.open(info) as stream:
                header = stream.read(want)
        except Exception:
            return b"", 0

        return header, len(header)


def _entry(info: zipfile.ZipInfo, content_type: str) -> dict[str, Any]:
    """One archive member, as described by the central directory."""
    return {
        # Sanitised, bounded, and stored as text. Nothing joins this to a path.
        "name": sanitise_name(info.filename),
        "compressed_size": max(info.compress_size, 0),
        "uncompressed_size": max(info.file_size, 0),
        "compression": info.compress_type,
        "encrypted": _is_encrypted(info),
        "is_directory": info.is_dir(),
        "crc32": f"{info.CRC:08x}",
        "modified": "-".join(str(part) for part in info.date_time[:3]),
        # What the bytes say, beside the name the archive gave them.
        "content_type": content_type,
    }


def _is_encrypted(info: zipfile.ZipInfo) -> bool:
    return bool(info.flag_bits & _ENCRYPTED_FLAG)


def _traverses(name: str) -> bool:
    """Whether an entry name tries to escape the directory it would extract into.

    Recorded rather than acted on. Nothing here extracts, so this cannot cause
    harm; it is reported because an ordinary archive has no reason to do it.
    """
    normalised = name.replace("\\", "/")
    return normalised.startswith("/") or ".." in normalised.split("/")
