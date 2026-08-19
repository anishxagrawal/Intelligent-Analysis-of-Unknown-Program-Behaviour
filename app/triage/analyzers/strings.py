"""Pulling readable text out of a file.

The oldest static-analysis technique there is, and the one most easily done
dishonestly. Three rules keep this version honest, and each of them is enforced
by a test rather than by intention.

**Every string carries its offset.** A string with no location is an assertion.
A string with an offset is evidence anybody can check against the file.

**Nothing is dropped silently.** Extraction is bounded three ways - how many
strings, how long each may be, and how much of the file is read - and every
bound reached is recorded as a cap. A report listing twenty strings from a file
holding ten thousand has to say so, or it reads as a small, quiet file.

**The text is data.** Every string here was chosen by whoever built the sample.
It is never used as a path, never interpolated into a command, and never treated
as an instruction. Strings are the first thing in this system a human will read,
and the first thing Stage 7 will hand to a language model, so the rule starts
being load-bearing here.

Runs are found with a regular expression rather than a Python loop over bytes,
because the loop is the difference between reading a 100 MB sample in a second
and reading it in a minute.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.filetypes.base import FileType
from app.triage.base import Findings

#: Shortest run worth reporting. Four printable characters occur by accident in
#: every compiled binary; six is short enough to catch real strings and long
#: enough that the report is not mostly noise.
DEFAULT_MIN_LENGTH = 6

#: How many strings are listed. The count of what was found survives the cap.
DEFAULT_MAX_STRINGS = 2048

#: Longest single string kept. A sample can contain one megabyte of "A", and a
#: report is not the place to store it.
DEFAULT_MAX_STRING_LENGTH = 512

#: How much of the file is read. Text is usually near the start and in the
#: resource sections; scanning an entire 100 MB sample for it costs more than
#: the last few strings are worth.
DEFAULT_MAX_SCAN_BYTES = 16 << 20

DEFAULT_CHUNK_SIZE = 1 << 20

#: Printable ASCII only. Tab, newline and carriage return deliberately end a
#: run: they are how text is laid out, not part of a single string, and joining
#: across them would invent strings that are not in the file.
_ASCII_RUN = rb"[\x20-\x7e]"

ASCII = "ascii"
UTF16 = "utf-16le"


@dataclass(frozen=True, slots=True)
class _Found:
    """One run of readable text, before it is capped or serialised."""

    text: str
    offset: int
    encoding: str
    truncated: bool


class StringsAnalyzer:
    """Readable ASCII and UTF-16LE text, with the offset of each run."""

    name = "strings"

    #: Every file type, including ``unknown``. A file no parser will touch is
    #: exactly the file whose text is the only evidence available.
    applies_to: frozenset[FileType] | None = None

    def __init__(
        self,
        *,
        min_length: int = DEFAULT_MIN_LENGTH,
        max_strings: int = DEFAULT_MAX_STRINGS,
        max_string_length: int = DEFAULT_MAX_STRING_LENGTH,
        max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> None:
        if min_length < 1:
            raise ValueError("min_length must be at least one.")
        self._min_length = min_length
        self._max_strings = max_strings
        self._max_string_length = max_string_length
        self._max_scan_bytes = max_scan_bytes
        self._chunk_size = chunk_size

        # Compiled once per analyzer rather than per chunk. The wide pattern
        # matches printable ASCII interleaved with nulls, which is how Windows
        # binaries store most of their interesting text.
        self._ascii = re.compile(_ASCII_RUN + b"{%d,}" % min_length)
        self._wide = re.compile(b"(?:" + _ASCII_RUN + b"\\x00){%d,}" % min_length)

    def analyze(self, path: Path) -> Findings:
        """Scan the file and report the readable runs it contains."""
        caps_hit: list[str] = []
        found: list[_Found] = []
        scanned = 0

        sightings: list[_Found] = []
        for chunk, base, fresh in self._chunks(path):
            scanned += fresh
            sightings.extend(self._scan(chunk, base))
        found.extend(_whole_runs(sightings))

        file_size = path.stat().st_size
        if scanned < file_size:
            caps_hit.append("max_scan_bytes")

        # Sorted by where they are rather than by what they say: a reader
        # comparing a report against the file walks it forwards.
        found.sort(key=lambda entry: (entry.offset, entry.encoding))

        if any(entry.truncated for entry in found):
            caps_hit.append("max_string_length")

        total = len(found)
        listed = found
        if total > self._max_strings:
            caps_hit.append("max_strings")
            listed = found[: self._max_strings]

        features: dict[str, Any] = {
            "string_count": total,
            "strings_listed": len(listed),
            "ascii_count": sum(1 for entry in found if entry.encoding == ASCII),
            "utf16_count": sum(1 for entry in found if entry.encoding == UTF16),
            "scanned_bytes": scanned,
            "strings": [
                {
                    "text": entry.text,
                    "offset": entry.offset,
                    "encoding": entry.encoding,
                    "truncated": entry.truncated,
                }
                for entry in listed
            ],
        }
        return Findings(features, caps_hit=tuple(sorted(set(caps_hit))))

    def _chunks(self, path: Path) -> Iterator[tuple[bytes, int, int]]:
        """Read the file in overlapping pieces, up to the scan limit.

        The overlap is what makes a chunk boundary invisible: a run straddling
        one appears whole in the following piece, and the offsets keep the
        duplicate recognisable so it is dropped rather than reported twice.
        """
        overlap = max(self._max_string_length * 2, self._min_length * 4)
        remaining = self._max_scan_bytes
        position = 0
        carry = b""

        with path.open("rb") as handle:
            while remaining > 0:
                chunk = handle.read(min(self._chunk_size, remaining))
                if not chunk:
                    return

                start = position - len(carry)
                # The third value is how much of this buffer is newly read, so
                # the overlap is not counted twice in ``scanned_bytes``.
                yield carry + chunk, start, len(chunk)

                remaining -= len(chunk)
                position += len(chunk)
                # The tail accumulates rather than being replaced. With a small
                # read size, one chunk is not enough context to hold a run that
                # spans several of them, and the fragments would be reported as
                # if they were the strings.
                carry = (carry + chunk)[-overlap:]

    def _scan(self, buffer: bytes, base: int) -> list[_Found]:
        """Find the runs in one buffer, at absolute offsets.

        Wide strings are found first and their spans are then excluded from the
        ASCII pass. Without that, every UTF-16 string is reported twice: once
        whole and once as the fragments between its nulls.
        """
        found: list[_Found] = []
        occupied: list[tuple[int, int]] = []

        for match in self._wide.finditer(buffer):
            text = match.group().decode("utf-16-le", "replace")
            found.append(self._bounded(text, base + match.start(), UTF16))
            occupied.append((match.start(), match.end()))

        for match in self._ascii.finditer(buffer):
            if any(start <= match.start() < end for start, end in occupied):
                continue
            text = match.group().decode("ascii", "replace")
            found.append(self._bounded(text, base + match.start(), ASCII))

        return found

    def _bounded(self, text: str, offset: int, encoding: str) -> _Found:
        """Cut a run to the configured length, and say so when it is cut."""
        if len(text) > self._max_string_length:
            return _Found(text[: self._max_string_length], offset, encoding, True)
        return _Found(text, offset, encoding, False)


def _span(entry: _Found) -> tuple[int, int]:
    """The byte range a run occupies. UTF-16 characters are two bytes wide."""
    width = 2 if entry.encoding == UTF16 else 1
    return entry.offset, entry.offset + len(entry.text) * width


def _whole_runs(sightings: list[_Found]) -> list[_Found]:
    """Keep each run once, in its longest sighting.

    Buffers overlap so that a run crossing a read boundary is seen whole
    somewhere. The cost is that the same run is also seen in fragments, at
    offsets of its own, and a fragment is indistinguishable from a real string
    by inspection. So a sighting contained inside a longer one of the same
    encoding is dropped: it is the same bytes, seen with less context.
    """
    ordered = sorted(sightings, key=lambda entry: (entry.offset, -len(entry.text)))
    kept: list[_Found] = []

    for entry in ordered:
        start, end = _span(entry)
        if any(
            other.encoding == entry.encoding
            and _span(other)[0] <= start
            and end <= _span(other)[1]
            for other in kept
        ):
            continue
        kept.append(entry)

    return kept
