"""Analyzers that apply to any sample, whatever format it turns out to be.

These count bytes. They parse nothing, so a deliberately malformed file cannot
mislead them, and they produce an answer for a file no parser can read - which
is exactly the case where static triage is the only evidence available.

Two of them, and the split is deliberate. Whole-file entropy is a summary and a
weak one: a small encrypted payload inside a large sparse file barely moves it.
Windowed entropy shows where the interesting region is, which is the signal
packing detection needs in v9.

Everything here streams. A sample may be as large as the configured upload cap,
and holding one in memory to count its bytes would put the worker's footprint
under the control of whoever submits the file.
"""

from __future__ import annotations

import math
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from app.filetypes.base import FileType

#: Default read size. Large enough that syscall overhead is irrelevant, small
#: enough that a worker running several analyzers stays predictable.
DEFAULT_CHUNK_SIZE = 1 << 20

#: Default window for local entropy. 256 bytes is small enough to isolate a
#: packed region and large enough that the entropy estimate means something.
DEFAULT_WINDOW_SIZE = 256

#: A window at or above this entropy is treated as high-entropy for the ratio
#: reported below. It is a *description*, not a verdict: compressed resources in
#: an entirely ordinary installer sit here too.
HIGH_ENTROPY_THRESHOLD = 7.0

#: Printable ASCII, plus tab, newline and carriage return.
_PRINTABLE = frozenset(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}

#: How many entries of the byte histogram are kept. The full 256 would be mostly
#: zeroes and would bloat every stored report.
_HISTOGRAM_KEEP = 8


def read_chunks(path: Path, chunk_size: int = DEFAULT_CHUNK_SIZE) -> Iterator[bytes]:
    """Yield the file in pieces of at most ``chunk_size`` bytes.

    The single place this package reads sample bytes. One reader means the
    memory bound is stated once and holds everywhere, rather than being
    re-argued in each analyzer.
    """
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                return
            yield chunk


def shannon_entropy(counts: Sequence[int]) -> float:
    """Entropy in bits per byte, from a 256-entry frequency table.

    Zero for no bytes at all, rather than undefined. An empty file has nothing
    to be uncertain about, and raising here would turn an unremarkable input
    into an analyzer failure.
    """
    total = sum(counts)
    if total == 0:
        return 0.0

    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy


def _round(value: float) -> float:
    """Round to a fixed precision so two runs of one sample compare equal."""
    return round(value, 6)


class ByteProfileAnalyzer:
    """Size, entropy and byte composition of the whole file."""

    name = "byte_profile"

    #: Runs on everything, including ``unknown``. A file nothing recognises is
    #: precisely the file with no other evidence available.
    applies_to: frozenset[FileType] | None = None

    def __init__(self, chunk_size: int = DEFAULT_CHUNK_SIZE) -> None:
        self._chunk_size = chunk_size

    def analyze(self, path: Path) -> dict[str, Any]:
        """Count every byte once and describe the distribution.

        Raises whatever the filesystem raises. Turning an unreadable file into
        an empty result would record a successful analysis that found nothing,
        which reads identically to a genuinely featureless file.
        """
        counts = [0] * 256
        total = 0

        for chunk in read_chunks(path, self._chunk_size):
            total += len(chunk)
            for byte, count in _tally(chunk).items():
                counts[byte] += count

        printable = sum(counts[byte] for byte in _PRINTABLE)
        ranked = sorted(
            ((value, count) for value, count in enumerate(counts) if count),
            key=lambda item: (-item[1], item[0]),
        )

        return {
            "size_bytes": total,
            "shannon_entropy": _round(shannon_entropy(counts)),
            "distinct_bytes": sum(1 for count in counts if count),
            "printable_ratio": _round(printable / total) if total else 0.0,
            "null_ratio": _round(counts[0] / total) if total else 0.0,
            # Lists rather than tuples: this goes to JSON, and a tuple would
            # come back as a list anyway. Saying so here keeps a stored report
            # and a freshly computed one comparable.
            "most_common_bytes": [[value, count] for value, count in ranked[:_HISTOGRAM_KEEP]],
        }


class ChunkEntropyAnalyzer:
    """Entropy measured window by window, rather than over the whole file."""

    name = "chunk_entropy"
    applies_to: frozenset[FileType] | None = None

    def __init__(
        self,
        window_size: int = DEFAULT_WINDOW_SIZE,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        high_entropy_threshold: float = HIGH_ENTROPY_THRESHOLD,
    ) -> None:
        if window_size <= 0:
            raise ValueError("window_size must be positive.")
        self._window_size = window_size
        self._chunk_size = max(chunk_size, window_size)
        self._threshold = high_entropy_threshold

    def analyze(self, path: Path) -> dict[str, Any]:
        """Report the distribution of local entropy across the file.

        A trailing partial window is measured like any other. Dropping it would
        lose the overlay - appended data past the end of the declared image -
        which is one of the more interesting places to look.
        """
        entropies: list[float] = []

        for window in self._windows(path):
            counts = [0] * 256
            for byte, count in _tally(window).items():
                counts[byte] += count
            entropies.append(shannon_entropy(counts))

        if not entropies:
            return {
                "window_size": self._window_size,
                "window_count": 0,
                "max_entropy": 0.0,
                "min_entropy": 0.0,
                "mean_entropy": 0.0,
                "high_entropy_window_ratio": 0.0,
            }

        high = sum(1 for value in entropies if value >= self._threshold)
        return {
            "window_size": self._window_size,
            "window_count": len(entropies),
            "max_entropy": _round(max(entropies)),
            "min_entropy": _round(min(entropies)),
            "mean_entropy": _round(sum(entropies) / len(entropies)),
            "high_entropy_window_ratio": _round(high / len(entropies)),
        }

    def _windows(self, path: Path) -> Iterator[bytes]:
        """Split the stream into fixed-size windows across chunk boundaries.

        The window grid is a property of the file, not of how the reads landed,
        so a buffer carries the remainder between chunks.
        """
        buffer = bytearray()
        for chunk in read_chunks(path, self._chunk_size):
            buffer.extend(chunk)
            while len(buffer) >= self._window_size:
                yield bytes(buffer[: self._window_size])
                del buffer[: self._window_size]
        if buffer:
            yield bytes(buffer)


def _tally(chunk: bytes) -> dict[int, int]:
    """Byte frequencies within one chunk.

    ``bytes.count`` in a loop over 256 values is faster than a Python loop over
    the chunk, because the counting happens in C.
    """
    return {value: chunk.count(value) for value in set(chunk)}


#: Instantiated once, in a fixed order, so reports list their analyzers the same
#: way every time.
DEFAULT_UNIVERSAL_ANALYZERS = (ByteProfileAnalyzer(), ChunkEntropyAnalyzer())
