"""Analyzers that misbehave on purpose.

They live in their own module rather than beside the tests that use them
because the isolation harness starts child processes with the ``spawn`` method,
and a spawned child has to be able to import the analyzer it was handed. A class
defined inside a test function cannot be pickled and would fail for a reason
that has nothing to do with what is being tested.
"""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any

from app.filetypes.base import FileType
from app.triage.base import Findings


class WellBehavedAnalyzer:
    """Returns a fixed feature set, plus the process it ran in."""

    applies_to: frozenset[FileType] | None = None

    def __init__(self, name: str = "well_behaved", value: int = 1) -> None:
        self.name = name
        self._value = value

    def analyze(self, path: Path) -> dict[str, Any]:
        return {"value": self._value, "pid": os.getpid(), "size_bytes": path.stat().st_size}


class HangingAnalyzer:
    """Never returns. Stands in for a parser stuck on a crafted input."""

    applies_to: frozenset[FileType] | None = None

    def __init__(self, name: str = "hanging", seconds: float = 30.0) -> None:
        self.name = name
        self._seconds = seconds

    def analyze(self, path: Path) -> dict[str, Any]:
        time.sleep(self._seconds)
        return {"never": "reached"}


class CrashingAnalyzer:
    """Takes its whole process down, the way a native parser fault would."""

    applies_to: frozenset[FileType] | None = None

    def __init__(self, name: str = "crashing", exit_code: int = 3) -> None:
        self.name = name
        self._exit_code = exit_code

    def analyze(self, path: Path) -> dict[str, Any]:
        os._exit(self._exit_code)


class RaisingAnalyzer:
    """Fails the ordinary way, with an exception."""

    applies_to: frozenset[FileType] | None = None

    def __init__(self, name: str = "raising", message: str = "malformed header") -> None:
        self.name = name
        self._message = message

    def analyze(self, path: Path) -> dict[str, Any]:
        raise ValueError(self._message)


class GreedyAnalyzer:
    """Allocates without bound, the way a decompression bomb makes a parser do."""

    applies_to: frozenset[FileType] | None = None

    def __init__(self, name: str = "greedy", target_bytes: int = 1 << 30) -> None:
        self.name = name
        self._target_bytes = target_bytes

    def analyze(self, path: Path) -> dict[str, Any]:
        blocks = []
        allocated = 0
        while allocated < self._target_bytes:
            blocks.append(bytearray(1 << 20))
            allocated += 1 << 20
        return {"allocated": allocated}


class CappedAnalyzer:
    """Succeeds, but declares that a limit stopped it short."""

    applies_to: frozenset[FileType] | None = None

    def __init__(self, name: str = "capped") -> None:
        self.name = name

    def analyze(self, path: Path) -> Findings:
        return Findings({"count": 10}, caps_hit=("max_items",))


class PeOnlyAnalyzer:
    """Applies to one format only."""

    applies_to: frozenset[FileType] | None = frozenset({FileType.PE})

    def __init__(self, name: str = "pe_only") -> None:
        self.name = name

    def analyze(self, path: Path) -> dict[str, Any]:
        return {"pe": True}


class FilenameAnalyzer:
    """Reports the name of the file it was handed.

    Used to prove the working copy is named after the digest rather than after
    the attacker-controlled filename that was submitted.
    """

    applies_to: frozenset[FileType] | None = None

    def __init__(self, name: str = "filename") -> None:
        self.name = name

    def analyze(self, path: Path) -> dict[str, Any]:
        return {"filename": path.name}
