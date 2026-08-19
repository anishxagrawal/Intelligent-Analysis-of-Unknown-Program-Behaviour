"""Which analyzers apply to a sample, and what happens when one of them breaks.

Selection is by container format, and the default is to apply. An analyzer that
declares no formats runs on everything including ``unknown``, which is the case
static triage exists for: a file no parser will touch still has bytes, and those
bytes are the only evidence there is.

An inapplicable analyzer is *recorded as skipped*, not quietly left out. A
missing entry cannot be told apart from an analyzer that was never configured,
and that ambiguity lands on whoever reads the report months later.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from app.filetypes.base import FileType
from app.logging import get_logger
from app.triage.base import Analyzer, AnalyzerResult, Findings

logger = get_logger(__name__)


class AnalyzerRegistry:
    """An ordered set of analyzers, filtered by container format."""

    def __init__(self, analyzers: Iterable[Analyzer]) -> None:
        self._analyzers: tuple[Analyzer, ...] = tuple(analyzers)

        names = [analyzer.name for analyzer in self._analyzers]
        duplicates = {name for name in names if names.count(name) > 1}
        if duplicates:
            # Names key the features in a stored report, so a duplicate would
            # silently overwrite rather than fail.
            raise ValueError(f"Registry contains duplicate analyzer names: {sorted(duplicates)}.")

    @property
    def analyzers(self) -> tuple[Analyzer, ...]:
        """Every registered analyzer, in registration order."""
        return self._analyzers

    def applicable(self, file_type: FileType) -> tuple[str, ...]:
        """Names of the analyzers that will actually run for ``file_type``."""
        return tuple(
            analyzer.name for analyzer in self._analyzers if applies(analyzer, file_type)
        )


def applies(analyzer: Analyzer, file_type: FileType) -> bool:
    """Whether ``analyzer`` claims this container format.

    Public because the isolation harness makes the same decision before it
    starts a process, and two copies of this rule would eventually disagree.
    """
    return analyzer.applies_to is None or file_type in analyzer.applies_to


def run_analyzers(
    registry: AnalyzerRegistry,
    path: Path,
    file_type: FileType,
) -> list[AnalyzerResult]:
    """Run every registered analyzer against one file, in order.

    Failure is contained per analyzer. One malformed section header costs the
    analyzer that tried to read it and nothing else, because the alternative -
    abandoning the report - throws away the evidence that was gathered
    correctly and hides which part broke.

    ``BaseException`` is deliberately not caught. A ``KeyboardInterrupt`` during
    shutdown is not a finding about the sample, and recording it as one would
    put an operational event into the evidence.
    """
    results: list[AnalyzerResult] = []

    for analyzer in registry.analyzers:
        if not applies(analyzer, file_type):
            results.append(
                AnalyzerResult.skipped(
                    analyzer.name,
                    f"does not apply to file type {file_type.value}",
                )
            )
            continue

        started = time.perf_counter()
        try:
            output = analyzer.analyze(path)
        except Exception as exc:
            elapsed = _elapsed_ms(started)
            logger.warning(
                "analyzer failed",
                extra={
                    "analyzer": analyzer.name,
                    "file_type": file_type.value,
                    "error": type(exc).__name__,
                },
            )
            results.append(
                AnalyzerResult.failed(
                    analyzer.name,
                    f"{type(exc).__name__}: {exc}",
                    duration_ms=elapsed,
                )
            )
            continue

        features, caps_hit = _unpack(output)
        results.append(
            AnalyzerResult.ok(
                analyzer.name,
                features,
                caps_hit=caps_hit,
                duration_ms=_elapsed_ms(started),
            )
        )

    return results


def _unpack(output: Mapping[str, Any] | Findings) -> tuple[Mapping[str, Any], tuple[str, ...]]:
    if isinstance(output, Findings):
        return output.features, output.caps_hit
    return output, ()


def _elapsed_ms(started: float) -> int:
    return int((time.perf_counter() - started) * 1000)
