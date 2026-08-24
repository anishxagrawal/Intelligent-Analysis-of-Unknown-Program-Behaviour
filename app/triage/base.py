"""What a triage result is.

Three vocabularies, kept apart for the same reason ``JobStatus`` and
``RunOutcome`` are kept apart: they answer different questions and collapsing
them makes both unanswerable.

``AnalyzerStatus`` describes *one analyzer*: did it run, decline, or break.
``TriageStatus`` describes *the report*: is everything here, or is some of it
missing. And the features themselves describe *the sample*, and nothing else -
no judgement, no score, no verdict.

The invariants enforced here all point the same way. A failure must say why. A
truncated result must say it was truncated. A report containing a failure may
not call itself complete. Each of these is a way a system can quietly present
partial evidence as whole evidence, which is the failure mode this whole project
exists to argue against.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from app.filetypes.base import FileType

#: Version of the analysis this package performs. Bump it when the *meaning* of
#: any recorded feature changes, not merely when code moves: reports are keyed
#: by it, so bumping it is what makes "re-triage everything older than this" a
#: query rather than an archaeology project.
#:
#: History: "1" was v6 through v8. "2" adds the v9 packing analyzers, so a
#: sample analysed under "1" is re-analysed rather than reused with its packing
#: signals silently absent - the corpus-rot failure the key exists to prevent.
ANALYZER_VERSION = "2"

#: An empty mapping that cannot be mutated by a caller who receives it.
_NO_FEATURES: Mapping[str, Any] = MappingProxyType({})


class AnalyzerStatus(StrEnum):
    """What happened to one analyzer on one sample."""

    #: It ran and produced features. It may still have hit a cap; see
    #: :attr:`AnalyzerResult.caps_hit`.
    OK = "ok"

    #: It ran and broke: a parse error, a crash, a timeout, a memory cap.
    #: Deliberate malformation is common in this domain, so a failure is itself
    #: evidence and is stored rather than swallowed.
    FAILED = "failed"

    #: It declined, correctly. A PE analyzer handed an ELF file has not failed.
    SKIPPED = "skipped"


class TriageStatus(StrEnum):
    """How much of the intended analysis is present in a report."""

    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


@dataclass(frozen=True, slots=True)
class AnalyzerResult:
    """The outcome of running one analyzer against one sample.

    Constructed through :meth:`ok`, :meth:`failed` and :meth:`skipped` rather
    than directly, so the three shapes stay distinguishable at the call site.
    """

    name: str
    status: AnalyzerStatus
    features: Mapping[str, Any] = field(default_factory=lambda: _NO_FEATURES)
    reason: str | None = None

    #: Which configured limits this analyzer ran into, by short name. A result
    #: that hit a cap is real but incomplete, and saying so is the difference
    #: between "there were three strings" and "we stopped counting at three".
    caps_hit: tuple[str, ...] = ()

    duration_ms: int = 0

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("An analyzer result must carry the name of its analyzer.")
        if self.status is not AnalyzerStatus.OK and not self.reason:
            raise ValueError(
                f"An analyzer result with status {self.status.value} must carry a reason."
            )

    @property
    def truncated(self) -> bool:
        """Whether any limit stopped this analyzer short of the full answer."""
        return bool(self.caps_hit)

    @classmethod
    def ok(
        cls,
        name: str,
        features: Mapping[str, Any],
        *,
        caps_hit: Iterable[str] = (),
        duration_ms: int = 0,
    ) -> AnalyzerResult:
        """A successful run."""
        return cls(
            name=name,
            status=AnalyzerStatus.OK,
            features=dict(features),
            caps_hit=tuple(caps_hit),
            duration_ms=duration_ms,
        )

    @classmethod
    def failed(cls, name: str, reason: str, *, duration_ms: int = 0) -> AnalyzerResult:
        """A run that broke. ``reason`` is required and is stored verbatim."""
        return cls(
            name=name,
            status=AnalyzerStatus.FAILED,
            reason=reason,
            duration_ms=duration_ms,
        )

    @classmethod
    def skipped(cls, name: str, reason: str) -> AnalyzerResult:
        """A run that did not apply to this sample."""
        return cls(name=name, status=AnalyzerStatus.SKIPPED, reason=reason)


@dataclass(frozen=True, slots=True)
class Findings:
    """Features plus the limits that stopped an analyzer short of the whole answer.

    Analyzers that cannot be truncated return a plain mapping; only the ones
    with caps to declare return this. Forcing every analyzer to wrap its result
    for the benefit of the few that need it would be noise in every module.
    """

    features: Mapping[str, Any]
    caps_hit: tuple[str, ...] = ()


@runtime_checkable
class Analyzer(Protocol):
    """One static analysis, extracted from the universal analyzers in phase 6.2.

    Deliberately synchronous and deliberately file-based. Analyzers are CPU work
    over bytes on disk, and they are run in a child process (see
    :mod:`app.triage.isolation`), where an event loop would be an obstacle
    rather than a help.
    """

    #: Stable identifier. It names this analyzer's features inside every stored
    #: report, so changing it invalidates history and is a schema change.
    name: str

    #: Which container formats this analyzer applies to; ``None`` means all of
    #: them. ``None`` rather than "every member of FileType" so an analyzer
    #: written today keeps applying to a format added tomorrow.
    applies_to: frozenset[FileType] | None

    def analyze(self, path: Path) -> Mapping[str, Any] | Findings:
        """Examine the file and return what was found.

        Raise on failure. Returning empty features instead would record a
        successful analysis that found nothing, which reads exactly like a
        genuinely featureless sample.
        """
        ...


@dataclass(frozen=True, slots=True)
class TriageReport:
    """Everything static analysis found out about one sample.

    Keyed by content and analyzer version, never by job. The analysis is a
    property of the bytes, so resubmitting the same file reuses this rather than
    recomputing it - the same argument that made storage content-addressed in
    v2.
    """

    sha256: str
    analyzer_version: str
    status: TriageStatus
    results: tuple[AnalyzerResult, ...]
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    @classmethod
    def from_results(
        cls,
        *,
        sha256: str,
        analyzer_version: str,
        results: Sequence[AnalyzerResult],
        status_results: Sequence[AnalyzerResult] | None = None,
        created_at: datetime | None = None,
    ) -> TriageReport:
        """Assemble a report and derive its status from the results.

        Derived rather than passed in: a status a caller can set is a status a
        caller can set wrongly.

        ``status_results`` narrows what the status is derived *from* while
        ``results`` still records everything. It exists for one case: reputation
        is a lookup by hash, not analysis of the sample's content, so a report
        whose every content analyzer failed is still ``failed`` even though the
        reputation lookup succeeded. Reputation is recorded, but it does not
        rescue a report that learned nothing from the sample itself. When it is
        omitted the status is derived from ``results``, as before.
        """
        return cls(
            sha256=sha256,
            analyzer_version=analyzer_version,
            status=_derive_status(status_results if status_results is not None else results),
            results=tuple(results),
            created_at=created_at or datetime.now(UTC),
        )

    @property
    def features(self) -> dict[str, dict[str, Any]]:
        """Features namespaced by analyzer name.

        Namespaced rather than merged flat, because two analyzers may reasonably
        both report ``count`` and a flat merge would let one silently overwrite
        the other. A failed analyzer appears with an empty mapping, so "ran and
        found nothing" stays distinguishable from "never ran".
        """
        return {result.name: dict(result.features) for result in self.results}

    @property
    def failed_analyzers(self) -> tuple[str, ...]:
        """The names of the analyzers that broke, in the order they were run."""
        return tuple(
            result.name for result in self.results if result.status is AnalyzerStatus.FAILED
        )

    @property
    def caps_hit(self) -> tuple[str, ...]:
        """Every limit reached, qualified by analyzer and sorted for stability."""
        return tuple(
            sorted(f"{result.name}:{cap}" for result in self.results for cap in result.caps_hit)
        )


def _derive_status(results: Sequence[AnalyzerResult]) -> TriageStatus:
    """Report status from analyzer statuses.

    Nothing at all is a failure rather than a success: an empty report says
    "analysis produced no information", and calling that complete would be the
    first dishonest record in the system.
    """
    if not results:
        return TriageStatus.FAILED

    statuses = [result.status for result in results]
    if AnalyzerStatus.OK not in statuses:
        return TriageStatus.FAILED
    if AnalyzerStatus.FAILED in statuses:
        return TriageStatus.PARTIAL
    return TriageStatus.COMPLETE
