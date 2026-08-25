"""Turning a stored sample into a stored report.

The service is the only place that knows the whole sequence: look for an
existing report, fetch and decrypt the bytes, run the analyzers where their
failures cannot escape, store what they said, and remove the working copy.

Three rules govern it, and all three are about staying inside Stage 2's
boundary.

**Analysis is cached by content and analyzer version.** The same bytes are
analysed once; a new analyzer version analyses them again. Anything else either
repeats work needlessly or leaves a fixed analyzer unable to reach the corpus.

**Triage failure is not job failure.** Every failure mode ends as a stored
report with a recorded reason. A sample nothing can parse is still a sample
worth detonating, and a parser bug must not become an outage.

**Triage never finishes a job and never records a run outcome.** All five
outcomes describe an execution. Nothing here executes anything.
"""

from __future__ import annotations

import asyncio
import shutil
import time
from collections.abc import Sequence
from pathlib import Path

from app.config import Settings
from app.domain.models import Sample, StaticReport
from app.logging import get_logger
from app.storage.base import SampleStorage, StorageError
from app.triage.analyzers.archive import ArchiveAnalyzer
from app.triage.analyzers.authenticode import AuthenticodeAnalyzer
from app.triage.analyzers.elf import ElfStructureAnalyzer
from app.triage.analyzers.indicators import IndicatorsAnalyzer
from app.triage.analyzers.macho import MachOStructureAnalyzer
from app.triage.analyzers.ole import OleStructureAnalyzer
from app.triage.analyzers.ooxml import OoxmlDocumentAnalyzer
from app.triage.analyzers.pe import (
    PeResourcesAnalyzer,
    PeStructureAnalyzer,
    PeSymbolsAnalyzer,
)
from app.triage.analyzers.rules import RuleMatchAnalyzer
from app.triage.analyzers.strings import StringsAnalyzer
from app.triage.analyzers.universal import DEFAULT_UNIVERSAL_ANALYZERS
from app.triage.artifacts import compute_artifacts
from app.triage.base import ANALYZER_VERSION, AnalyzerResult, TriageReport
from app.triage.isolation import IsolationLimits, run_analyzers_isolated
from app.triage.packing import (
    ElfPackingAnalyzer,
    MachOPackingAnalyzer,
    PePackingAnalyzer,
)
from app.triage.registry import AnalyzerRegistry
from app.triage.reputation import ReputationSource, default_sources
from app.triage.reputation import evaluate as evaluate_reputation
from app.triage.store import latest_report, save_report

from sqlalchemy.ext.asyncio import AsyncSession  # isort: skip

logger = get_logger(__name__)

#: The name under which a failure to obtain the bytes is recorded. It is not an
#: analyzer, but it is recorded like one so a report always says why it is
#: empty rather than simply being empty.
RETRIEVAL = "retrieval"

#: The name under which reputation facts are recorded. Not an isolated analyzer:
#: reputation is a lookup by hash, not parsing of hostile bytes, so it runs in the
#: service - which knows the real digest - rather than in the child process, and a
#: network source is never handed to the sandbox at all.
REPUTATION = "reputation"


def default_registry() -> AnalyzerRegistry:
    """The analyzers this version runs.

    One place, so the API can answer "what would run against this file type"
    with the same list the worker would actually run.

    Universal analyzers come first, deliberately. They cannot be misled by a
    malformed structure, so a file whose format analyzer dies still has a
    description - which is the case static triage exists for. Text extraction
    is universal for the same reason: a file no parser will touch still has
    readable content, and that content is then the only evidence there is.
    """
    return AnalyzerRegistry(
        [
            *DEFAULT_UNIVERSAL_ANALYZERS,
            StringsAnalyzer(),
            IndicatorsAnalyzer(),
            # Universal: rules match bytes, so an unknown file gets scanned too.
            RuleMatchAnalyzer(),
            PeStructureAnalyzer(),
            PeSymbolsAnalyzer(),
            PeResourcesAnalyzer(),
            ElfStructureAnalyzer(),
            MachOStructureAnalyzer(),
            ArchiveAnalyzer(),
            OleStructureAnalyzer(),
            OoxmlDocumentAnalyzer(),
            # Packing analyzers come after the structure analyzers they read
            # from: they interpret sections, entry point and imports together,
            # which v7 recorded and deliberately left uninterpreted until now.
            PePackingAnalyzer(),
            ElfPackingAnalyzer(),
            MachOPackingAnalyzer(),
            # Reads the signature as facts, never as trust: "signed" is not "safe".
            AuthenticodeAnalyzer(),
        ]
    )


def _attach_artifacts(row: StaticReport, sample: Sample) -> None:
    """Derive the v10 artifacts from a report and store them on the row.

    Derived from the assembled report because they read across the whole of it -
    the feature vector projects every analyzer's output, the signal reads the
    vector, the profile reads both the vector and the file type. Stored beside the
    features so they are frozen with the report; a reader can still recompute them
    for an older report that predates these columns.
    """
    artifacts = compute_artifacts(
        sha256=row.sample_sha256,
        analyzer_version=row.analyzer_version,
        file_type=sample.file_type,
        features=row.features,
    )
    row.feature_vector = artifacts.feature_vector
    row.triage_signal = artifacts.triage_signal
    row.detonation_profile = artifacts.detonation_profile
    row.triage_priority = artifacts.triage_priority


class TriageService:
    """Static triage for one sample at a time."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        storage: SampleStorage,
        workspace: Path,
        registry: AnalyzerRegistry | None = None,
        limits: IsolationLimits | None = None,
        analyzer_version: str = ANALYZER_VERSION,
        reputation_sources: Sequence[ReputationSource] | None = None,
        allow_network: bool = False,
    ) -> None:
        self._session = session
        self._storage = storage
        self._workspace = workspace
        self._registry = registry or default_registry()
        self._limits = limits or IsolationLimits()
        self._analyzer_version = analyzer_version
        self._reputation_sources = (
            tuple(reputation_sources) if reputation_sources is not None else default_sources()
        )
        self._allow_network = allow_network

    @property
    def registry(self) -> AnalyzerRegistry:
        return self._registry

    @property
    def analyzer_version(self) -> str:
        return self._analyzer_version

    async def triage(self, sample: Sample, *, force: bool = False) -> StaticReport:
        """Return the report for ``sample``, analysing it if there is not one yet.

        The caller commits. Triage runs inside the worker's transaction so the
        report lands with the job state it belongs to, rather than separately
        from it.

        ``force`` re-runs the analysis even when a report already exists, inserting
        a new report and leaving the earlier one in place. It is what the re-triage
        endpoint calls: an operator asking "run this again under the current rules"
        must not be handed the cached answer they are trying to replace.
        """
        if not force:
            existing = await latest_report(
                self._session, sample.sha256, analyzer_version=self._analyzer_version
            )
            if existing is not None:
                logger.info(
                    "reusing stored triage report",
                    extra={"sha256": sample.sha256, "analyzer_version": self._analyzer_version},
                )
                return existing

        started = time.perf_counter()
        analyzer_results = await self._analyse(sample)
        # Reputation is a lookup by hash, so it runs here rather than in the
        # sandbox and is recorded whatever the analyzers found - even a sample
        # whose bytes could not be read still has a hash worth asking about. It
        # does not bear on the report status, though: a report whose content
        # analysis learned nothing is still failed, and a reputation lookup that
        # succeeded does not rescue it.
        results = [*analyzer_results, self._reputation(sample)]
        report = TriageReport.from_results(
            sha256=sample.sha256,
            analyzer_version=self._analyzer_version,
            results=results,
            status_results=analyzer_results,
        )

        row = await save_report(
            self._session,
            report,
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
        _attach_artifacts(row, sample)
        logger.info(
            "triage complete",
            extra={
                "sha256": sample.sha256,
                "status": report.status.value,
                "failed_analyzers": list(report.failed_analyzers),
            },
        )
        return row

    def _reputation(self, sample: Sample) -> AnalyzerResult:
        """Consult the reputation sources for this sample's hash.

        Offline sources always run; a network source runs only when this service
        was built to allow it. The result is recorded like an analyzer's so a
        report carries reputation beside everything else it knows, and a network
        source that was skipped is named in the result rather than absent from it.
        """
        started = time.perf_counter()
        features = evaluate_reputation(
            self._reputation_sources, sample.sha256, allow_network=self._allow_network
        )
        return AnalyzerResult.ok(
            REPUTATION,
            features,
            duration_ms=int((time.perf_counter() - started) * 1000),
        )

    async def _analyse(self, sample: Sample) -> list[AnalyzerResult]:
        """Materialise the bytes, run the analyzers, and clean up afterwards."""
        directory = self._workspace / sample.sha256[:2] / sample.sha256
        try:
            path = await self._materialise(sample, directory)
        except (StorageError, OSError) as exc:
            # Recorded as a result rather than raised. The report then says why
            # it is empty, which is the difference between "we could not read
            # the sample" and "the sample had nothing in it".
            logger.warning(
                "could not materialise sample for triage",
                extra={"sha256": sample.sha256, "error": type(exc).__name__},
            )
            return [
                AnalyzerResult.failed(
                    RETRIEVAL,
                    f"could not read the sample from storage: {type(exc).__name__}: {exc}",
                )
            ]

        try:
            # Analyzers are blocking CPU work that starts child processes, so
            # they run off the event loop. Blocking it here would stall the
            # worker's heartbeat, and a worker that cannot heartbeat loses its
            # lease while it is still working.
            return await asyncio.to_thread(
                run_analyzers_isolated,
                self._registry,
                path,
                sample.file_type,
                self._limits,
            )
        finally:
            shutil.rmtree(directory, ignore_errors=True)

    async def _materialise(self, sample: Sample, directory: Path) -> Path:
        """Write the decrypted bytes to a working copy named after the digest.

        Never named after ``original_filename``. That string is attacker-
        controlled, and v1 already decided it does not touch the filesystem;
        the same reasoning applies to a file an analyzer is about to open.

        The bytes are held in memory in between, because ``SampleStorage.get``
        returns bytes - the streaming-read limitation recorded at the end of
        ACCEPTANCE.md. It bounds this path at the upload cap, and the storage
        protocol is where it has to be fixed.
        """
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{sample.sha256}.bin"
        payload = await self._storage.get(sample.sha256)
        path.write_bytes(payload)
        return path


def build_triage_service(
    *,
    session: AsyncSession,
    storage: SampleStorage,
    settings: Settings,
) -> TriageService:
    """Assemble the service described by ``settings``.

    One place that turns configuration into a service, as ``build_storage``
    does for the storage backend.
    """
    return TriageService(
        session=session,
        storage=storage,
        workspace=settings.triage_workspace,
        registry=default_registry(),
        limits=IsolationLimits(
            timeout_seconds=settings.triage_timeout_seconds,
            memory_bytes=settings.triage_memory_bytes,
        ),
        allow_network=settings.triage_reputation_network_enabled,
    )
