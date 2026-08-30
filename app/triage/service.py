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
from app.filetypes.base import FileType
from app.logging import get_logger
from app.storage.base import SampleStorage, StorageError
from app.triage.analyzers.archive import ArchiveAnalyzer
from app.triage.analyzers.elf import ElfStructureAnalyzer
from app.triage.analyzers.indicators import IndicatorsAnalyzer
from app.triage.analyzers.macho import MachOStructureAnalyzer
from app.triage.analyzers.ole import OleStructureAnalyzer
from app.triage.analyzers.ooxml import OoxmlDocumentAnalyzer
from app.triage.analyzers.packing import PackingSignalsAnalyzer
from app.triage.analyzers.pe import (
    PeResourcesAnalyzer,
    PeStructureAnalyzer,
    PeSymbolsAnalyzer,
)
from app.triage.analyzers.reputation import ReputationAnalyzer
from app.triage.analyzers.rules import RuleMatchAnalyzer
from app.triage.analyzers.signing import CodeSigningAnalyzer
from app.triage.analyzers.strings import StringsAnalyzer
from app.triage.analyzers.universal import DEFAULT_UNIVERSAL_ANALYZERS
from app.triage.base import ANALYZER_VERSION, AnalyzerResult, TriageReport
from app.triage.isolation import IsolationLimits, run_analyzers_isolated
from app.triage.registry import AnalyzerRegistry
from app.triage.reputation.allowlist import Allowlist
from app.triage.reputation.base import ReputationSource
from app.triage.reputation.local import AllowlistSource
from app.triage.rules.engine import RulePack, load_pack
from app.triage.store import latest_report, save_report

from sqlalchemy.ext.asyncio import AsyncSession  # isort: skip

logger = get_logger(__name__)

#: The name under which a failure to obtain the bytes is recorded. It is not an
#: analyzer, but it is recorded like one so a report always says why it is
#: empty rather than simply being empty.
RETRIEVAL = "retrieval"


def default_registry(
    file_type: FileType | None = None,
    *,
    pack: RulePack | None = None,
    sources: Sequence[ReputationSource] | None = None,
) -> AnalyzerRegistry:
    """The analyzers this version runs.

    One place, so the API can answer "what would run against this file type"
    with the same list the worker would actually run.

    Universal analyzers come first, deliberately. They cannot be misled by a
    malformed structure, so a file whose format analyzer dies still has a
    description - which is the case static triage exists for. Text extraction is
    universal for the same reason: a file no parser will touch still has
    readable content, and that content is then the only evidence there is.

    ``file_type`` is passed in because the rule engine scopes rules by format
    and the analyzer protocol carries only a path. Without it, a rule written
    for Office documents would either fire on everything or on nothing.
    """
    return AnalyzerRegistry(
        [
            *DEFAULT_UNIVERSAL_ANALYZERS,
            StringsAnalyzer(),
            IndicatorsAnalyzer(),
            RuleMatchAnalyzer(pack=pack, file_type=file_type),
            ReputationAnalyzer(sources=sources),
            PeStructureAnalyzer(),
            PeSymbolsAnalyzer(),
            PeResourcesAnalyzer(),
            PackingSignalsAnalyzer(),
            CodeSigningAnalyzer(),
            ElfStructureAnalyzer(),
            MachOStructureAnalyzer(),
            ArchiveAnalyzer(),
            OleStructureAnalyzer(),
            OoxmlDocumentAnalyzer(),
        ]
    )


class TriageService:
    """Static triage for one sample at a time."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        storage: SampleStorage,
        workspace: Path,
        registry: AnalyzerRegistry | None = None,
        pack: RulePack | None = None,
        sources: Sequence[ReputationSource] | None = None,
        limits: IsolationLimits | None = None,
        analyzer_version: str = ANALYZER_VERSION,
    ) -> None:
        self._session = session
        self._storage = storage
        self._workspace = workspace
        # None means "build one per sample": the rule analyzer is configured
        # with the sample's file type, so the set is not fixed until there is a
        # sample to run it against.
        self._registry = registry
        self._pack = pack
        self._sources = sources
        self._limits = limits or IsolationLimits()
        self._analyzer_version = analyzer_version

    @property
    def registry(self) -> AnalyzerRegistry:
        """The analyzers this service runs, for a file of unknown type."""
        return self._registry or self.registry_for(FileType.UNKNOWN)

    def registry_for(self, file_type: FileType) -> AnalyzerRegistry:
        """The analyzers this service would run against ``file_type``."""
        if self._registry is not None:
            return self._registry
        return default_registry(file_type, pack=self._pack, sources=self._sources)

    @property
    def analyzer_version(self) -> str:
        return self._analyzer_version

    async def triage(self, sample: Sample, *, force: bool = False) -> StaticReport:
        """Return the report for ``sample``, analysing it if there is not one yet.

        The caller commits. Triage runs inside the worker's transaction so the
        report lands with the job state it belongs to, rather than separately
        from it.

        ``force`` re-runs the analyzers even when a report already exists at the
        current analyzer version, and inserts the new report beside the old one
        rather than replacing it. It is how a caller asks "run this again under
        today's build" - re-triage - without the reuse path quietly handing back
        the report it wants to supersede. The earlier report survives, because
        the store only ever inserts.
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
        results = await self._analyse(sample)
        report = TriageReport.from_results(
            sha256=sample.sha256,
            analyzer_version=self._analyzer_version,
            results=results,
        )

        row = await save_report(
            self._session,
            report,
            duration_ms=int((time.perf_counter() - started) * 1000),
        )
        logger.info(
            "triage complete",
            extra={
                "sha256": sample.sha256,
                "status": report.status.value,
                "failed_analyzers": list(report.failed_analyzers),
            },
        )
        return row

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
                self.registry_for(sample.file_type),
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
    allowlist = (
        Allowlist.load(settings.triage_allowlist)
        if settings.triage_allowlist is not None
        else Allowlist.empty()
    )
    pack = load_pack(settings.triage_rule_pack) if settings.triage_rule_pack else None

    return TriageService(
        session=session,
        storage=storage,
        workspace=settings.triage_workspace,
        pack=pack,
        # Only the local allowlist. A source that discloses the sample is added
        # by an operator who decided to, never by a default - which is why
        # ``reputation_allow_network`` gates nothing here: there is nothing to
        # gate until somebody configures a source.
        sources=[AllowlistSource(allowlist)],
        limits=IsolationLimits(
            timeout_seconds=settings.triage_timeout_seconds,
            memory_bytes=settings.triage_memory_bytes,
        ),
    )
