"""The detonation worker.

It claims a job, marks it running, detonates the sample, and - unlike the triage
worker - finishes the job with the run's outcome. It is the first caller of
``complete`` in the whole system, because it is the first thing that actually
runs a sample and so the first with one of the five outcomes to report.

Two kinds of failure are kept apart, because the right response to each differs:

* A run that timed out or crashed on launch is a fact about the *sample*. It is a
  real outcome, reported through ``complete``. In particular a run that observed
  nothing finishes the job as ``no_activity_observed`` - never as clean.
* The *worker* failing - a provider that cannot acquire a machine, a database
  that will not answer - is not a fact about the sample. The job goes back to the
  queue through ``fail`` and is retried until its attempts run out. Inventing an
  outcome for it would be the false certainty this project exists to avoid.

The run record and the job's completion are written in one transaction: the
record is added to the session and ``complete`` commits both, so a finished job
and the run that finished it can never disagree.

Heartbeating during a run is not needed yet: one claim runs one detonation, and
the lease is configured to exceed the run budget. When runs get long enough to
approach the lease, a heartbeat during the run is the obvious next addition.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.db.session import create_engine, create_sessionmaker
from app.detonation.base import SandboxProvider
from app.detonation.evasion import EvasionProbe
from app.detonation.fake import FakeProvider
from app.detonation.service import DetonationService
from app.domain.enums import RunOutcome
from app.domain.models import Job, RunRecord, Sample
from app.logging import configure_logging, get_logger
from app.queue.base import JobQueue, Lease, LeaseLostError
from app.queue.database import DatabaseJobQueue
from app.triage.profile import DetonationProfile, build_detonation_profile
from app.triage.store import latest_report
from worker.runner import default_worker_id

logger = get_logger(__name__)


@dataclass(frozen=True)
class _EmptyReport:
    """Stands in for a sample with no triage report so a profile can still be built.

    ``build_detonation_profile`` reads only ``features``; an empty mapping yields
    a format-only profile - direct execution, base timeout - which is the right
    default for a sample that was never triaged.
    """

    features: dict[str, Any] = field(default_factory=dict)


async def profile_for(session: AsyncSession, sample: Sample) -> DetonationProfile:
    """The detonation profile for a sample.

    From the sample's latest triage report when there is one, so packing stretches
    the timeout and a DLL's export is chosen; from a format-only default when the
    sample was never triaged.
    """
    report = await latest_report(session, sample.sha256)
    carrier = report if report is not None else _EmptyReport()
    return build_detonation_profile(carrier, sample.file_type)


class DetonationWorker:
    """Claim jobs, detonate their samples, and finish them with an outcome."""

    def __init__(
        self,
        queue: JobQueue,
        *,
        session: AsyncSession,
        detonation: DetonationService,
        probe: EvasionProbe | None = None,
        worker_id: str | None = None,
        lease_seconds: int = 300,
        poll_interval_seconds: float = 2.0,
    ) -> None:
        self.worker_id = worker_id or default_worker_id()
        self._queue = queue
        self._session = session
        self._detonation = detonation
        self._probe = probe
        self._lease_seconds = lease_seconds
        self._poll_interval_seconds = poll_interval_seconds

    async def process_one(self) -> Lease | None:
        """Claim a job, start it, detonate its sample, and finish it."""
        lease = await self._queue.claim(self.worker_id, self._lease_seconds)
        if lease is None:
            return None

        try:
            await self._queue.start(lease.job_id, self.worker_id)
        except Exception as exc:
            await self._queue.fail(lease.job_id, self.worker_id, f"worker error: {exc}")
            raise

        await self._detonate_job(lease.job_id)
        return lease

    async def _detonate_job(self, job_id: uuid.UUID) -> None:
        job = await self._session.get(Job, job_id)
        if job is None:  # pragma: no cover - claimed jobs exist by construction
            return

        try:
            profile = await profile_for(self._session, job.sample)
            record = await self._detonation.detonate(job, profile)
        except Exception as exc:
            # The worker failed, not the sample. Hand the job back rather than
            # invent an outcome for a run that did not really conclude.
            await self._session.rollback()
            await self._queue.fail(job_id, self.worker_id, f"detonation error: {exc}")
            logger.exception(
                "detonation failed; job returned to queue",
                extra={"job_id": str(job_id), "worker_id": self.worker_id},
            )
            return

        try:
            # Commits the run record and the job's completion together.
            await self._queue.complete(job_id, self.worker_id, record.outcome)
        except LeaseLostError:
            await self._session.rollback()
            logger.warning(
                "lease lost before completing; another worker now owns the job",
                extra={"job_id": str(job_id), "worker_id": self.worker_id},
            )
            return

        await self._maybe_probe(record, profile)

    async def _maybe_probe(self, record: RunRecord, profile: DetonationProfile) -> None:
        """Measure the silence, if the run was silent and probing is on.

        Best-effort and after the job is already finished: the campaign is
        evidence attached to the run, and a probe that fails leaves the silent run
        standing on its own rather than undoing a completed job. It never changes
        the run's outcome.
        """
        if self._probe is None or record.outcome is not RunOutcome.NO_ACTIVITY_OBSERVED:
            return
        try:
            campaign = await self._probe.probe(record, profile)
            if campaign is not None:
                await self._session.commit()
        except Exception:
            await self._session.rollback()
            logger.exception(
                "evasion probe failed; the silent run stands on its own",
                extra={"job_id": str(record.job_id), "worker_id": self.worker_id},
            )

    async def run_forever(self) -> None:
        """Poll until cancelled, the same shape as the triage worker."""
        logger.info("detonation worker started", extra={"worker_id": self.worker_id})
        try:
            while True:
                lease = await self.process_one()
                if lease is None:
                    await asyncio.sleep(self._poll_interval_seconds)
        except asyncio.CancelledError:
            logger.info("detonation worker stopped", extra={"worker_id": self.worker_id})
            raise


def build_provider(settings: Settings) -> SandboxProvider:
    """The provider this deployment detonates on.

    A fake for now: no real hypervisor implementation exists until v13, and the
    fake keeps the worker runnable and its behaviour deterministic. Swapping in a
    real provider is a change here and nowhere else.
    """
    _ = settings
    return FakeProvider()


async def main(settings: Settings | None = None) -> None:
    """Run one detonation worker against the configured database until interrupted."""
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    engine = create_engine(settings)
    sessionmaker = create_sessionmaker(engine)
    try:
        async with sessionmaker() as session:
            provider = build_provider(settings)
            detonation = DetonationService(
                session=session,
                provider=provider,
                base_timeout_seconds=settings.detonation_timeout_seconds,
            )
            probe = (
                EvasionProbe(
                    session=session,
                    provider=provider,
                    base_timeout_seconds=settings.detonation_timeout_seconds,
                )
                if settings.evasion_probe_enabled
                else None
            )
            worker = DetonationWorker(
                DatabaseJobQueue(session),
                session=session,
                detonation=detonation,
                probe=probe,
                lease_seconds=settings.job_lease_seconds,
                poll_interval_seconds=settings.worker_poll_seconds,
            )
            await worker.run_forever()
    finally:
        await engine.dispose()
