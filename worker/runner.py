"""The worker.

It claims a job, marks it running, and runs static triage against the sample.
Then it stops. ``running`` is still the handoff point: the job has been picked
up, it has been described, and it is waiting for the Stage 3 detonation
orchestrator that does not exist yet.

There is one thing this worker very deliberately does *not* do: call
``complete``. Completing requires a :class:`~app.domain.enums.RunOutcome`, and
every one of the five is a statement about a run that has not taken place.
Recording ``completed`` - or, worse, ``no_activity_observed`` - would be
fabricating evidence, and it would do it in exactly the place the whole project
is arguing against. Static triage examines bytes; it executes nothing, so none
of the five outcomes is true of it.

**Triage failing is not the job failing.** Analyzer failures are recorded inside
the report, and even a total collapse of the triage subsystem leaves the job
untouched. A sample that no parser can read is still a sample worth detonating
later, and a parser bug must not become an outage.

What happens to a job left in ``running``, then? Its lease expires, the reaper
returns it to the queue, and after the configured number of attempts it is
cancelled with the reason recorded. That is the correct outcome for work that
was accepted and never done, and it falls out of the design rather than needing
a special case.
"""

from __future__ import annotations

import asyncio
import os
import socket
import uuid

from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.db.session import create_engine, create_sessionmaker
from app.domain.models import Job
from app.logging import configure_logging, get_logger
from app.queue.base import JobQueue, Lease
from app.queue.database import DatabaseJobQueue
from app.storage.factory import build_storage
from app.triage.service import TriageService, build_triage_service

logger = get_logger(__name__)


def default_worker_id() -> str:
    """A worker identifier that says where it came from.

    Host and process id, so a stuck lease in the database points at a machine
    and a process rather than at an opaque token.
    """
    return f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex[:8]}"


class TriageWorker:
    """Claim jobs, describe their samples, and hand them to a Stage 3 that does not exist yet."""

    def __init__(
        self,
        queue: JobQueue,
        *,
        session: AsyncSession | None = None,
        triage: TriageService | None = None,
        worker_id: str | None = None,
        lease_seconds: int = 300,
        poll_interval_seconds: float = 2.0,
    ) -> None:
        self.worker_id = worker_id or default_worker_id()
        self._queue = queue
        self._session = session
        self._triage = triage
        self._lease_seconds = lease_seconds
        self._poll_interval_seconds = poll_interval_seconds

    async def process_one(self) -> Lease | None:
        """Claim a job, mark it running, and triage its sample.

        On any failure between the claim and ``running`` the job is handed
        straight back with :meth:`~app.queue.base.JobQueue.fail` rather than
        left to time out. Waiting for a lease to expire when the worker already
        knows it failed wastes the whole lease period for nothing.

        Failures *after* that point are treated differently, because they are
        differently caused: a job that has started is the property of this
        worker until its lease lapses, and triage is not part of the contract
        the job's state describes.
        """
        lease = await self._queue.claim(self.worker_id, self._lease_seconds)
        if lease is None:
            return None

        try:
            await self._queue.start(lease.job_id, self.worker_id)
        except Exception as exc:
            await self._queue.fail(lease.job_id, self.worker_id, f"worker error: {exc}")
            raise

        await self._triage_job(lease.job_id)

        logger.info(
            "job handed off for analysis",
            extra={
                "job_id": str(lease.job_id),
                "worker_id": self.worker_id,
                "attempt": lease.attempt,
            },
        )
        return lease

    async def _triage_job(self, job_id: uuid.UUID) -> None:
        """Run static triage for one job, or record that it could not be run.

        Every exception is contained here. The job's state says where the work
        has got to, and triage failing does not move it: nothing about the
        request has changed, and marking it failed would discard a sample over
        a defect in a parser.
        """
        if self._triage is None or self._session is None:
            return

        try:
            job = await self._session.get(Job, job_id)
            if job is None:  # pragma: no cover - claimed jobs exist by construction
                return
            await self._triage.triage(job.sample)
            await self._session.commit()
        except Exception:
            await self._session.rollback()
            logger.exception(
                "static triage failed; job left running",
                extra={"job_id": str(job_id), "worker_id": self.worker_id},
            )

    async def run_forever(self) -> None:
        """Poll until cancelled.

        Polling rather than listening. ``LISTEN``/``NOTIFY`` would cut latency,
        but it is an optimisation with no measurement behind it yet, and it adds
        a second path by which a job can be noticed - and therefore a second
        path that can be wrong.
        """
        logger.info("worker started", extra={"worker_id": self.worker_id})
        try:
            while True:
                lease = await self.process_one()
                if lease is None:
                    await asyncio.sleep(self._poll_interval_seconds)
        except asyncio.CancelledError:
            logger.info("worker stopped", extra={"worker_id": self.worker_id})
            raise


async def main(settings: Settings | None = None) -> None:
    """Run one worker against the configured database until interrupted."""
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    engine = create_engine(settings)
    sessionmaker = create_sessionmaker(engine)
    storage = build_storage(settings)
    try:
        async with sessionmaker() as session:
            triage = (
                build_triage_service(session=session, storage=storage, settings=settings)
                if settings.triage_enabled
                else None
            )
            worker = TriageWorker(
                DatabaseJobQueue(session),
                session=session,
                triage=triage,
                lease_seconds=settings.job_lease_seconds,
                poll_interval_seconds=settings.worker_poll_seconds,
            )
            await worker.run_forever()
    finally:
        await engine.dispose()
