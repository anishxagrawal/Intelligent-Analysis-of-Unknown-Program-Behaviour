"""Running one sample, once, and recording what happened.

Two pieces, kept apart so each is testable in isolation:

``run_detonation`` is the lifecycle - acquire a clean machine, apply the profile,
run, and **destroy the machine whatever happens**. It touches no database, so the
one property that matters most here - that no run can ever contaminate the next -
is proved directly, including when a step raises.

``DetonationService`` wraps that: it derives the honest outcome from the raw
result and stores a run record. It never judges the sample. In particular a run
that observed nothing becomes ``no_activity_observed`` and is stored as exactly
that - never as clean, never as a finished-and-safe job.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.detonation.base import (
    DetonationResult,
    Environment,
    SandboxProvider,
    derive_outcome,
)
from app.detonation.store import save_run_record
from app.domain.enums import RunOutcome
from app.domain.models import Job, RunRecord
from app.logging import get_logger
from app.telemetry.normalise import normalise_events
from app.telemetry.store import save_trace
from app.triage.profile import DetonationProfile

logger = get_logger(__name__)

#: Base wall-clock budget for a run, before the profile's multiplier is applied.
#: A placeholder until v12 reads it from settings; a packed sample's profile
#: already stretches it through ``timeout_multiplier``.
DEFAULT_DETONATION_TIMEOUT = 120.0


def run_detonation(
    provider: SandboxProvider,
    profile: DetonationProfile,
    *,
    timeout_seconds: float,
    environment: Environment | None = None,
) -> DetonationResult:
    """Run the sample on a clean machine and return what was observed.

    The machine is acquired first; only then does the ``try`` begin, so a machine
    is destroyed if and only if it was acquired. ``destroy`` runs in ``finally``,
    so it happens on success, on a failed ``apply_profile`` or ``run``, on a
    timeout, and on a cancellation - which is the whole point. If a step raises,
    the exception propagates after the machine is gone, for the caller to record.

    ``environment`` selects the evasion knobs for this run; the default baseline is
    what a first, ordinary detonation uses, and the probe varies from it.
    """
    machine = provider.acquire_clean()
    try:
        provider.apply_profile(machine, profile)
        return provider.run(
            machine, timeout_seconds=timeout_seconds, environment=environment
        )
    finally:
        provider.destroy(machine)


class DetonationService:
    """Detonate one job's sample and store the run record."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        provider: SandboxProvider,
        base_timeout_seconds: float = DEFAULT_DETONATION_TIMEOUT,
        store_telemetry: bool = True,
    ) -> None:
        self._session = session
        self._provider = provider
        self._base_timeout = base_timeout_seconds
        self._store_telemetry = store_telemetry

    async def detonate(self, job: Job, profile: DetonationProfile) -> RunRecord:
        """Run ``job``'s sample under ``profile`` and record the outcome.

        The caller commits. The provider is blocking work that will, for a real
        backend, drive a virtual machine, so it runs off the event loop - the
        same reason triage analyzers do.
        """
        timeout = self._base_timeout * profile.timeout_multiplier
        started_at = datetime.now(UTC)
        result = await asyncio.to_thread(
            run_detonation, self._provider, profile, timeout_seconds=timeout
        )
        finished_at = datetime.now(UTC)

        outcome = derive_outcome(result)
        record = await save_run_record(
            self._session,
            job=job,
            provider=self._provider.name,
            provider_version=self._provider.version,
            profile=profile,
            outcome=outcome,
            result=result,
            started_at=started_at,
            finished_at=finished_at,
            failure_reason=_failure_reason(outcome, result, timeout),
        )

        if self._store_telemetry:
            # Flush first so the run row exists for the trace's foreign key - the
            # two have no ORM relationship to order the inserts on their own. The
            # events are normalised on the way in, so what is stored is what a
            # replay will read.
            await self._session.flush()
            await save_trace(
                self._session,
                run_id=record.id,
                sample_sha256=job.sample_sha256,
                trace=normalise_events(result.events),
            )

        logger.info(
            "detonation complete",
            extra={
                "job_id": str(job.id),
                "sha256": job.sample_sha256,
                "provider": self._provider.name,
                "outcome": outcome.value,
            },
        )
        return record


def _failure_reason(
    outcome: RunOutcome, result: DetonationResult, timeout: float
) -> str | None:
    """A human-readable reason for the runs that did not reach a natural end."""
    if outcome is RunOutcome.TIMED_OUT:
        return f"run exceeded the timeout of {timeout:.0f}s"
    if outcome is RunOutcome.CRASHED_ON_LAUNCH:
        return result.error or "the sample did not launch"
    return None
