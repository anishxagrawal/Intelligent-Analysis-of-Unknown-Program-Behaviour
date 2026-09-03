"""The Differential Evasion Probe - measuring silence.

When a run goes silent, this re-runs the sample under changed conditions, one knob
at a time, against the baseline that produced the silence. If behaviour appears
when a single knob is flipped, it is attributable to that change and to nothing
else: the sample was waiting for exactly the condition that knob supplies.

The output is a measurement, not a verdict. It never changes the parent run's
outcome - a sample that woke under a faked user still did nothing in a plain
sandbox. It records which knobs woke it (the trigger profile, in raw form) and the
per-knob deltas a later stage calibrates into an evasion signal. Every child run
gets its own clean machine, so one probe run cannot contaminate the next any more
than an ordinary detonation can.

The campaign is bounded - a fixed knob set and a cap on runs - because a
one-at-a-time grid multiplies machine time and this fires on every silent sample.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from typing import Protocol

from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncSession

from app.detonation.base import (
    Environment,
    EvasionKnob,
    SandboxProvider,
    derive_outcome,
)
from app.detonation.service import DEFAULT_DETONATION_TIMEOUT, run_detonation
from app.domain.enums import RunOutcome
from app.domain.models import EvasionCampaign, RunRecord
from app.logging import get_logger
from app.triage.profile import DetonationProfile

logger = get_logger(__name__)

#: The knobs a campaign varies, in order - one child run each.
DEFAULT_KNOBS: tuple[EvasionKnob, ...] = (
    EvasionKnob.CLOCK,
    EvasionKnob.VM_TELLS,
    EvasionKnob.FAKE_USER,
    EvasionKnob.NETWORK,
)

#: The most child runs one campaign will spend, whatever the knob set. A guard on
#: cost: the probe fires on every silent sample and each child is a full run.
DEFAULT_MAX_RUNS = 4


def plan_campaign(
    baseline_outcome: RunOutcome,
    *,
    knobs: Sequence[EvasionKnob] = DEFAULT_KNOBS,
    max_runs: int = DEFAULT_MAX_RUNS,
) -> tuple[EvasionKnob, ...]:
    """The knobs to try, or empty if this run does not warrant a probe.

    Only silence opens a campaign. A run that already did something, timed out or
    crashed on launch has told us what it does; re-running it under changed
    conditions would spend machine time to answer a question already answered.
    """
    if baseline_outcome is not RunOutcome.NO_ACTIVITY_OBSERVED:
        return ()
    return tuple(knobs)[:max_runs]


class EvasionProbe:
    """Run a differential campaign against a silent run and store the result."""

    def __init__(
        self,
        *,
        session: AsyncSession,
        provider: SandboxProvider,
        base_timeout_seconds: float = DEFAULT_DETONATION_TIMEOUT,
        knobs: Sequence[EvasionKnob] = DEFAULT_KNOBS,
        max_runs: int = DEFAULT_MAX_RUNS,
    ) -> None:
        self._session = session
        self._provider = provider
        self._base_timeout = base_timeout_seconds
        self._knobs = tuple(knobs)
        self._max_runs = max_runs

    async def probe(
        self, parent_run: RunRecord, profile: DetonationProfile
    ) -> EvasionCampaign | None:
        """Re-detonate ``parent_run``'s sample one knob at a time, if it went silent.

        Returns ``None`` when no campaign is warranted. The campaign is added to the
        session; the caller commits, so it lands with whatever transaction the caller
        controls. The parent run's outcome is never touched: this measures the
        silence, it does not overturn it.
        """
        knobs = plan_campaign(parent_run.outcome, knobs=self._knobs, max_runs=self._max_runs)
        if not knobs:
            return None

        timeout = self._base_timeout * profile.timeout_multiplier
        results: list[dict[str, object]] = []
        woke_under: list[str] = []

        for knob in knobs:
            environment = Environment.baseline().with_knob(knob)
            result = await asyncio.to_thread(
                run_detonation,
                self._provider,
                profile,
                timeout_seconds=timeout,
                environment=environment,
            )
            outcome = derive_outcome(result)
            results.append(
                {
                    "knob": knob.value,
                    "outcome": outcome.value,
                    "activity_observed": result.activity_observed,
                }
            )
            if result.activity_observed:
                woke_under.append(knob.value)

        campaign = EvasionCampaign(
            parent_run_id=parent_run.id,
            sample_sha256=parent_run.sample_sha256,
            knobs_tried=[knob.value for knob in knobs],
            results=results,
            woke_under=woke_under,
        )
        self._session.add(campaign)
        logger.info(
            "evasion campaign complete",
            extra={
                "sample": parent_run.sample_sha256,
                "parent_run_id": str(parent_run.id),
                "knobs_tried": len(knobs),
                "woke_under": woke_under,
            },
        )
        return campaign


# ---------------------------------------------------------------------------
# The evasion signal: the campaign's readable output.
# ---------------------------------------------------------------------------

#: Version of the signal rules below. Bump it when the ladder or a meaning
#: changes, so a stored indication stays explicable.
EVASION_SIGNAL_VERSION = "1"

#: Score at or above which each ordinal band begins, by count of knobs that woke
#: the sample. Ordinal, and by design not a probability: a calibrated number needs
#: a labelled corpus, which is Stage 6 (v22b). Until then a count a person can
#: re-derive by hand is one a person can trust.
INDICATION_THRESHOLDS: tuple[tuple[int, str], ...] = ((3, "high"), (2, "medium"), (1, "low"))

#: What each knob's reaction says the sample was checking for. This is the trigger
#: profile in words: a sample that woke only under ``fake_user`` was waiting for a
#: human, and the report can say so in plain language rather than a knob name.
TRIGGER_MEANINGS: Mapping[str, str] = {
    EvasionKnob.CLOCK.value: (
        "reacts when the clock is advanced or long sleeps are skipped - it was "
        "waiting out the analysis window"
    ),
    EvasionKnob.VM_TELLS.value: (
        "reacts when virtual-machine artifacts are masked - it was checking "
        "whether it was running in a sandbox"
    ),
    EvasionKnob.FAKE_USER.value: (
        "reacts when user activity is simulated - it was waiting for a human at "
        "the keyboard"
    ),
    EvasionKnob.NETWORK.value: (
        "reacts when the network is made reachable - it was waiting to reach a "
        "server"
    ),
}


class _CampaignLike(Protocol):
    """The part of a campaign the signal reads."""

    @property
    def woke_under(self) -> Sequence[str]: ...


class EvasionSignal(BaseModel):
    """How strongly a silent sample's re-detonation looks like hiding, and from what.

    Ordinal, not a probability, and descriptive rather than a verdict: "this file
    was checking for a human and a network before it would act" is an observation,
    not a claim that the file is malware - benign software that only runs when a
    real user is present looks exactly the same, which is precisely why this stays
    a description. Turning it into a calibrated evasion probability against a
    labelled corpus is Stage 6 (v22b); this is the honest form until then.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    signal_version: str
    indication: str
    trigger_count: int

    #: One entry per knob that woke the sample: the knob and what its reaction
    #: says the sample was checking for. Empty means the sample stayed silent under
    #: every change - inert, as far as these knobs can tell.
    triggers: list[dict[str, str]]

    @classmethod
    def from_campaign(cls, campaign: _CampaignLike) -> EvasionSignal:
        return build_evasion_signal(campaign.woke_under)


def build_evasion_signal(woke_under: Sequence[str]) -> EvasionSignal:
    """Derive the evasion signal from the knobs that woke a silent sample."""
    triggers = [
        {
            "knob": knob,
            "meaning": TRIGGER_MEANINGS.get(knob, "reacts to this environmental change"),
        }
        for knob in woke_under
    ]
    return EvasionSignal(
        signal_version=EVASION_SIGNAL_VERSION,
        indication=_indication(len(woke_under)),
        trigger_count=len(woke_under),
        triggers=triggers,
    )


def _indication(count: int) -> str:
    for threshold, label in INDICATION_THRESHOLDS:
        if count >= threshold:
            return label
    return "none"
