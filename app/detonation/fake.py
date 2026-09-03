"""An in-process sandbox that runs nothing.

The fake is how the whole of Stage 3 is built and tested without a hypervisor.
It hands out machines, records every call in order, and returns whatever
``DetonationResult`` it was scripted with - so a test can produce any outcome,
including the silence the Differential Evasion Probe exists to investigate, and
can make any step fail to prove the destroy guarantee holds.

It is not a simulator. It observes nothing and executes nothing; it exists to
exercise the orchestration around a real provider, which arrives in v13.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from itertools import count

from app.detonation.base import DetonationResult, Environment, EvasionKnob, Machine
from app.triage.profile import DetonationProfile


@dataclass(frozen=True, slots=True)
class FakeMachine:
    """A machine handle that is just an id. Satisfies the ``Machine`` protocol."""

    id: str


class FakeProvider:
    """A scriptable, in-process ``SandboxProvider`` for tests and local runs.

    Give it the result its ``run`` should return, or an exception to raise at a
    named step (``acquire_clean``, ``apply_profile``, ``run``) to prove the
    orchestrator still destroys the machine. Every call is appended to
    :attr:`events`, and every machine handed out is counted, so a test can
    assert the lifecycle ran in order and nothing leaked.
    """

    name = "fake"
    version = "1"

    def __init__(
        self,
        result: DetonationResult | None = None,
        *,
        fail_at: str | None = None,
        error: Exception | None = None,
        run_duration_seconds: float = 0.0,
        wakes_on: Iterable[EvasionKnob] | None = None,
    ) -> None:
        if fail_at is not None and fail_at not in {"acquire_clean", "apply_profile", "run"}:
            raise ValueError(f"fail_at must be a lifecycle step, got {fail_at!r}.")
        self._result = result or DetonationResult(launched=True, activity_observed=True)
        self._fail_at = fail_at
        self._error = error or RuntimeError(f"fake failure at {fail_at}")
        #: How long this run "takes". A real provider self-enforces its timeout by
        #: killing the machine; the fake models the same decision by comparing this
        #: to the budget it is given, so a run over budget returns ``timed_out``.
        self._run_duration = run_duration_seconds
        #: Knobs this sample "wakes" for. When set, the sample is silent unless the
        #: run's environment flips one of these - which is how a decoy that hides
        #: until, say, a fake user appears is modelled. Overrides the scripted
        #: result; leave unset for a sample whose behaviour does not depend on the
        #: environment.
        self._wakes_on = frozenset(wakes_on) if wakes_on is not None else None
        self._ids = count(1)

        #: The lifecycle calls made, in order, for assertions.
        self.events: list[str] = []
        #: Ids of machines acquired and machines destroyed, to prove nothing leaks.
        self.acquired: list[str] = []
        self.destroyed: list[str] = []
        #: Profiles passed to :meth:`apply_profile`, so a test can check the
        #: profile actually reached the machine.
        self.applied: list[DetonationProfile] = []
        #: The environment each run was given, in order, for assertions.
        self.environments: list[Environment] = []

    def acquire_clean(self) -> FakeMachine:
        self.events.append("acquire_clean")
        if self._fail_at == "acquire_clean":
            raise self._error
        machine = FakeMachine(id=f"fake-{next(self._ids)}")
        self.acquired.append(machine.id)
        return machine

    def apply_profile(self, machine: Machine, profile: DetonationProfile) -> None:
        self.events.append("apply_profile")
        self.applied.append(profile)
        if self._fail_at == "apply_profile":
            raise self._error

    def run(
        self,
        machine: Machine,
        *,
        timeout_seconds: float,
        environment: Environment | None = None,
    ) -> DetonationResult:
        self.events.append("run")
        self.environments.append(environment or Environment.baseline())
        if self._fail_at == "run":
            raise self._error

        result = self._result_for(environment or Environment.baseline())

        if self._run_duration > timeout_seconds:
            # Over budget: a real provider would kill the machine here. The fake
            # returns the timed-out result the orchestrator maps to TIMED_OUT,
            # preserving whatever activity had been seen before the cut-off.
            return DetonationResult(
                launched=result.launched,
                activity_observed=result.activity_observed,
                timed_out=True,
                artifacts=result.artifacts,
            )
        return result

    def _result_for(self, environment: Environment) -> DetonationResult:
        """The result this run produces, honouring any ``wakes_on`` knobs.

        With ``wakes_on`` unset the scripted result stands. With it set, the sample
        is silent unless the environment flips one of the knobs it reacts to - the
        decoy the Differential Evasion Probe exists to catch.
        """
        if self._wakes_on is None:
            return self._result
        if environment.knobs & self._wakes_on:
            return DetonationResult(launched=True, activity_observed=True)
        return DetonationResult(launched=True, activity_observed=False)

    def destroy(self, machine: Machine) -> None:
        self.events.append("destroy")
        self.destroyed.append(machine.id)


@dataclass(frozen=True, slots=True)
class ScriptedOutcome:
    """Convenience constructors for the raw results behind each outcome.

    Tests read better saying "a silent run" than assembling the flags each time,
    and the flag combinations that map to each outcome then live in one place.
    """

    @staticmethod
    def completed() -> DetonationResult:
        return DetonationResult(launched=True, activity_observed=True)

    @staticmethod
    def no_activity() -> DetonationResult:
        return DetonationResult(launched=True, activity_observed=False)

    @staticmethod
    def crashed_on_launch(error: str = "did not start") -> DetonationResult:
        return DetonationResult(launched=False, activity_observed=False, error=error)

    @staticmethod
    def timed_out() -> DetonationResult:
        return DetonationResult(launched=True, activity_observed=False, timed_out=True)
