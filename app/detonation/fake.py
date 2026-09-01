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

from dataclasses import dataclass
from itertools import count

from app.detonation.base import DetonationResult, Machine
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
    ) -> None:
        if fail_at is not None and fail_at not in {"acquire_clean", "apply_profile", "run"}:
            raise ValueError(f"fail_at must be a lifecycle step, got {fail_at!r}.")
        self._result = result or DetonationResult(launched=True, activity_observed=True)
        self._fail_at = fail_at
        self._error = error or RuntimeError(f"fake failure at {fail_at}")
        self._ids = count(1)

        #: The lifecycle calls made, in order, for assertions.
        self.events: list[str] = []
        #: Ids of machines acquired and machines destroyed, to prove nothing leaks.
        self.acquired: list[str] = []
        self.destroyed: list[str] = []
        #: Profiles passed to :meth:`apply_profile`, so a test can check the
        #: profile actually reached the machine.
        self.applied: list[DetonationProfile] = []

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

    def run(self, machine: Machine, *, timeout_seconds: float) -> DetonationResult:
        self.events.append("run")
        if self._fail_at == "run":
            raise self._error
        return self._result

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
