"""What a detonation is, and what runs one.

Three things live here: the shape of what a run produces (``DetonationResult``
and ``Artifact``), the opaque machine handle a provider hands back, and the
``SandboxProvider`` protocol every backend must satisfy. The protocol is the
seam that lets a fake stand in for a real hypervisor: v11 proves the whole
orchestration against the fake, and v13 drops a libvirt/QEMU implementation in
behind the same five methods with nothing upstream changing.

The result is deliberately *raw*. A provider reports what it observed - did the
sample launch, did anything happen, did it time out, what broke - and the
orchestrator decides the ``RunOutcome`` from that. Keeping the observation and
the judgement apart is what lets the honest outcome (``no_activity_observed``
rather than ``clean``) be derived in one place and tested there.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from app.domain.enums import RunOutcome
from app.telemetry.event import Event
from app.triage.profile import DetonationProfile

#: An empty telemetry mapping a caller cannot mutate. Until Stage 4's sensors
#: exist there is nothing to put here, but the field is present from the start so
#: the shape a provider returns does not change when they arrive.
_NO_TELEMETRY: Mapping[str, Any] = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class Artifact:
    """One thing retained from a run - a memory dump, a dropped file, a capture.

    The bytes live in storage; this is the index entry that says what exists and
    lets it be found. ``sha256`` is the content address of the bytes when they
    were stored, or ``None`` for an artifact not yet content-addressed.
    """

    name: str
    kind: str
    size_bytes: int
    sha256: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
        }


@dataclass(frozen=True, slots=True)
class DetonationResult:
    """What a provider observed during one run.

    Raw observation, not a verdict and not yet an outcome. ``launched`` and
    ``activity_observed`` are the two facts that separate the honest states: a
    sample that never launched crashed on launch; one that launched but did
    nothing is ``no_activity_observed``, which is emphatically not ``clean``.
    The mapping from these facts to a ``RunOutcome`` is the orchestrator's job.
    """

    launched: bool
    activity_observed: bool
    timed_out: bool = False
    error: str | None = None
    artifacts: tuple[Artifact, ...] = ()

    #: The behavioural events the sensors recorded, in the shared schema. Empty for
    #: a run that did nothing - which is what ``no_activity_observed`` is derived
    #: from - and, for now, populated only by the synthetic harness until a real
    #: in-VM sensor exists.
    events: tuple[Event, ...] = ()

    #: Coarse sensor summary kept for shape stability; the events above are the
    #: real telemetry. Retained so nothing that reads it needs to change.
    telemetry: Mapping[str, Any] = field(default_factory=lambda: _NO_TELEMETRY)


class EvasionKnob(StrEnum):
    """One environmental variable the Differential Evasion Probe can change.

    Each is a thing evasive malware checks before deciding whether it is being
    watched. The probe flips exactly one at a time against a silent baseline, so a
    sample that wakes up names the knob it reacted to - which is "what it was
    checking for". The environment (Stage 4) makes each of these independently
    controllable; here they are the vocabulary the campaign varies.
    """

    #: Accelerate the clock and skip long sleeps a sample uses to outlast the run.
    CLOCK = "clock"
    #: Mask virtual-machine artifacts - CPUID, registry keys, driver names, MACs.
    VM_TELLS = "vm_tells"
    #: Simulate mouse and keyboard activity, so a sample waiting for a human acts.
    FAKE_USER = "fake_user"
    #: Provide a reachable (simulated) network, so a sample that pings home acts.
    NETWORK = "network"


@dataclass(frozen=True, slots=True)
class Environment:
    """The set of evasion knobs active for one run.

    The baseline is empty - a plain sandbox, the config that produced silence. A
    probe run flips exactly one knob, which is the whole design: if behaviour
    appears, it is attributable to that single change and to nothing else.
    """

    knobs: frozenset[EvasionKnob] = frozenset()

    @classmethod
    def baseline(cls) -> Environment:
        return cls()

    def with_knob(self, knob: EvasionKnob) -> Environment:
        """The baseline with exactly one knob flipped on."""
        return Environment(frozenset({knob}))

    def has(self, knob: EvasionKnob) -> bool:
        return knob in self.knobs

    def as_list(self) -> list[str]:
        return sorted(knob.value for knob in self.knobs)


@runtime_checkable
class Machine(Protocol):
    """An opaque handle to an acquired analysis machine.

    The orchestrator never inspects it; it only hands it back to the provider
    that produced it. A provider is free to make it whatever it needs - a fake
    object, a libvirt domain name, a cloud instance id.
    """

    @property
    def id(self) -> str: ...


@runtime_checkable
class SandboxProvider(Protocol):
    """A source of clean analysis machines, and the way to run a sample on one.

    Five methods, in the order the orchestrator calls them. ``destroy`` is
    called for every machine ``acquire_clean`` returned, on every path including
    failure - that guarantee lives in the orchestrator, but the protocol exists
    so a real hypervisor and the fake are held to the same contract.
    """

    #: Stable identifier for this backend, recorded on every run for provenance.
    name: str
    #: The backend's version - image build, driver version - also recorded.
    version: str

    def acquire_clean(self) -> Machine:
        """Return a machine restored to a known-clean state, ready to run."""
        ...

    def apply_profile(self, machine: Machine, profile: DetonationProfile) -> None:
        """Configure ``machine`` per the Stage 2 detonation profile."""
        ...

    def run(
        self,
        machine: Machine,
        *,
        timeout_seconds: float,
        environment: Environment | None = None,
    ) -> DetonationResult:
        """Run the sample in ``environment`` and return what was observed, or time out.

        ``environment`` selects which evasion knobs are active; ``None`` means the
        baseline the Differential Evasion Probe varies from.
        """
        ...

    def destroy(self, machine: Machine) -> None:
        """Discard ``machine`` so nothing it did can reach the next run."""
        ...


def derive_outcome(result: DetonationResult) -> RunOutcome:
    """Map a raw observation to one of the five run outcomes.

    The single place the honest distinction is made, so it can be tested once:

    * a run cut off at the timeout is ``timed_out``;
    * a sample that never launched - or launched into an error - is
      ``crashed_on_launch``;
    * a sample that launched but did nothing observable is
      ``no_activity_observed``, **never** treated as clean;
    * only a sample that launched and did something is ``completed``.

    ``evasion_suspected`` is deliberately not produced here: it is a conclusion
    about a *set* of runs, drawn by the Differential Evasion Probe (v12b), not
    something a single run can assert.
    """
    if result.timed_out:
        return RunOutcome.TIMED_OUT
    if not result.launched or result.error is not None:
        return RunOutcome.CRASHED_ON_LAUNCH
    if not result.activity_observed:
        return RunOutcome.NO_ACTIVITY_OBSERVED
    return RunOutcome.COMPLETED
