"""Turning evasion knobs into a concrete environment.

The Differential Evasion Probe (v12b) varies an ``Environment`` - a set of knobs -
one at a time. Until now a knob was an opaque flag the fake interpreted. This turns
each into a concrete setting a real environment acts on, so "flip the fake_user
knob" means a definite thing: inject this sequence of inputs; make the network
answer; accelerate the clock; mask the virtual-machine artifacts.

Two of the four are real here and testable: ``network`` drives the v15 simulated
internet, and ``fake_user`` drives a deterministic input script. The other two -
``clock`` and ``vm_tells`` - are recorded as settings a real provider must enforce
inside the guest; that enforcement needs a hypervisor and ships unverified. The
spec makes the whole set explicit either way, so a run records exactly which
conditions it was given.
"""

from __future__ import annotations

from dataclasses import dataclass

from app.detonation.base import Environment, EvasionKnob

#: What each knob does, in words - recorded on a run so the conditions it was given
#: are legible rather than a set of booleans.
KNOB_DESCRIPTIONS: dict[str, str] = {
    EvasionKnob.CLOCK.value: "the clock is advanced and long sleeps are skipped",
    EvasionKnob.VM_TELLS.value: "virtual-machine artifacts are masked",
    EvasionKnob.FAKE_USER.value: "mouse and keyboard activity is simulated",
    EvasionKnob.NETWORK.value: "the network is made reachable via the simulated internet",
}


@dataclass(frozen=True, slots=True)
class EnvironmentSpec:
    """The concrete configuration a provider applies for one run.

    A knob set turned into definite settings. ``describe`` lists the active ones in
    words, for the run record, so a result is explicable against exactly the
    conditions it ran under.
    """

    clock_accelerated: bool
    mask_vm_artifacts: bool
    simulate_user: bool
    network_reachable: bool

    def describe(self) -> dict[str, str]:
        """The active settings, keyed by knob, in words."""
        active = {
            EvasionKnob.CLOCK.value: self.clock_accelerated,
            EvasionKnob.VM_TELLS.value: self.mask_vm_artifacts,
            EvasionKnob.FAKE_USER.value: self.simulate_user,
            EvasionKnob.NETWORK.value: self.network_reachable,
        }
        return {knob: KNOB_DESCRIPTIONS[knob] for knob, on in active.items() if on}


def build_environment_spec(environment: Environment) -> EnvironmentSpec:
    """Turn a knob set into the concrete settings a provider applies."""
    return EnvironmentSpec(
        clock_accelerated=environment.has(EvasionKnob.CLOCK),
        mask_vm_artifacts=environment.has(EvasionKnob.VM_TELLS),
        simulate_user=environment.has(EvasionKnob.FAKE_USER),
        network_reachable=environment.has(EvasionKnob.NETWORK),
    )


@dataclass(frozen=True, slots=True)
class UserAction:
    """One simulated user input the environment injects when ``fake_user`` is on.

    The stimulus, not telemetry: this is what the environment *does* to provoke a
    sample waiting for a human. The sample's reaction, if any, is what the sensors
    then record.
    """

    kind: str
    detail: str
    at: float


def simulate_user_activity(*, start_at: float = 0.0) -> list[UserAction]:
    """A deterministic script of human-like input.

    Deliberately small and fixed: enough to convince a sample checking for "is
    anyone here" - movement, a click, some typing, a window switch - and stable so
    a test can assert on it. A real environment injects these through the guest's
    input APIs; here they are the definite meaning of the ``fake_user`` knob.
    """
    return [
        UserAction("mouse_move", "cursor moved across the desktop", start_at + 0.0),
        UserAction("mouse_click", "left click on the foreground window", start_at + 0.5),
        UserAction("key_type", "typed into the active field", start_at + 1.0),
        UserAction("window_focus", "switched foreground window", start_at + 1.5),
    ]
