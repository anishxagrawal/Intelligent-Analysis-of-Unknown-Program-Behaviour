"""v16 - the evasion knobs made concrete.

A knob stops being an opaque flag and becomes a definite setting: which conditions
a run was given, in words; a network that answers; a fixed script of user input.
The tests pin the mapping and the two knobs that are real here - network and
fake_user - end to end.
"""

from __future__ import annotations

import pytest

from app.detonation.base import Environment, EvasionKnob
from app.environment.internet import SimulatedInternet
from app.environment.knobs import (
    build_environment_spec,
    simulate_user_activity,
)

pytestmark = pytest.mark.unit


class TestSpec:
    def test_the_baseline_turns_everything_off(self) -> None:
        spec = build_environment_spec(Environment.baseline())
        assert not spec.network_reachable
        assert not spec.simulate_user
        assert not spec.clock_accelerated
        assert not spec.mask_vm_artifacts
        assert spec.describe() == {}

    def test_one_knob_flips_one_setting(self) -> None:
        spec = build_environment_spec(Environment.baseline().with_knob(EvasionKnob.FAKE_USER))
        assert spec.simulate_user
        assert not spec.network_reachable
        assert list(spec.describe()) == ["fake_user"]

    def test_describe_puts_each_active_knob_in_words(self) -> None:
        spec = build_environment_spec(Environment.baseline().with_knob(EvasionKnob.NETWORK))
        assert "reachable" in spec.describe()["network"]


class TestNetworkKnobIsReal:
    def test_the_network_knob_makes_the_internet_answer(self) -> None:
        env = Environment.baseline().with_knob(EvasionKnob.NETWORK)
        net = SimulatedInternet.for_environment(env)
        assert net.reachable
        assert net.dns("evil.example").resolved

    def test_the_baseline_leaves_the_network_dead(self) -> None:
        net = SimulatedInternet.for_environment(Environment.baseline())
        assert not net.reachable
        assert not net.dns("evil.example").resolved


class TestUserSimulation:
    def test_it_is_a_non_empty_ordered_script(self) -> None:
        actions = simulate_user_activity()
        assert actions
        assert [a.at for a in actions] == sorted(a.at for a in actions)

    def test_it_is_deterministic(self) -> None:
        assert simulate_user_activity() == simulate_user_activity()

    def test_the_offset_shifts_every_action(self) -> None:
        assert simulate_user_activity(start_at=10.0)[0].at == simulate_user_activity()[0].at + 10.0
