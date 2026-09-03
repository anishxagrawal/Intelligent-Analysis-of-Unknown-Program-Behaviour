"""v12b - the pieces of the Differential Evasion Probe, in isolation.

The probe's honesty rests on three small things: the environment flips exactly
one knob, the planner opens a campaign only for silence, and a decoy that hides
until a condition is met wakes only when that one knob is supplied. Each is pinned
here before the campaign is run end to end.
"""

from __future__ import annotations

import pytest

from app.detonation.base import Environment, EvasionKnob
from app.detonation.evasion import DEFAULT_KNOBS, plan_campaign
from app.detonation.fake import FakeProvider
from app.domain.enums import RunOutcome

pytestmark = pytest.mark.unit


class TestEnvironment:
    def test_the_baseline_has_no_knobs(self) -> None:
        assert Environment.baseline().knobs == frozenset()
        assert Environment.baseline().as_list() == []

    def test_with_knob_flips_exactly_one(self) -> None:
        env = Environment.baseline().with_knob(EvasionKnob.FAKE_USER)
        assert env.has(EvasionKnob.FAKE_USER)
        assert not env.has(EvasionKnob.NETWORK)
        assert env.as_list() == ["fake_user"]


class TestPlanner:
    def test_only_silence_opens_a_campaign(self) -> None:
        assert plan_campaign(RunOutcome.NO_ACTIVITY_OBSERVED) == DEFAULT_KNOBS

    @pytest.mark.parametrize(
        "outcome",
        [RunOutcome.COMPLETED, RunOutcome.TIMED_OUT, RunOutcome.CRASHED_ON_LAUNCH],
    )
    def test_a_run_that_told_us_something_gets_no_campaign(self, outcome: RunOutcome) -> None:
        assert plan_campaign(outcome) == ()

    def test_the_run_count_is_capped(self) -> None:
        planned = plan_campaign(RunOutcome.NO_ACTIVITY_OBSERVED, max_runs=2)
        assert len(planned) == 2


class TestKnobGatedFake:
    def test_a_decoy_is_silent_at_baseline_and_wakes_on_its_knob(self) -> None:
        provider = FakeProvider(wakes_on={EvasionKnob.FAKE_USER})
        machine = provider.acquire_clean()

        baseline = provider.run(machine, timeout_seconds=5.0, environment=Environment.baseline())
        woken = provider.run(
            machine,
            timeout_seconds=5.0,
            environment=Environment.baseline().with_knob(EvasionKnob.FAKE_USER),
        )
        other = provider.run(
            machine,
            timeout_seconds=5.0,
            environment=Environment.baseline().with_knob(EvasionKnob.NETWORK),
        )

        assert not baseline.activity_observed
        assert woken.activity_observed
        assert not other.activity_observed

    def test_it_records_the_environment_of_each_run(self) -> None:
        provider = FakeProvider()
        machine = provider.acquire_clean()
        provider.run(machine, timeout_seconds=5.0, environment=Environment.baseline())
        provider.run(
            machine,
            timeout_seconds=5.0,
            environment=Environment.baseline().with_knob(EvasionKnob.CLOCK),
        )
        assert [env.as_list() for env in provider.environments] == [[], ["clock"]]
