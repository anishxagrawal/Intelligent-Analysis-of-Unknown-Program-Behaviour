"""v11 - the fake sandbox provider and outcome derivation.

The fake is the substrate the whole of Stage 3 is tested on, so its own
behaviour is pinned first: it satisfies the protocol, records its calls in order,
and can be scripted to any raw result. Alongside it, ``derive_outcome`` is the one
place a raw observation becomes one of the five states - including the honest
``no_activity_observed`` for a sample that launched and did nothing.
"""

from __future__ import annotations

import pytest

from app.detonation.base import (
    DetonationResult,
    Machine,
    SandboxProvider,
    derive_outcome,
)
from app.detonation.fake import FakeMachine, FakeProvider, ScriptedOutcome
from app.domain.enums import RunOutcome

pytestmark = pytest.mark.unit


class TestProtocol:
    def test_the_fake_satisfies_the_provider_protocol(self) -> None:
        assert isinstance(FakeProvider(), SandboxProvider)

    def test_a_fake_machine_satisfies_the_machine_protocol(self) -> None:
        assert isinstance(FakeMachine(id="m1"), Machine)

    def test_it_carries_a_name_and_version_for_provenance(self) -> None:
        provider = FakeProvider()
        assert provider.name == "fake"
        assert provider.version


class TestScripting:
    def test_run_returns_the_scripted_result(self) -> None:
        result = DetonationResult(launched=True, activity_observed=False)
        provider = FakeProvider(result)
        machine = provider.acquire_clean()
        assert provider.run(machine, timeout_seconds=1.0) is result

    def test_it_records_calls_in_order(self) -> None:
        provider = FakeProvider()
        machine = provider.acquire_clean()
        provider.apply_profile(machine, _profile())
        provider.run(machine, timeout_seconds=1.0)
        provider.destroy(machine)
        assert provider.events == ["acquire_clean", "apply_profile", "run", "destroy"]

    def test_it_rejects_a_nonsense_failure_step(self) -> None:
        with pytest.raises(ValueError, match="lifecycle step"):
            FakeProvider(fail_at="explode")


class TestOutcomeDerivation:
    def test_completed(self) -> None:
        assert derive_outcome(ScriptedOutcome.completed()) is RunOutcome.COMPLETED

    def test_no_activity_is_never_completed(self) -> None:
        outcome = derive_outcome(ScriptedOutcome.no_activity())
        assert outcome is RunOutcome.NO_ACTIVITY_OBSERVED
        assert outcome is not RunOutcome.COMPLETED

    def test_crashed_on_launch(self) -> None:
        assert derive_outcome(ScriptedOutcome.crashed_on_launch()) is RunOutcome.CRASHED_ON_LAUNCH

    def test_timed_out(self) -> None:
        assert derive_outcome(ScriptedOutcome.timed_out()) is RunOutcome.TIMED_OUT

    def test_a_timeout_beats_activity(self) -> None:
        """A run cut off at the timeout is timed_out even if it did something first."""
        result = DetonationResult(launched=True, activity_observed=True, timed_out=True)
        assert derive_outcome(result) is RunOutcome.TIMED_OUT


def _profile() -> object:
    from app.triage.profile import DetonationProfile

    return DetonationProfile(
        profile_rules_version="1",
        file_type="pe",
        execution_method="direct",
        arguments=[],
        privilege="user",
        timeout_multiplier=1.0,
        evidence={"execution_method": "test", "arguments": "test", "privilege": "test",
                  "timeout_multiplier": "test"},
    )
