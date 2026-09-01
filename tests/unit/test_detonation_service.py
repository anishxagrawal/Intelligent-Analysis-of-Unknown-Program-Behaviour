"""v11 - the detonation lifecycle, and the guarantee that defines the stage.

The one property that matters most in Stage 3 is that no run can contaminate the
next: a machine is destroyed whatever happens to it. These tests prove it
directly against the fake, on every path - success, a failure at each step, and
the case where acquisition itself fails and there is nothing to destroy.
"""

from __future__ import annotations

import pytest

from app.detonation.fake import FakeProvider, ScriptedOutcome
from app.detonation.service import run_detonation
from app.triage.profile import DetonationProfile

pytestmark = pytest.mark.unit


def _profile(*, timeout_multiplier: float = 1.0) -> DetonationProfile:
    return DetonationProfile(
        profile_rules_version="1",
        file_type="pe",
        execution_method="direct",
        arguments=[],
        privilege="user",
        timeout_multiplier=timeout_multiplier,
        evidence={
            "execution_method": "test",
            "arguments": "test",
            "privilege": "test",
            "timeout_multiplier": "test",
        },
    )


class TestSequence:
    def test_the_full_lifecycle_runs_in_order(self) -> None:
        provider = FakeProvider(ScriptedOutcome.completed())
        run_detonation(provider, _profile(), timeout_seconds=5.0)
        assert provider.events == ["acquire_clean", "apply_profile", "run", "destroy"]

    def test_it_returns_what_the_provider_observed(self) -> None:
        result = ScriptedOutcome.no_activity()
        provider = FakeProvider(result)
        assert run_detonation(provider, _profile(), timeout_seconds=5.0) is result

    def test_the_profile_reaches_the_machine(self) -> None:
        provider = FakeProvider()
        profile = _profile()
        run_detonation(provider, profile, timeout_seconds=5.0)
        assert provider.applied == [profile]


class TestDestroyGuarantee:
    def test_destroy_runs_on_success(self) -> None:
        provider = FakeProvider(ScriptedOutcome.completed())
        run_detonation(provider, _profile(), timeout_seconds=5.0)
        assert provider.acquired == provider.destroyed
        assert provider.destroyed  # something was actually destroyed

    def test_destroy_runs_when_run_raises(self) -> None:
        provider = FakeProvider(fail_at="run")
        with pytest.raises(RuntimeError):
            run_detonation(provider, _profile(), timeout_seconds=5.0)
        assert provider.acquired == provider.destroyed
        assert "destroy" in provider.events

    def test_destroy_runs_when_apply_profile_raises(self) -> None:
        provider = FakeProvider(fail_at="apply_profile")
        with pytest.raises(RuntimeError):
            run_detonation(provider, _profile(), timeout_seconds=5.0)
        assert provider.acquired == provider.destroyed
        assert "destroy" in provider.events

    def test_nothing_is_destroyed_when_acquisition_fails(self) -> None:
        """A machine is destroyed iff it was acquired - no phantom destroy."""
        provider = FakeProvider(fail_at="acquire_clean")
        with pytest.raises(RuntimeError):
            run_detonation(provider, _profile(), timeout_seconds=5.0)
        assert provider.acquired == []
        assert provider.destroyed == []
        assert provider.events == ["acquire_clean"]
