"""v12c - the evasion signal, the campaign's readable output.

The signal turns the raw ``woke_under`` set into an ordinal indication and a
trigger profile in plain words - "it was waiting for a human at the keyboard". The
tests pin the three things that keep it honest: it is versioned, it is ordinal
(never a probability, which would need a calibrated corpus), and it names what the
sample reacted to without ever calling the sample malicious.
"""

from __future__ import annotations

import json

import pytest

from app.detonation.base import EvasionKnob
from app.detonation.evasion import (
    EVASION_SIGNAL_VERSION,
    EvasionSignal,
    build_evasion_signal,
)

pytestmark = pytest.mark.unit

VERDICT_WORDS = ("malicious", "benign", "clean", "infected", "verdict", "threat_score")


class TestIndication:
    def test_no_triggers_is_none(self) -> None:
        signal = build_evasion_signal([])
        assert signal.indication == "none"
        assert signal.trigger_count == 0
        assert signal.triggers == []

    def test_one_trigger_is_low(self) -> None:
        assert build_evasion_signal([EvasionKnob.FAKE_USER.value]).indication == "low"

    def test_two_triggers_is_medium(self) -> None:
        signal = build_evasion_signal(
            [EvasionKnob.FAKE_USER.value, EvasionKnob.NETWORK.value]
        )
        assert signal.indication == "medium"

    def test_three_triggers_is_high(self) -> None:
        signal = build_evasion_signal(
            [
                EvasionKnob.CLOCK.value,
                EvasionKnob.VM_TELLS.value,
                EvasionKnob.FAKE_USER.value,
            ]
        )
        assert signal.indication == "high"

    def test_it_carries_the_version(self) -> None:
        assert build_evasion_signal([]).signal_version == EVASION_SIGNAL_VERSION


class TestTriggerProfile:
    def test_it_says_what_the_sample_was_checking_for(self) -> None:
        signal = build_evasion_signal([EvasionKnob.FAKE_USER.value])
        assert signal.triggers[0]["knob"] == "fake_user"
        assert "human" in signal.triggers[0]["meaning"]

    def test_every_knob_has_a_meaning(self) -> None:
        signal = build_evasion_signal([knob.value for knob in EvasionKnob])
        assert all(entry["meaning"] for entry in signal.triggers)


class TestBoundary:
    def test_no_verdict_vocabulary(self) -> None:
        signal = build_evasion_signal([knob.value for knob in EvasionKnob])
        blob = json.dumps(signal.model_dump()).lower()
        for word in VERDICT_WORDS:
            assert word not in blob


class TestFromCampaign:
    def test_it_reads_woke_under_from_a_campaign(self) -> None:
        from dataclasses import dataclass, field

        @dataclass
        class _Campaign:
            woke_under: list[str] = field(
                default_factory=lambda: [EvasionKnob.VM_TELLS.value]
            )

        signal = EvasionSignal.from_campaign(_Campaign())
        assert signal.indication == "low"
        assert signal.triggers[0]["knob"] == "vm_tells"
