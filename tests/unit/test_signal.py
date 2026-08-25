"""v10 phase 2 - the triage signal.

The signal orders a queue; it does not judge a file. The tests hold that line: a
priority is ordinal and explainable, risk features raise it and the two reducers
lower it, and - AC-38 made concrete - a signature or an allowlist entry can never
drive it below the floor that would skip analysis.
"""

from __future__ import annotations

import pytest

from app.filetypes.base import FileType
from app.triage.features import StaticFeatureVector
from app.triage.signal import (
    LOWERS,
    RAISES,
    SIGNAL_VERSION,
    TriagePriority,
    compute_signal,
)

pytestmark = pytest.mark.unit

DIGEST = "a" * 64


def _vector(**overrides: object) -> StaticFeatureVector:
    base: dict[str, object] = {
        "sha256": DIGEST,
        "analyzer_version": "2",
        "file_type": FileType.PE,
    }
    base.update(overrides)
    return StaticFeatureVector(**base)  # type: ignore[arg-type]


def _effects(signal: object, effect: str) -> set[str]:
    return {c.feature for c in signal.contributing if c.effect == effect}  # type: ignore[attr-defined]


class TestPriority:
    def test_a_featureless_sample_is_routine(self) -> None:
        signal = compute_signal(_vector())

        assert signal.priority is TriagePriority.ROUTINE
        assert signal.signal_version == SIGNAL_VERSION

    def test_risk_indicators_raise_the_priority(self) -> None:
        signal = compute_signal(
            _vector(
                packing_indicator_count=3,
                writable_executable_section_present=True,
                macros_present=True,
            )
        )

        assert signal.priority > TriagePriority.ROUTINE
        raised = _effects(signal, RAISES)
        assert "packing_indicator_count" in raised
        assert "writable_executable_section_present" in raised
        assert "macros_present" in raised

    def test_priority_is_clamped_at_the_ceiling(self) -> None:
        signal = compute_signal(
            _vector(
                packing_indicator_count=5,
                writable_executable_section_present=True,
                entry_point_outside_sections=True,
                macros_present=True,
                rule_match_count=4,
            )
        )

        assert signal.priority is TriagePriority.PRIORITY

    def test_a_reducer_lowers_the_priority(self) -> None:
        risky = _vector(packing_indicator_count=3, macros_present=True)
        raised = compute_signal(risky).priority

        calmer = compute_signal(
            _vector(packing_indicator_count=3, macros_present=True, allowlisted=True)
        )

        assert calmer.priority < raised
        assert "allowlisted" in _effects(calmer, LOWERS)


class TestNeverSkipped:
    """AC-38, priority half: a signature never reduces priority to a skip."""

    def test_a_signed_allowlisted_sample_is_still_at_least_routine(self) -> None:
        signal = compute_signal(
            _vector(signature_present=True, allowlisted=True)
        )

        # The floor holds: reducers cannot push below ROUTINE, so nothing is
        # skipped on the strength of a signature or an allowlist entry.
        assert signal.priority >= TriagePriority.ROUTINE
        assert int(signal.priority) >= 1

    def test_reducers_never_zero_out_a_risky_sample(self) -> None:
        signal = compute_signal(
            _vector(
                packing_indicator_count=3,
                writable_executable_section_present=True,
                signature_present=True,
                allowlisted=True,
            )
        )

        assert signal.priority >= TriagePriority.ROUTINE


class TestBoundary:
    def test_no_verdict_vocabulary_in_the_signal(self) -> None:
        signal = compute_signal(
            _vector(packing_indicator_count=3, macros_present=True, signature_present=True)
        )
        text = repr(signal.as_features()).lower()

        for word in ("malicious", "benign", "clean", "infected", "verdict", "score"):
            assert word not in text
