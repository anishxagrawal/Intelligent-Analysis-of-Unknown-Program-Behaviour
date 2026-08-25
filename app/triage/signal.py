"""The triage signal: an ordinal priority, and the features that argued for it.

Everything before this describes a sample. This orders a queue. A detonation
pipeline has finite capacity, and the signal decides what runs first - not what is
safe, which static triage cannot know.

The distinction is the whole design:

**It is a priority, not a verdict.** The output is an ordinal - routine to
priority - and the reasons behind it, never "malicious" or a numeric score. A high
priority means "look at this sooner", not "this is bad"; a low one means "this can
wait", not "this is safe".

**Nothing is ever skipped.** The lowest priority is ``ROUTINE``, not zero. A signed
or allowlisted file is common enough to wait, so its priority is reduced - but
never below the floor, because a stolen signing key and a poisoned allowlist are
exactly how a targeted sample would try to buy itself a skip. This is AC-38 made
concrete: a signature can lower priority and can never drive it to a point that
skips analysis.

**Every contribution is recorded.** The signal carries which features raised it and
which lowered it, so a priority is explainable rather than asserted. That list is
also what makes the rules auditable and the version meaningful: change a weight,
bump ``SIGNAL_VERSION``, and a stored signal still says which rules produced it.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from app.triage.features import StaticFeatureVector

#: The version of the signal rules. Bump it whenever a weight or rule changes, so
#: a recorded signal is always paired with the logic that produced it.
SIGNAL_VERSION = "1"


class TriagePriority(IntEnum):
    """How soon a sample should be detonated, relative to others.

    Ordinal, so it compares. The lowest value is ``ROUTINE`` and not zero: there
    is no priority that means "do not analyse", because static triage is never
    entitled to make that call.
    """

    ROUTINE = 1
    NOTABLE = 2
    ELEVATED = 3
    PRIORITY = 4


#: Direction a contribution pushes the priority.
RAISES = "raises"
LOWERS = "lowers"


@dataclass(frozen=True, slots=True)
class Contribution:
    """One feature's effect on the priority, and why."""

    feature: str
    effect: str
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {"feature": self.feature, "effect": self.effect, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class TriageSignal:
    """An ordinal priority and the contributions that produced it."""

    signal_version: str
    priority: TriagePriority
    contributing: tuple[Contribution, ...]

    def as_features(self) -> dict[str, Any]:
        return {
            "signal_version": self.signal_version,
            "priority": self.priority.name.lower(),
            "priority_rank": int(self.priority),
            "contributing": [contribution.as_dict() for contribution in self.contributing],
        }


def compute_signal(vector: StaticFeatureVector) -> TriageSignal:
    """Derive the triage priority from a feature vector.

    The rules are intentionally simple and legible: each risk indicator raises the
    priority by one step, each of the two reducers lowers it by one, and the result
    is clamped between ``ROUTINE`` and ``PRIORITY``. Simplicity is a feature here -
    an ordinal a person can re-derive by hand is one a person can trust, and the
    learned weighting of these signals belongs to Stage 6, not to a hand-tuned
    score pretending to be one.
    """
    contributions: list[Contribution] = []
    level = int(TriagePriority.ROUTINE)

    for present, feature, detail in _risk_rules(vector):
        if present:
            contributions.append(Contribution(feature, RAISES, detail))
            level += 1

    for present, feature, detail in _reducer_rules(vector):
        if present:
            contributions.append(Contribution(feature, LOWERS, detail))
            level -= 1

    priority = TriagePriority(_clamp(level))
    return TriageSignal(
        signal_version=SIGNAL_VERSION,
        priority=priority,
        contributing=tuple(contributions),
    )


def _risk_rules(vector: StaticFeatureVector) -> list[tuple[bool, str, str]]:
    """Features that argue a sample should be looked at sooner."""
    return [
        (
            vector.packing_indicator_count >= 2,
            "packing_indicator_count",
            f"{vector.packing_indicator_count} packing indicators present",
        ),
        (
            vector.writable_executable_section_present,
            "writable_executable_section_present",
            "a section is both writable and executable",
        ),
        (
            vector.entry_point_outside_sections,
            "entry_point_outside_sections",
            "the entry point falls outside every declared section",
        ),
        (
            vector.macros_present,
            "macros_present",
            "the document carries macros",
        ),
        (
            vector.rule_match_count > 0,
            "rule_match_count",
            f"{vector.rule_match_count} content rule(s) matched",
        ),
    ]


def _reducer_rules(vector: StaticFeatureVector) -> list[tuple[bool, str, str]]:
    """Features that argue a sample is common enough to wait.

    Neither drives the priority to a skip: the clamp keeps the floor at
    ``ROUTINE``, so a signed, allowlisted file is still analysed - just later.
    """
    return [
        (
            vector.allowlisted,
            "allowlisted",
            "present in a known-good allowlist",
        ),
        (
            vector.signature_present,
            "signature_present",
            "carries an embedded signature (not verified)",
        ),
    ]


def _clamp(level: int) -> int:
    """Keep the level within the ordinal, never below the ROUTINE floor."""
    return max(int(TriagePriority.ROUTINE), min(int(TriagePriority.PRIORITY), level))
