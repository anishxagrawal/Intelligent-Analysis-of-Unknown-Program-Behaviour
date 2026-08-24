"""The rule engine: patterns, rules, and the pack that evaluates them.

Three types, each small on purpose.

A :class:`Pattern` is one literal byte string to look for, optionally case-folded
and optionally also searched in its UTF-16LE form - the two encodings the strings
analyzer already extracts, for the same reason: Windows tooling is full of
wide-encoded text. There is no regular expression anywhere, which is what makes
the engine safe to point at hostile input without a timeout guarding against
runaway backtracking.

A :class:`Rule` is a named set of patterns and a :class:`Condition` saying how
many must be present. It matches or it does not; it carries tags that *describe*
what was seen and never a judgement about it.

A :class:`RulePack` is a versioned, ordered set of rules. It evaluates them
against one buffer under a wall-clock budget, so even though literal matching
cannot backtrack, a pathologically large pack against a large buffer still stops
rather than running unbounded. Every stop is recorded, never silent.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class Match(StrEnum):
    """How many of a rule's patterns must be present for it to match."""

    #: Every pattern must be present.
    ALL = "all"

    #: At least one pattern must be present.
    ANY = "any"

    #: At least :attr:`Rule.threshold` patterns must be present.
    AT_LEAST = "at_least"


@dataclass(frozen=True, slots=True)
class Pattern:
    """One literal byte string to search for.

    ``value`` is bytes, because that is what a file is; a pattern written as text
    is encoded once here rather than at every call site. ``nocase`` folds ASCII
    case. ``wide`` additionally searches for the UTF-16LE form, so a rule written
    once catches both the narrow and wide encodings without being written twice.
    """

    label: str
    value: bytes
    nocase: bool = False
    wide: bool = False

    def __post_init__(self) -> None:
        if not self.label:
            raise ValueError("A pattern must have a label.")
        if not self.value:
            raise ValueError(f"Pattern {self.label!r} must have a non-empty value.")

    def forms(self) -> tuple[bytes, ...]:
        """Every byte form this pattern matches, case already folded if asked.

        Computed once and searched as-is. The wide form is the narrow bytes with
        a zero after each, which is UTF-16LE for the ASCII range - enough for the
        launcher and command strings these rules look for, and honest about not
        being a full Unicode transform.
        """
        base = self.value.lower() if self.nocase else self.value
        forms = [base]
        if self.wide:
            forms.append(bytes(byte for character in base for byte in (character, 0)))
        return tuple(forms)


@dataclass(frozen=True, slots=True)
class RuleMatch:
    """The fact that one rule matched, and which of its patterns were present."""

    name: str
    tags: tuple[str, ...]
    matched_patterns: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "tags": list(self.tags),
            "matched_patterns": list(self.matched_patterns),
        }


@dataclass(frozen=True, slots=True)
class Rule:
    """A named set of patterns and the condition under which the rule matches.

    ``tags`` describe what a match indicates, in neutral words - "encoded
    executable", "script launcher" - never a verdict. A rule reports that a shape
    is present; whether that shape matters is a question for evidence this stage
    does not have.
    """

    name: str
    patterns: tuple[Pattern, ...]
    match: Match = Match.ANY
    threshold: int = 1
    tags: tuple[str, ...] = ()
    description: str = ""

    def __post_init__(self) -> None:
        if not self.name:
            raise ValueError("A rule must have a name.")
        if not self.patterns:
            raise ValueError(f"Rule {self.name!r} must have at least one pattern.")
        if self.match is Match.AT_LEAST and not 1 <= self.threshold <= len(self.patterns):
            raise ValueError(
                f"Rule {self.name!r} needs a threshold between 1 and {len(self.patterns)}."
            )

    def evaluate(self, haystack: bytes, *, folded: bytes) -> RuleMatch | None:
        """Return a match if this rule's condition is met, otherwise ``None``.

        ``folded`` is the lower-cased buffer, computed once by the pack and passed
        in so a case-insensitive rule does not re-fold a large file per rule.
        """
        present = tuple(
            pattern.label
            for pattern in self.patterns
            if _present(pattern, haystack=haystack, folded=folded)
        )

        if self.match is Match.ALL:
            satisfied = len(present) == len(self.patterns)
        elif self.match is Match.AT_LEAST:
            satisfied = len(present) >= self.threshold
        else:
            satisfied = len(present) >= 1

        if not satisfied:
            return None
        return RuleMatch(name=self.name, tags=self.tags, matched_patterns=present)


def _present(pattern: Pattern, *, haystack: bytes, folded: bytes) -> bool:
    """Whether any form of ``pattern`` occurs in the buffer.

    A case-folded pattern searches the pre-folded buffer; a case-sensitive one
    searches the original. Folding the pattern but not the haystack - or the
    reverse - would quietly never match, so both are folded together or neither
    is.
    """
    target = folded if pattern.nocase else haystack
    return any(form in target for form in pattern.forms())


#: Default ceiling on how long one pack evaluation may run before it stops and
#: records that it did. Literal matching cannot backtrack, so this guards against
#: size alone - a very large pack over a very large buffer - not against a
#: runaway expression, which the engine cannot express.
DEFAULT_TIME_BUDGET_SECONDS = 5.0

#: The cap name recorded when the time budget stops an evaluation early.
TIME_BUDGET_CAP = "rule_time_budget"


@dataclass(frozen=True, slots=True)
class PackResult:
    """What a whole pack found in one buffer, and whether it finished."""

    matches: tuple[RuleMatch, ...]
    rules_evaluated: int
    rules_total: int
    caps_hit: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RulePack:
    """A versioned, ordered set of rules evaluated together.

    The version is the point of the type: it is recorded on every report a match
    lands in, so "what did rule X say" always has a "which version of X" beside
    it. Bumping it is how a changed pack becomes a re-triage rather than a silent
    difference between two reports.
    """

    version: str
    rules: tuple[Rule, ...] = ()

    def __post_init__(self) -> None:
        if not self.version:
            raise ValueError("A rule pack must have a version.")
        names = [rule.name for rule in self.rules]
        duplicates = sorted({name for name in names if names.count(name) > 1})
        if duplicates:
            raise ValueError(f"Rule pack has duplicate rule names: {duplicates}.")

    def evaluate(
        self, haystack: bytes, *, time_budget_seconds: float = DEFAULT_TIME_BUDGET_SECONDS
    ) -> PackResult:
        """Evaluate every rule against ``haystack`` under a wall-clock budget.

        The buffer is folded once, not once per case-insensitive rule. If the
        budget runs out the evaluation stops where it is and records the cap; the
        matches found so far are real and are kept, and the report says the pack
        did not finish rather than presenting a partial pass as a whole one.
        """
        folded = haystack.lower()
        deadline = time.monotonic() + time_budget_seconds

        matches: list[RuleMatch] = []
        evaluated = 0
        caps: list[str] = []

        for rule in self.rules:
            if time.monotonic() >= deadline:
                caps.append(TIME_BUDGET_CAP)
                break
            evaluated += 1
            match = rule.evaluate(haystack, folded=folded)
            if match is not None:
                matches.append(match)

        return PackResult(
            matches=tuple(matches),
            rules_evaluated=evaluated,
            rules_total=len(self.rules),
            caps_hit=tuple(caps),
        )


def tags_present(result: PackResult) -> tuple[str, ...]:
    """Every tag across the matched rules, de-duplicated and sorted."""
    return tuple(sorted({tag for match in result.matches for tag in match.tags}))
