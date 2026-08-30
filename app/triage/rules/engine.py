"""A small, deliberately weak pattern engine.

YARA is the obvious choice here and was not taken. It is a native library,
compiled into the worker, handed deliberately hostile bytes, with a rule
language whose evaluation cost is hard to bound. The isolation harness would
contain a fault, but every other parser in this project was chosen to be pure
Python precisely so that failures are exceptions rather than memory-safety
events, and a rule engine is the most attacker-facing code in the system.

The cost of that decision is real and is not glossed over: no external rule
ecosystem, and none of the expressiveness that makes YARA useful. What is left
is literal text and hex patterns combined with ``any``, ``all`` or a count.

**No regular expressions.** A pattern language with backtracking makes the
timeout the only defence against a crafted input, and "the analyzer was killed
after thirty seconds" is a much worse outcome than "this pack cannot express
that rule".

**Everything is validated at load.** An unknown pattern kind, an unknown
condition, a rule with no patterns, a duplicate name: each is refused rather
than ignored, because a silently dropped rule is a rule that quietly stops
working and nobody notices for a year.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.filetypes.base import FileType

#: How many occurrences of one pattern are recorded before the list is cut. A
#: pattern occurring ten thousand times says the same thing as one occurring
#: five times, at a thousandth of the size.
DEFAULT_MAX_HITS_PER_PATTERN = 8

_KNOWN_PATTERN_KEYS = frozenset({"text", "hex", "nocase", "wide", "label"})
_KNOWN_RULE_KEYS = frozenset({"name", "description", "patterns", "condition", "applies_to"})

ANY = "any"
ALL = "all"


class RulePackError(Exception):
    """A rule pack that cannot be trusted to mean what it says."""


@dataclass(frozen=True, slots=True)
class Pattern:
    """One literal to look for, and the label it is reported under."""

    label: str
    needles: tuple[bytes, ...]

    def find(self, data: bytes, limit: int) -> list[int]:
        """Offsets where this pattern occurs, up to ``limit`` of them."""
        offsets: list[int] = []
        for needle in self.needles:
            start = 0
            while len(offsets) < limit:
                position = data.find(needle, start)
                if position == -1:
                    break
                offsets.append(position)
                start = position + 1
        return sorted(offsets)[:limit]

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> Pattern:
        unknown = set(raw) - _KNOWN_PATTERN_KEYS
        if unknown:
            raise RulePackError(f"Unknown pattern key(s): {sorted(unknown)}.")

        if "hex" in raw:
            try:
                needle = bytes.fromhex(str(raw["hex"]))
            except ValueError as exc:
                raise RulePackError(f"Invalid hex pattern {raw['hex']!r}: {exc}") from exc
            if not needle:
                raise RulePackError("A hex pattern must not be empty.")
            return cls(label=str(raw.get("label", raw["hex"])), needles=(needle,))

        if "text" not in raw:
            raise RulePackError(f"A pattern needs 'text' or 'hex': {dict(raw)}.")

        text = str(raw["text"])
        if not text:
            raise RulePackError("A text pattern must not be empty.")

        variants: list[str] = [text]
        if raw.get("nocase"):
            # Two cases rather than a case-insensitive search: bytes.find has no
            # such mode, and folding the haystack would move every offset.
            variants = [text.lower(), text.upper(), text]

        needles: list[bytes] = []
        for variant in dict.fromkeys(variants):
            needles.append(variant.encode("utf-8"))
            if raw.get("wide"):
                needles.append(variant.encode("utf-16-le"))

        return cls(label=str(raw.get("label", text)), needles=tuple(needles))


@dataclass(frozen=True, slots=True)
class Rule:
    """One named pattern set, and how many of its patterns must hit."""

    name: str
    description: str
    patterns: tuple[Pattern, ...]

    #: How many patterns must match. ``any`` and ``all`` are spelled as numbers
    #: at load time, so evaluation has one code path.
    required: int

    #: File types this rule applies to; empty means all of them.
    applies_to: frozenset[FileType] = frozenset()

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> Rule:
        unknown = set(raw) - _KNOWN_RULE_KEYS
        if unknown:
            raise RulePackError(f"Unknown rule key(s): {sorted(unknown)}.")

        name = str(raw.get("name", "")).strip()
        if not name:
            raise RulePackError("Every rule needs a name.")

        description = str(raw.get("description", "")).strip()
        if not description:
            raise RulePackError(f"Rule {name!r} needs a description saying what it means.")

        patterns = tuple(Pattern.from_dict(entry) for entry in raw.get("patterns", []))
        if not patterns:
            raise RulePackError(f"Rule {name!r} has no patterns.")

        return cls(
            name=name,
            description=description,
            patterns=patterns,
            required=_required(raw.get("condition", ANY), len(patterns), name),
            applies_to=_file_types(raw.get("applies_to", []), name),
        )


@dataclass(frozen=True, slots=True)
class Match:
    """One rule that fired, and what fired it."""

    rule: str
    description: str
    hits: tuple[dict[str, Any], ...]
    truncated: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "description": self.description,
            "hits": [dict(hit) for hit in self.hits],
            "truncated": self.truncated,
        }


@dataclass(frozen=True, slots=True)
class RulePack:
    """A versioned set of rules, evaluated in declaration order."""

    version: str
    rules: tuple[Rule, ...]

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> RulePack:
        version = str(raw.get("version", "")).strip()
        if not version:
            raise RulePackError(
                "A rule pack needs a version; a match from an unversioned pack "
                "cannot be explained later."
            )

        rules = tuple(Rule.from_dict(entry) for entry in raw.get("rules", []))
        names = [rule.name for rule in rules]
        duplicates = {name for name in names if names.count(name) > 1}
        if duplicates:
            raise RulePackError(f"Rule pack contains duplicate rule names: {sorted(duplicates)}.")

        return cls(version=version, rules=rules)

    def evaluate(
        self,
        data: bytes,
        *,
        file_type: FileType | None = None,
        max_hits_per_pattern: int = DEFAULT_MAX_HITS_PER_PATTERN,
    ) -> list[Match]:
        """Every rule that fires on ``data``, in the order the pack declares them.

        Order is the pack's, not the match's: two runs over one sample then
        produce reports that compare equal.
        """
        matches: list[Match] = []

        for rule in self.rules:
            if rule.applies_to and file_type is not None and file_type not in rule.applies_to:
                continue

            hits: list[dict[str, Any]] = []
            hit_patterns = 0
            truncated = False

            for pattern in rule.patterns:
                offsets = pattern.find(data, max_hits_per_pattern + 1)
                if not offsets:
                    continue

                hit_patterns += 1
                if len(offsets) > max_hits_per_pattern:
                    truncated = True
                    offsets = offsets[:max_hits_per_pattern]
                hits.extend({"pattern": pattern.label, "offset": offset} for offset in offsets)

            if hit_patterns >= rule.required:
                matches.append(
                    Match(
                        rule=rule.name,
                        description=rule.description,
                        hits=tuple(sorted(hits, key=lambda hit: hit["offset"])),
                        truncated=truncated,
                    )
                )

        return matches


def load_pack(path: Path) -> RulePack:
    """Read a rule pack from a JSON file, naming the file in any failure."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RulePackError(f"Could not read rule pack {path}: {exc}") from exc

    try:
        return RulePack.from_dict(raw)
    except RulePackError as exc:
        raise RulePackError(f"Invalid rule pack {path}: {exc}") from exc


def _required(condition: Any, pattern_count: int, rule_name: str) -> int:
    """Turn a condition into the number of patterns that must hit."""
    if condition == ANY:
        return 1
    if condition == ALL:
        return pattern_count
    if isinstance(condition, Mapping) and set(condition) == {"count"}:
        count = int(condition["count"])
        if not 1 <= count <= pattern_count:
            raise RulePackError(
                f"Rule {rule_name!r} needs a count between 1 and {pattern_count}."
            )
        return count

    raise RulePackError(
        f"Rule {rule_name!r} has an unknown condition {condition!r}; "
        f"use 'any', 'all', or {{'count': n}}."
    )


def _file_types(values: Iterable[Any], rule_name: str) -> frozenset[FileType]:
    """Resolve declared file types, refusing anything unrecognised.

    A typo here would silently disable the rule for every file, which is the
    worst kind of failure: the pack still loads and the rule never fires.
    """
    known = {member.value: member for member in FileType}
    resolved: set[FileType] = set()

    for value in _as_sequence(values):
        name = str(value)
        if name not in known:
            raise RulePackError(f"Rule {rule_name!r} names an unknown file type {name!r}.")
        resolved.add(known[name])

    return frozenset(resolved)


def _as_sequence(values: Iterable[Any]) -> Sequence[Any]:
    if isinstance(values, str):
        raise RulePackError("'applies_to' must be a list of file types, not a string.")
    return list(values)
