"""Phase 9.2 - a rule pack, and why this one is not YARA.

YARA is the obvious choice and was not chosen. It is a native library compiled
into the worker, handed deliberately hostile bytes, and its rule language
includes constructs whose cost is hard to bound. The isolation harness would
contain a fault, but this project has preferred pure Python everywhere a parser
touches attacker input, and a rule engine is the most attacker-facing code in
the system.

So the engine here is small and deliberately weak: literal text and hex
patterns, matched over a bounded window of the file, combined with `any`, `all`
or a count. No regular expressions, because a pattern language with
backtracking makes the timeout the only defence against a crafted input, and no
external rule ecosystem, which is the real cost of this decision and is written
down rather than glossed over.

What the pack buys is what matters here: rules are data, they are versioned, and
the version lands on every report beside the matches, so a match found today can
still be explained a year from now.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.triage.rules.engine import (
    Rule,
    RulePack,
    RulePackError,
    load_pack,
)

pytestmark = pytest.mark.unit


def _pack(rules: list[dict[str, object]], version: str = "test-1") -> RulePack:
    return RulePack.from_dict({"version": version, "rules": rules})


class TestPackLoading:
    def test_a_pack_carries_a_version(self) -> None:
        pack = _pack([], version="2024-07")

        assert pack.version == "2024-07"

    def test_a_pack_without_a_version_is_refused(self) -> None:
        """A match from an unversioned pack cannot be explained later."""
        with pytest.raises(RulePackError, match="version"):
            RulePack.from_dict({"rules": []})

    def test_a_rule_without_patterns_is_refused(self) -> None:
        with pytest.raises(RulePackError, match="pattern"):
            _pack([{"name": "empty", "description": "d", "patterns": []}])

    def test_two_rules_with_one_name_are_refused(self) -> None:
        """Rule names key the matches in a report, so duplicates would overwrite."""
        rule = {"name": "same", "description": "d", "patterns": [{"text": "a"}]}

        with pytest.raises(RulePackError, match="duplicate"):
            _pack([rule, dict(rule)])

    def test_an_unknown_pattern_kind_is_refused(self) -> None:
        """A silently ignored pattern is a rule that quietly stops working."""
        with pytest.raises(RulePackError, match="pattern"):
            _pack([{"name": "r", "description": "d", "patterns": [{"regex": "a.*b"}]}])

    def test_an_unknown_condition_is_refused(self) -> None:
        with pytest.raises(RulePackError, match="condition"):
            _pack(
                [
                    {
                        "name": "r",
                        "description": "d",
                        "patterns": [{"text": "a"}],
                        "condition": "most",
                    }
                ]
            )

    def test_a_pack_can_be_loaded_from_a_file(self, tmp_path: Path) -> None:
        path = tmp_path / "pack.json"
        path.write_text(
            json.dumps(
                {
                    "version": "file-1",
                    "rules": [
                        {"name": "r", "description": "d", "patterns": [{"text": "needle"}]}
                    ],
                }
            )
        )

        pack = load_pack(path)

        assert pack.version == "file-1"
        assert [rule.name for rule in pack.rules] == ["r"]

    def test_a_malformed_file_is_refused_with_its_path(self, tmp_path: Path) -> None:
        path = tmp_path / "pack.json"
        path.write_text("{ not json")

        with pytest.raises(RulePackError, match=r"pack\.json"):
            load_pack(path)


class TestMatching:
    def test_a_text_pattern_matches_and_reports_its_offset(self) -> None:
        pack = _pack([{"name": "r", "description": "d", "patterns": [{"text": "needle"}]}])

        matches = pack.evaluate(b"hay hay needle hay")

        assert matches[0].rule == "r"
        assert matches[0].hits[0]["offset"] == 8

    def test_a_text_pattern_can_ignore_case(self) -> None:
        pack = _pack(
            [
                {
                    "name": "r",
                    "description": "d",
                    "patterns": [{"text": "NEEDLE", "nocase": True}],
                }
            ]
        )

        assert pack.evaluate(b"a needle here")

    def test_case_matters_by_default(self) -> None:
        pack = _pack([{"name": "r", "description": "d", "patterns": [{"text": "NEEDLE"}]}])

        assert pack.evaluate(b"a needle here") == []

    def test_a_hex_pattern_matches_bytes(self) -> None:
        pack = _pack([{"name": "r", "description": "d", "patterns": [{"hex": "4d5a9000"}]}])

        matches = pack.evaluate(b"\x00\x00MZ\x90\x00rest")

        assert matches[0].hits[0]["offset"] == 2

    def test_a_utf16_pattern_matches_wide_text(self) -> None:
        """Windows binaries keep most of their interesting text this way."""
        pack = _pack(
            [{"name": "r", "description": "d", "patterns": [{"text": "cmd.exe", "wide": True}]}]
        )

        assert pack.evaluate("run cmd.exe now".encode("utf-16-le"))

    def test_any_is_the_default_condition(self) -> None:
        pack = _pack(
            [
                {
                    "name": "r",
                    "description": "d",
                    "patterns": [{"text": "alpha"}, {"text": "beta"}],
                }
            ]
        )

        assert pack.evaluate(b"only alpha here")

    def test_all_requires_every_pattern(self) -> None:
        rule = {
            "name": "r",
            "description": "d",
            "condition": "all",
            "patterns": [{"text": "alpha"}, {"text": "beta"}],
        }
        pack = _pack([rule])

        assert pack.evaluate(b"only alpha here") == []
        assert pack.evaluate(b"alpha and beta") != []

    def test_a_count_condition_requires_that_many_patterns(self) -> None:
        pack = _pack(
            [
                {
                    "name": "r",
                    "description": "d",
                    "condition": {"count": 2},
                    "patterns": [{"text": "a1"}, {"text": "b2"}, {"text": "c3"}],
                }
            ]
        )

        assert pack.evaluate(b"a1 only") == []
        assert pack.evaluate(b"a1 and c3") != []

    def test_a_match_names_which_patterns_hit(self) -> None:
        """Evidence again: the rule fired, and here is what fired it."""
        pack = _pack(
            [
                {
                    "name": "r",
                    "description": "d",
                    "patterns": [{"text": "alpha"}, {"text": "beta"}],
                }
            ]
        )

        match = pack.evaluate(b"alpha and beta")[0]

        assert {hit["pattern"] for hit in match.hits} == {"alpha", "beta"}

    def test_repeated_occurrences_are_bounded(self) -> None:
        """A pattern occurring ten thousand times must not fill the report."""
        pack = _pack([{"name": "r", "description": "d", "patterns": [{"text": "ab"}]}])

        match = pack.evaluate(b"ab" * 10_000, max_hits_per_pattern=5)[0]

        assert len(match.hits) == 5
        assert match.truncated is True

    def test_the_rule_description_travels_with_the_match(self) -> None:
        pack = _pack(
            [{"name": "r", "description": "why this matters", "patterns": [{"text": "x1"}]}]
        )

        assert pack.evaluate(b"x1").pop().description == "why this matters"


class TestFileTypeScope:
    def test_a_rule_can_be_limited_to_file_types(self) -> None:
        from app.filetypes.base import FileType

        pack = _pack(
            [
                {
                    "name": "r",
                    "description": "d",
                    "applies_to": ["ole", "ooxml"],
                    "patterns": [{"text": "AutoOpen"}],
                }
            ]
        )

        assert pack.evaluate(b"AutoOpen", file_type=FileType.OLE)
        assert pack.evaluate(b"AutoOpen", file_type=FileType.PE) == []

    def test_an_unscoped_rule_applies_everywhere(self) -> None:
        from app.filetypes.base import FileType

        pack = _pack([{"name": "r", "description": "d", "patterns": [{"text": "x1"}]}])

        assert pack.evaluate(b"x1", file_type=FileType.PE)
        assert pack.evaluate(b"x1", file_type=FileType.UNKNOWN)

    def test_an_unknown_file_type_in_a_rule_is_refused(self) -> None:
        """A typo would silently disable the rule for every file."""
        with pytest.raises(RulePackError, match="file type"):
            _pack(
                [
                    {
                        "name": "r",
                        "description": "d",
                        "applies_to": ["exe"],
                        "patterns": [{"text": "x"}],
                    }
                ]
            )


class TestDefaultPack:
    def test_the_default_pack_loads_and_is_versioned(self) -> None:
        from app.triage.rules.default_pack import default_pack

        pack = default_pack()

        assert pack.version
        assert pack.rules

    def test_every_default_rule_has_a_description(self) -> None:
        """A rule that fires and cannot say why is noise in a report."""
        from app.triage.rules.default_pack import default_pack

        for rule in default_pack().rules:
            assert rule.description.strip()

    def test_no_default_rule_names_a_verdict(self) -> None:
        from app.triage.rules.default_pack import default_pack

        text = " ".join(
            f"{rule.name} {rule.description}" for rule in default_pack().rules
        ).lower()

        for word in ("malicious", "benign", "clean", "verdict", "trojan"):
            assert word not in text

    def test_the_default_pack_matches_something_it_should(self) -> None:
        from app.triage.rules.default_pack import default_pack

        matches = default_pack().evaluate(b'powershell.exe -EncodedCommand SQBFAFgA')

        assert [match.rule for match in matches] == ["encoded_powershell_command"]

    def test_the_default_pack_leaves_an_ordinary_file_alone(self) -> None:
        """A pack that fires on everything is a pack nobody reads."""
        from app.triage.rules.default_pack import default_pack
        from tests.corpus import minimal_pe

        assert default_pack().evaluate(minimal_pe()) == []


class TestRuleShape:
    def test_a_rule_is_immutable(self) -> None:
        rule = _pack([{"name": "r", "description": "d", "patterns": [{"text": "a"}]}]).rules[0]

        with pytest.raises(AttributeError):
            rule.name = "other"  # type: ignore[misc]

    def test_rules_keep_their_declared_order(self) -> None:
        """Reports list matches in pack order, so two runs compare equal."""
        pack = _pack(
            [
                {"name": "b", "description": "d", "patterns": [{"text": "x1"}]},
                {"name": "a", "description": "d", "patterns": [{"text": "x1"}]},
            ]
        )

        assert [match.rule for match in pack.evaluate(b"x1")] == ["b", "a"]

    def test_a_rule_can_be_built_directly(self) -> None:
        rule = Rule.from_dict({"name": "r", "description": "d", "patterns": [{"text": "a"}]})

        assert rule.name == "r"
