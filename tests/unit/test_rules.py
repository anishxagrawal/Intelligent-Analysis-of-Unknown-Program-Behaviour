"""v9 phase 2 - the internal rule engine and the pack it evaluates.

These tests hold two lines at once. The arithmetic: a pattern is found or it is
not, a condition is met or it is not, a cap is recorded when a budget runs out.
And the boundary: a rule tags what is present and never judges it, no rule names
a packer, and no verdict vocabulary reaches a report.

The engine matches literal bytes, so the tests use literal bytes. There is no
regular expression to exercise because the engine cannot express one, which is
the safety property the whole design is built around.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.triage.analyzers.rules import (
    SCAN_WINDOW_CAP,
    RuleMatchAnalyzer,
)
from app.triage.base import Findings
from app.triage.rules.engine import (
    TIME_BUDGET_CAP,
    Match,
    Pattern,
    Rule,
    RulePack,
    tags_present,
)
from app.triage.rules.pack import DEFAULT_RULE_PACK, RULE_PACK_VERSION

pytestmark = pytest.mark.unit


# -- Pattern -----------------------------------------------------------------


class TestPattern:
    def test_a_pattern_needs_a_label_and_a_value(self) -> None:
        with pytest.raises(ValueError):
            Pattern("", b"x")
        with pytest.raises(ValueError):
            Pattern("empty", b"")

    def test_a_plain_pattern_has_one_form(self) -> None:
        assert Pattern("p", b"abc").forms() == (b"abc",)

    def test_nocase_folds_the_pattern(self) -> None:
        assert Pattern("p", b"ABC", nocase=True).forms() == (b"abc",)

    def test_wide_adds_the_utf16le_form(self) -> None:
        forms = Pattern("p", b"ab", wide=True).forms()
        assert forms == (b"ab", b"a\x00b\x00")


# -- Rule --------------------------------------------------------------------


def _fold(data: bytes) -> bytes:
    return data.lower()


class TestRule:
    def test_a_rule_needs_a_name_and_a_pattern(self) -> None:
        with pytest.raises(ValueError):
            Rule(name="", patterns=(Pattern("p", b"x"),))
        with pytest.raises(ValueError):
            Rule(name="r", patterns=())

    def test_at_least_threshold_must_be_in_range(self) -> None:
        with pytest.raises(ValueError):
            Rule(
                name="r",
                patterns=(Pattern("a", b"a"), Pattern("b", b"b")),
                match=Match.AT_LEAST,
                threshold=3,
            )

    def test_any_matches_when_one_pattern_is_present(self) -> None:
        rule = Rule(
            name="r",
            patterns=(Pattern("a", b"aaa"), Pattern("b", b"bbb")),
            match=Match.ANY,
        )
        data = b"....aaa...."
        result = rule.evaluate(data, folded=_fold(data))

        assert result is not None
        assert result.matched_patterns == ("a",)

    def test_all_needs_every_pattern(self) -> None:
        rule = Rule(
            name="r",
            patterns=(Pattern("a", b"aaa"), Pattern("b", b"bbb")),
            match=Match.ALL,
        )
        assert rule.evaluate(b"aaa only", folded=_fold(b"aaa only")) is None

        data = b"aaa and bbb"
        result = rule.evaluate(data, folded=_fold(data))
        assert result is not None
        assert set(result.matched_patterns) == {"a", "b"}

    def test_at_least_counts_present_patterns(self) -> None:
        rule = Rule(
            name="r",
            patterns=(Pattern("a", b"a1"), Pattern("b", b"b2"), Pattern("c", b"c3")),
            match=Match.AT_LEAST,
            threshold=2,
        )
        assert rule.evaluate(b"a1 only", folded=_fold(b"a1 only")) is None

        data = b"a1 and b2"
        assert rule.evaluate(data, folded=_fold(data)) is not None

    def test_nocase_matches_regardless_of_case(self) -> None:
        rule = Rule(name="r", patterns=(Pattern("p", b"Power", nocase=True),))
        data = b"start POWERshell go"
        assert rule.evaluate(data, folded=_fold(data)) is not None

    def test_a_case_sensitive_pattern_respects_case(self) -> None:
        rule = Rule(name="r", patterns=(Pattern("p", b"Power"),))
        assert rule.evaluate(b"powershell", folded=_fold(b"powershell")) is None

    def test_wide_matches_utf16le_text(self) -> None:
        rule = Rule(name="r", patterns=(Pattern("p", b"cmd", wide=True),))
        data = b"c\x00m\x00d\x00"
        assert rule.evaluate(data, folded=_fold(data)) is not None


# -- RulePack ----------------------------------------------------------------


class TestRulePack:
    def test_a_pack_needs_a_version(self) -> None:
        with pytest.raises(ValueError):
            RulePack(version="")

    def test_duplicate_rule_names_are_refused(self) -> None:
        rule = Rule(name="dup", patterns=(Pattern("p", b"x"),))
        with pytest.raises(ValueError):
            RulePack(version="1", rules=(rule, rule))

    def test_it_collects_the_rules_that_match(self) -> None:
        pack = RulePack(
            version="1",
            rules=(
                Rule(name="has_a", patterns=(Pattern("a", b"aaa"),), tags=("t1",)),
                Rule(name="has_z", patterns=(Pattern("z", b"zzz"),), tags=("t2",)),
            ),
        )
        result = pack.evaluate(b"....aaa....")

        assert result.rules_total == 2
        assert result.rules_evaluated == 2
        assert [m.name for m in result.matches] == ["has_a"]
        assert tags_present(result) == ("t1",)

    def test_the_time_budget_stops_evaluation_and_records_the_cap(self) -> None:
        # A budget of zero means the first budget check trips before any rule.
        pack = RulePack(
            version="1",
            rules=(Rule(name="r", patterns=(Pattern("p", b"x"),)),),
        )
        result = pack.evaluate(b"x", time_budget_seconds=0.0)

        assert TIME_BUDGET_CAP in result.caps_hit
        assert result.rules_evaluated == 0


# -- The shipped pack --------------------------------------------------------


class TestShippedPack:
    def test_the_pack_has_a_version_and_rules(self) -> None:
        assert DEFAULT_RULE_PACK.version == RULE_PACK_VERSION
        assert DEFAULT_RULE_PACK.rules

    def test_a_pe_dos_stub_is_recognised(self) -> None:
        data = b"MZ" + b"\x00" * 60 + b"This program cannot be run in DOS mode\r\n"
        result = DEFAULT_RULE_PACK.evaluate(data)

        assert "pe_dos_stub" in {m.name for m in result.matches}
        assert "pe_marker" in tags_present(result)

    def test_a_wide_powershell_launch_is_recognised(self) -> None:
        data = "powershell -EncodedCommand ZWNo".encode("utf-16-le")
        result = DEFAULT_RULE_PACK.evaluate(data)

        names = {m.name for m in result.matches}
        assert "powershell_encoded_command" in names

    def test_no_shipped_rule_names_a_packer_or_judges(self) -> None:
        """The boundary: descriptive tags only, no verdict, no packer name."""
        text = repr(
            [
                (rule.name, rule.tags, rule.description)
                for rule in DEFAULT_RULE_PACK.rules
            ]
        ).lower()
        for word in ("malicious", "benign", "clean", "infected", "verdict", "score"):
            assert word not in text


# -- The analyzer over files -------------------------------------------------


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> dict[str, object]:
    output = RuleMatchAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    assert isinstance(output, Findings)
    return dict(output.features)


class TestRuleMatchAnalyzer:
    def test_it_is_universal(self) -> None:
        assert RuleMatchAnalyzer().name == "rule_match"
        assert RuleMatchAnalyzer().applies_to is None

    def test_it_reports_the_pack_version_even_with_no_matches(
        self, tmp_path: Path
    ) -> None:
        features = _analyse(tmp_path, b"nothing interesting here")

        assert features["rule_pack_version"] == RULE_PACK_VERSION
        assert features["match_count"] == 0
        assert features["matched_rules"] == []

    def test_it_reports_matches_with_tags(self, tmp_path: Path) -> None:
        data = b"This program cannot be run in DOS mode"
        features = _analyse(tmp_path, data)

        assert features["match_count"] >= 1
        assert "pe_marker" in features["tags"]

    def test_a_file_larger_than_the_window_records_the_cap(self, tmp_path: Path) -> None:
        output = RuleMatchAnalyzer(max_scan_bytes=8).analyze(
            _write(tmp_path, b"0123456789abcdef")
        )
        assert isinstance(output, Findings)

        assert SCAN_WINDOW_CAP in output.caps_hit
        assert output.features["scanned_bytes"] == 8
        assert output.features["file_size"] == 16

    def test_no_verdict_vocabulary_reaches_the_features(self, tmp_path: Path) -> None:
        data = b"powershell -EncodedCommand cmd.exe /c URLDownloadToFile"
        text = repr(_analyse(tmp_path, data)).lower()

        for word in ("malicious", "benign", "clean", "infected", "verdict", "score"):
            assert word not in text
