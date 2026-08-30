"""Phase 9.2 - running a rule pack against a sample.

The engine is tested separately; this is about the analyzer around it. Three
things matter here: the pack version reaches the report, the scan is bounded,
and a match carries enough to be checked against the file by hand.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.rules import RuleMatchAnalyzer
from app.triage.base import Findings
from app.triage.rules.engine import RulePack

pytestmark = pytest.mark.unit


def _pack() -> RulePack:
    return RulePack.from_dict(
        {
            "version": "test-9",
            "rules": [
                {
                    "name": "finds_needle",
                    "description": "the fixture pattern",
                    "patterns": [{"text": "needle"}],
                },
                {
                    "name": "document_only",
                    "description": "a rule scoped to documents",
                    "applies_to": ["ole"],
                    "patterns": [{"text": "needle"}],
                },
            ],
        }
    )


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> Findings:
    analyzer = RuleMatchAnalyzer(pack=_pack(), **kwargs)  # type: ignore[arg-type]
    output = analyzer.analyze(_write(tmp_path, data))
    assert isinstance(output, Findings)
    return output


class TestIdentity:
    def test_it_runs_on_every_file_type(self) -> None:
        assert RuleMatchAnalyzer().applies_to is None
        assert RuleMatchAnalyzer().name == "rule_matches"

    def test_it_uses_the_built_in_pack_by_default(self) -> None:
        from app.triage.rules.default_pack import DEFAULT_PACK_VERSION

        assert RuleMatchAnalyzer().pack.version == DEFAULT_PACK_VERSION


class TestMatching:
    def test_a_match_is_reported_with_the_pack_version(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, b"a needle here").features

        assert features["rule_pack_version"] == "test-9"
        assert features["match_count"] == 1
        assert features["matches"][0]["rule"] == "finds_needle"

    def test_a_match_carries_its_offsets_and_description(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, b"xx needle").features

        match = features["matches"][0]
        assert match["hits"][0]["offset"] == 3
        assert match["description"] == "the fixture pattern"

    def test_a_file_matching_nothing_reports_nothing_rather_than_failing(
        self, tmp_path: Path
    ) -> None:
        features = _analyse(tmp_path, b"nothing of interest").features

        assert features["match_count"] == 0
        assert features["matches"] == []

    def test_rules_scoped_to_other_file_types_do_not_fire(self, tmp_path: Path) -> None:
        """The analyzer knows what the file is, so a scoped rule can be skipped."""
        features = _analyse(tmp_path, b"a needle here", file_type=FileType.PE).features

        assert [match["rule"] for match in features["matches"]] == ["finds_needle"]

    def test_a_scoped_rule_fires_for_its_own_type(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, b"a needle here", file_type=FileType.OLE).features

        assert [match["rule"] for match in features["matches"]] == [
            "finds_needle",
            "document_only",
        ]

    def test_the_rules_evaluated_count_is_reported(self, tmp_path: Path) -> None:
        """"Nothing matched" means little without knowing how much was asked.

        One rule rather than two: the analyzer was given no file type, so it
        scans as ``unknown`` and the document-scoped rule does not apply. A rule
        written for Office documents firing on a file whose type nobody
        established would be a match made out of ignorance.
        """
        features = _analyse(tmp_path, b"nothing").features

        assert features["rules_evaluated"] == 1


class TestBounds:
    def test_the_scan_is_bounded(self, tmp_path: Path) -> None:
        data = b"\x00" * 8192 + b"needle"

        output = _analyse(tmp_path, data, max_scan_bytes=1024)

        assert output.features["match_count"] == 0
        assert output.caps_hit == ("max_scan_bytes",)
        assert output.features["scanned_bytes"] == 1024

    def test_an_unbounded_scan_records_no_caps(self, tmp_path: Path) -> None:
        output = _analyse(tmp_path, b"needle")

        assert output.caps_hit == ()

    def test_an_empty_file_is_not_an_error(self, tmp_path: Path) -> None:
        assert _analyse(tmp_path, b"").features["match_count"] == 0


class TestBoundary:
    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        features = _analyse(tmp_path, b"needle").features

        assert json.loads(json.dumps(features))["match_count"] == 1

    def test_no_sample_bytes_beyond_offsets_reach_the_report(self, tmp_path: Path) -> None:
        """A match says where, not what: the file is the record of what."""
        features = _analyse(tmp_path, b"SECRETneedleSECRET").features

        assert "SECRET" not in repr(features)

    def test_nothing_in_the_output_judges_the_file(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, b"needle").features

        text = repr(features).lower()
        for word in ("malicious", "benign", "clean", "verdict", "threat"):
            assert word not in text
