"""Phase 6.1 - the vocabulary static triage records its findings in.

These tests are about honesty rather than about analysis. Every one of them
exists to make some dishonest record impossible to write: a failure that carries
no reason, a truncated result that does not say it was truncated, or a report
that calls itself complete when an analyzer died.
"""

from __future__ import annotations

import pytest

from app.triage.base import (
    AnalyzerResult,
    AnalyzerStatus,
    TriageReport,
    TriageStatus,
)

pytestmark = pytest.mark.unit


class TestAnalyzerResult:
    def test_ok_carries_features_and_no_reason(self) -> None:
        result = AnalyzerResult.ok("entropy", {"shannon": 7.5})

        assert result.status is AnalyzerStatus.OK
        assert result.features == {"shannon": 7.5}
        assert result.reason is None
        assert result.caps_hit == ()

    def test_failed_carries_a_reason_and_no_features(self) -> None:
        result = AnalyzerResult.failed("pe", "timed out after 30s")

        assert result.status is AnalyzerStatus.FAILED
        assert result.reason == "timed out after 30s"
        assert result.features == {}

    def test_skipped_carries_a_reason(self) -> None:
        result = AnalyzerResult.skipped("pe", "file type is elf")

        assert result.status is AnalyzerStatus.SKIPPED
        assert result.reason == "file type is elf"

    def test_a_failure_without_a_reason_is_refused(self) -> None:
        """A failure with no reason is worse than no record at all.

        It says something went wrong and refuses to say what, which is exactly
        the shape of evidence this project exists to argue against.
        """
        with pytest.raises(ValueError, match="reason"):
            AnalyzerResult(name="pe", status=AnalyzerStatus.FAILED)

    def test_a_skip_without_a_reason_is_refused(self) -> None:
        with pytest.raises(ValueError, match="reason"):
            AnalyzerResult(name="pe", status=AnalyzerStatus.SKIPPED)

    def test_an_unnamed_result_is_refused(self) -> None:
        with pytest.raises(ValueError, match="name"):
            AnalyzerResult.ok("", {})

    def test_cap_hits_are_recorded_on_the_result(self) -> None:
        result = AnalyzerResult.ok("strings", {"count": 1000}, caps_hit=("max_strings",))

        assert result.caps_hit == ("max_strings",)
        assert result.truncated is True

    def test_a_result_without_cap_hits_is_not_truncated(self) -> None:
        assert AnalyzerResult.ok("strings", {"count": 3}).truncated is False

    def test_results_are_immutable(self) -> None:
        result = AnalyzerResult.ok("entropy", {"shannon": 1.0})

        with pytest.raises(AttributeError):
            result.status = AnalyzerStatus.FAILED  # type: ignore[misc]


DIGEST = "a" * 64


def _report(*results: AnalyzerResult) -> TriageReport:
    return TriageReport.from_results(sha256=DIGEST, analyzer_version="1", results=results)


class TestTriageReport:
    def test_all_ok_is_complete(self) -> None:
        report = _report(
            AnalyzerResult.ok("size", {"size_bytes": 10}),
            AnalyzerResult.ok("entropy", {"shannon": 1.0}),
        )

        assert report.status is TriageStatus.COMPLETE

    def test_one_failure_makes_the_report_partial(self) -> None:
        """A partial report is still a useful report.

        The alternative - discarding everything because one analyzer died -
        throws away evidence that was gathered correctly, and hides which part
        broke.
        """
        report = _report(
            AnalyzerResult.ok("size", {"size_bytes": 10}),
            AnalyzerResult.failed("pe", "parser crashed"),
        )

        assert report.status is TriageStatus.PARTIAL
        assert report.failed_analyzers == ("pe",)

    def test_every_analyzer_failing_makes_the_report_failed(self) -> None:
        report = _report(
            AnalyzerResult.failed("size", "unreadable"),
            AnalyzerResult.failed("entropy", "unreadable"),
        )

        assert report.status is TriageStatus.FAILED

    def test_a_skip_does_not_degrade_the_report(self) -> None:
        """Skipping is a decision, not a failure.

        A PE analyzer declining an ELF file has behaved correctly, and a report
        that called itself partial because of it would cry wolf on every file.
        """
        report = _report(
            AnalyzerResult.ok("size", {"size_bytes": 10}),
            AnalyzerResult.skipped("pe", "file type is elf"),
        )

        assert report.status is TriageStatus.COMPLETE

    def test_a_report_with_no_results_is_failed(self) -> None:
        assert _report().status is TriageStatus.FAILED

    def test_status_results_narrows_what_the_status_is_derived_from(self) -> None:
        """Reputation is recorded but does not rescue a failed content analysis.

        The reputation lookup succeeds by hash even when every content analyzer
        failed, so it is in ``results`` but excluded from ``status_results`` - and
        the report is still failed, because nothing was learned from the sample.
        """
        content = [AnalyzerResult.failed("pe", "unreadable")]
        report = TriageReport.from_results(
            sha256=DIGEST,
            analyzer_version="1",
            results=[*content, AnalyzerResult.ok("reputation", {"allowlisted": False})],
            status_results=content,
        )

        assert report.status is TriageStatus.FAILED
        # Recorded all the same, so the reputation answer is not lost.
        assert "reputation" in report.features

    def test_features_are_namespaced_by_analyzer(self) -> None:
        """Flat merging would let two analyzers silently overwrite each other."""
        report = _report(
            AnalyzerResult.ok("size", {"size_bytes": 10}),
            AnalyzerResult.ok("entropy", {"shannon": 7.9}),
        )

        assert report.features == {
            "size": {"size_bytes": 10},
            "entropy": {"shannon": 7.9},
        }

    def test_failed_analyzers_contribute_no_features(self) -> None:
        report = _report(
            AnalyzerResult.ok("size", {"size_bytes": 10}),
            AnalyzerResult.failed("pe", "parser crashed"),
        )

        assert "pe" in report.features
        assert report.features["pe"] == {}

    def test_cap_hits_are_collected_across_analyzers(self) -> None:
        report = _report(
            AnalyzerResult.ok("strings", {}, caps_hit=("max_strings",)),
            AnalyzerResult.ok("archive", {}, caps_hit=("max_entries", "max_depth")),
        )

        # Qualified by analyzer and sorted, so two runs of the same sample
        # produce byte-identical reports.
        assert report.caps_hit == (
            "archive:max_depth",
            "archive:max_entries",
            "strings:max_strings",
        )

    def test_the_report_records_which_analyzer_version_produced_it(self) -> None:
        """Without this, a stored report cannot be replayed or invalidated."""
        report = _report(AnalyzerResult.ok("size", {"size_bytes": 1}))

        assert report.analyzer_version == "1"
        assert report.sha256 == DIGEST

    def test_no_verdict_vocabulary_appears_in_the_status_names(self) -> None:
        """AC-41 in miniature, enforced from the first commit of Stage 2."""
        forbidden = {"clean", "malicious", "benign", "safe", "infected"}
        assert not forbidden & {status.value for status in TriageStatus}
        assert not forbidden & {status.value for status in AnalyzerStatus}
