"""Phase 6.4 - analyzers run in a child process, and misbehaviour stays there.

This is the phase the rest of Stage 2 leans on. Every later version hands
attacker-controlled bytes to a parser, and malformed-input faults in binary
parsers are a known class of bug. The assumption from here on is that any
analyzer can hang, crash or allocate without bound, and that none of those may
reach the worker.

The tests are slow by nature: they start processes and wait for timeouts. They
are worth the seconds, because the alternative is trusting that this works.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.base import AnalyzerStatus
from app.triage.isolation import IsolationLimits, run_analyzers_isolated
from app.triage.registry import AnalyzerRegistry
from tests.fakes import (
    CappedAnalyzer,
    CrashingAnalyzer,
    GreedyAnalyzer,
    HangingAnalyzer,
    PeOnlyAnalyzer,
    RaisingAnalyzer,
    WellBehavedAnalyzer,
)

pytestmark = pytest.mark.unit

#: Short, because these tests wait for it. Long enough that an ordinarily slow
#: process start is not mistaken for a hang.
FAST = IsolationLimits(timeout_seconds=5.0)


@pytest.fixture
def sample_file(tmp_path: Path) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"MZ" + b"\x00" * 62)
    return path


class TestOrdinaryRuns:
    def test_results_come_back_from_the_child(self, sample_file: Path) -> None:
        registry = AnalyzerRegistry([WellBehavedAnalyzer(value=7)])

        results = run_analyzers_isolated(registry, sample_file, FileType.PE, FAST)

        assert len(results) == 1
        assert results[0].status is AnalyzerStatus.OK
        assert results[0].features["value"] == 7
        assert results[0].features["size_bytes"] == 64

    def test_analysis_does_not_happen_in_the_calling_process(self, sample_file: Path) -> None:
        """The whole point. If this ever passes trivially, isolation is gone."""
        registry = AnalyzerRegistry([WellBehavedAnalyzer()])

        result = run_analyzers_isolated(registry, sample_file, FileType.PE, FAST)[0]

        assert result.features["pid"] != os.getpid()

    def test_several_analyzers_share_one_child(self, sample_file: Path) -> None:
        """Process start is expensive, so the batch pays for it once."""
        registry = AnalyzerRegistry(
            [WellBehavedAnalyzer("first"), WellBehavedAnalyzer("second")]
        )

        results = run_analyzers_isolated(registry, sample_file, FileType.PE, FAST)

        assert [result.name for result in results] == ["first", "second"]
        assert results[0].features["pid"] == results[1].features["pid"]

    def test_inapplicable_analyzers_are_skipped_without_starting_anything(
        self, sample_file: Path
    ) -> None:
        registry = AnalyzerRegistry([PeOnlyAnalyzer()])

        results = run_analyzers_isolated(registry, sample_file, FileType.ELF, FAST)

        assert results[0].status is AnalyzerStatus.SKIPPED

    def test_declared_caps_survive_the_process_boundary(self, sample_file: Path) -> None:
        registry = AnalyzerRegistry([CappedAnalyzer()])

        result = run_analyzers_isolated(registry, sample_file, FileType.PE, FAST)[0]

        assert result.caps_hit == ("max_items",)

    def test_an_empty_selection_produces_an_empty_result_list(self, sample_file: Path) -> None:
        results = run_analyzers_isolated(AnalyzerRegistry([]), sample_file, FileType.PE, FAST)

        assert results == []


class TestMisbehaviour:
    def test_an_exception_in_the_child_becomes_a_recorded_failure(
        self, sample_file: Path
    ) -> None:
        registry = AnalyzerRegistry([RaisingAnalyzer(message="malformed header")])

        result = run_analyzers_isolated(registry, sample_file, FileType.PE, FAST)[0]

        assert result.status is AnalyzerStatus.FAILED
        assert result.reason is not None
        assert "ValueError" in result.reason
        assert "malformed header" in result.reason

    def test_a_hanging_analyzer_is_killed_at_the_timeout(self, sample_file: Path) -> None:
        registry = AnalyzerRegistry([HangingAnalyzer(seconds=120)])
        limits = IsolationLimits(timeout_seconds=1.0)

        results = run_analyzers_isolated(registry, sample_file, FileType.PE, limits)

        assert results[0].status is AnalyzerStatus.FAILED
        assert "timed out" in (results[0].reason or "")

    def test_a_hang_does_not_cost_the_analyzers_after_it(self, sample_file: Path) -> None:
        """A stuck parser must cost one analyzer, not the whole report."""
        registry = AnalyzerRegistry(
            [
                WellBehavedAnalyzer("before"),
                HangingAnalyzer(seconds=120),
                WellBehavedAnalyzer("after"),
            ]
        )
        limits = IsolationLimits(timeout_seconds=1.0)

        results = run_analyzers_isolated(registry, sample_file, FileType.PE, limits)

        assert [result.status for result in results] == [
            AnalyzerStatus.OK,
            AnalyzerStatus.FAILED,
            AnalyzerStatus.OK,
        ]

    def test_a_crash_becomes_a_recorded_failure(self, sample_file: Path) -> None:
        registry = AnalyzerRegistry([CrashingAnalyzer(exit_code=3)])

        result = run_analyzers_isolated(registry, sample_file, FileType.PE, FAST)[0]

        assert result.status is AnalyzerStatus.FAILED
        assert "child process" in (result.reason or "")

    def test_a_crash_does_not_cost_the_analyzers_after_it(self, sample_file: Path) -> None:
        registry = AnalyzerRegistry([CrashingAnalyzer(), WellBehavedAnalyzer("after")])

        results = run_analyzers_isolated(registry, sample_file, FileType.PE, FAST)

        assert results[0].status is AnalyzerStatus.FAILED
        assert results[1].status is AnalyzerStatus.OK
        assert results[1].features["value"] == 1

    def test_the_calling_process_survives_everything(self, sample_file: Path) -> None:
        registry = AnalyzerRegistry(
            [CrashingAnalyzer(), HangingAnalyzer(seconds=120), RaisingAnalyzer()]
        )
        limits = IsolationLimits(timeout_seconds=1.0)

        results = run_analyzers_isolated(registry, sample_file, FileType.PE, limits)

        assert all(result.status is AnalyzerStatus.FAILED for result in results)
        # Still here, still able to work.
        assert run_analyzers_isolated(
            AnalyzerRegistry([WellBehavedAnalyzer()]), sample_file, FileType.PE, FAST
        )[0].status is AnalyzerStatus.OK


class TestMemoryCap:
    @pytest.mark.skipif(
        sys.platform == "win32",
        reason="Address-space limits need setrlimit, which Windows does not provide.",
    )
    def test_an_unbounded_allocation_is_stopped(self, sample_file: Path) -> None:
        registry = AnalyzerRegistry([GreedyAnalyzer(target_bytes=1 << 31)])
        limits = IsolationLimits(timeout_seconds=30.0, memory_bytes=256 << 20)

        result = run_analyzers_isolated(registry, sample_file, FileType.PE, limits)[0]

        assert result.status is AnalyzerStatus.FAILED

    def test_the_platform_is_honest_about_whether_the_cap_applies(self) -> None:
        """Windows gets no address-space cap, and must say so rather than imply one.

        The timeout still applies everywhere, so an unbounded allocation is
        bounded in time even where it is not bounded in memory.
        """
        from app.triage.isolation import memory_cap_supported

        assert memory_cap_supported() is (sys.platform != "win32")
