"""Phase 6.3 - choosing analyzers and running them.

The protocol under test here was extracted from the two universal analyzers
written in phase 6.2 rather than designed before them, following the rule in
VERSIONS.md.

Two behaviours matter more than the rest: an analyzer that breaks must not stop
the others, and an analyzer that does not apply must be recorded as skipped
rather than omitted. Omission is indistinguishable from an analyzer that was
never configured, and six months later nobody can tell which happened.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from app.filetypes.base import FileType
from app.triage.base import Analyzer, AnalyzerStatus, Findings
from app.triage.registry import AnalyzerRegistry, run_analyzers

pytestmark = pytest.mark.unit


class StubAnalyzer:
    """A minimal analyzer, shaped by the protocol rather than by a base class."""

    def __init__(
        self,
        name: str,
        *,
        applies_to: frozenset[FileType] | None = None,
        features: dict[str, Any] | None = None,
        raises: Exception | None = None,
    ) -> None:
        self.name = name
        self.applies_to = applies_to
        self._features = features or {"ran": True}
        self._raises = raises
        self.calls = 0

    def analyze(self, path: Path) -> dict[str, Any]:
        self.calls += 1
        if self._raises is not None:
            raise self._raises
        return dict(self._features)


@pytest.fixture
def sample_file(tmp_path: Path) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(b"MZ" + b"\x00" * 64)
    return path


class TestProtocolConformance:
    def test_the_universal_analyzers_satisfy_the_protocol(self) -> None:
        from app.triage.analyzers.universal import DEFAULT_UNIVERSAL_ANALYZERS

        for analyzer in DEFAULT_UNIVERSAL_ANALYZERS:
            assert isinstance(analyzer, Analyzer)

    def test_the_stub_satisfies_the_protocol(self) -> None:
        assert isinstance(StubAnalyzer("stub"), Analyzer)


class TestAnalyzerRegistry:
    def test_a_universal_analyzer_applies_to_every_type(self) -> None:
        registry = AnalyzerRegistry([StubAnalyzer("universal")])

        for file_type in FileType:
            assert registry.applicable(file_type) == ("universal",)

    def test_a_specific_analyzer_applies_only_to_its_types(self) -> None:
        registry = AnalyzerRegistry(
            [
                StubAnalyzer("universal"),
                StubAnalyzer("pe", applies_to=frozenset({FileType.PE})),
            ]
        )

        assert registry.applicable(FileType.PE) == ("universal", "pe")
        assert registry.applicable(FileType.ELF) == ("universal",)

    def test_an_unknown_file_still_gets_the_universal_analyzers(self) -> None:
        """The whole argument for static triage: a file nothing recognises is
        the file with the least other evidence available."""
        registry = AnalyzerRegistry(
            [StubAnalyzer("universal"), StubAnalyzer("pe", applies_to=frozenset({FileType.PE}))]
        )

        assert registry.applicable(FileType.UNKNOWN) == ("universal",)

    def test_registration_order_is_preserved(self) -> None:
        """Reports list analyzers in a fixed order so two runs compare equal."""
        registry = AnalyzerRegistry([StubAnalyzer("b"), StubAnalyzer("a"), StubAnalyzer("c")])

        assert registry.applicable(FileType.PE) == ("b", "a", "c")

    def test_two_analyzers_with_one_name_are_refused(self) -> None:
        """Names key the features in a stored report. Duplicates would overwrite."""
        with pytest.raises(ValueError, match="duplicate"):
            AnalyzerRegistry([StubAnalyzer("same"), StubAnalyzer("same")])


class TestRunAnalyzers:
    def test_it_returns_one_result_per_analyzer(self, sample_file: Path) -> None:
        registry = AnalyzerRegistry([StubAnalyzer("one"), StubAnalyzer("two")])

        results = run_analyzers(registry, sample_file, FileType.PE)

        assert [result.name for result in results] == ["one", "two"]
        assert all(result.status is AnalyzerStatus.OK for result in results)

    def test_an_inapplicable_analyzer_is_recorded_as_skipped(self, sample_file: Path) -> None:
        pe_only = StubAnalyzer("pe", applies_to=frozenset({FileType.PE}))
        registry = AnalyzerRegistry([pe_only])

        results = run_analyzers(registry, sample_file, FileType.ELF)

        assert results[0].status is AnalyzerStatus.SKIPPED
        assert "elf" in results[0].reason
        assert pe_only.calls == 0

    def test_a_failing_analyzer_does_not_stop_the_others(self, sample_file: Path) -> None:
        """One malformed input must cost one analyzer, not the whole report."""
        after = StubAnalyzer("after")
        registry = AnalyzerRegistry(
            [StubAnalyzer("broken", raises=ValueError("bad header")), after]
        )

        results = run_analyzers(registry, sample_file, FileType.PE)

        assert results[0].status is AnalyzerStatus.FAILED
        assert results[1].status is AnalyzerStatus.OK
        assert after.calls == 1

    def test_a_failure_records_the_exception_type_and_message(self, sample_file: Path) -> None:
        registry = AnalyzerRegistry([StubAnalyzer("broken", raises=ValueError("bad header"))])

        result = run_analyzers(registry, sample_file, FileType.PE)[0]

        assert result.reason is not None
        assert "ValueError" in result.reason
        assert "bad header" in result.reason

    def test_a_cap_declared_by_an_analyzer_reaches_the_result(self, sample_file: Path) -> None:
        class CappedAnalyzer:
            name = "capped"
            applies_to: frozenset[FileType] | None = None

            def analyze(self, path: Path) -> Findings:
                return Findings({"count": 10}, caps_hit=("max_items",))

        result = run_analyzers(AnalyzerRegistry([CappedAnalyzer()]), sample_file, FileType.PE)[0]

        assert result.features == {"count": 10}
        assert result.caps_hit == ("max_items",)
        assert result.truncated is True

    def test_results_carry_a_duration(self, sample_file: Path) -> None:
        result = run_analyzers(AnalyzerRegistry([StubAnalyzer("one")]), sample_file, FileType.PE)[0]

        assert result.duration_ms >= 0

    def test_a_keyboard_interrupt_is_not_swallowed(self, sample_file: Path) -> None:
        """Broad exception handling must not turn a shutdown into a data point."""
        registry = AnalyzerRegistry([StubAnalyzer("rude", raises=KeyboardInterrupt())])

        with pytest.raises(KeyboardInterrupt):
            run_analyzers(registry, sample_file, FileType.PE)
