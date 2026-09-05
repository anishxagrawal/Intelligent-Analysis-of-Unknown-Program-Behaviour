"""v19 - the analysis engine.

The skeleton's behaviour: one honest rule, a conservative verdict, and the two
refusals the stage is built around - a run that did not execute is never raised
above ``INCONCLUSIVE``, and every finding points at the events that raised it.
"""

from __future__ import annotations

import uuid

import pytest

from app.analysis.engine import (
    MASS_FILE_WRITE_THRESHOLD,
    analyse,
    analysis_for,
    detect_findings,
)
from app.analysis.report import AnalysisReport, EvidenceKind, VerdictBand
from app.domain.enums import RunOutcome
from app.telemetry.event import Event, EventSensor
from app.telemetry.replay import replay_events
from app.telemetry.synthetic import silent_trace, synthetic_trace

pytestmark = pytest.mark.unit

RUN_ID = uuid.UUID("11111111-1111-1111-1111-111111111111")
SHA = "a" * 64


def _writes(count: int) -> list[Event]:
    return [
        Event(
            sensor=EventSensor.FILESYSTEM,
            action="file.write",
            ts=float(i),
            target=f"C:/victim/file{i}.dat",
        )
        for i in range(count)
    ]


def _report(events: list[Event], **kwargs: object) -> AnalysisReport:
    return analyse(events, run_id=RUN_ID, sample_sha256=SHA, **kwargs)  # type: ignore[arg-type]


def test_silent_run_is_inconclusive_never_clean() -> None:
    """AC-67: a run that observed nothing is never raised, and never called clean."""
    report = _report(silent_trace(), run_outcome=RunOutcome.NO_ACTIVITY_OBSERVED)
    assert report.verdict.band is VerdictBand.INCONCLUSIVE
    assert report.verdict.confidence == 0.0
    assert report.findings == ()
    assert report.events_analysed == 0
    assert report.run_outcome is RunOutcome.NO_ACTIVITY_OBSERVED


def test_non_executing_outcome_floors_the_verdict_even_with_events() -> None:
    """A non-executing outcome can never be raised, whatever stray events exist."""
    report = _report(_writes(MASS_FILE_WRITE_THRESHOLD), run_outcome=RunOutcome.EVASION_SUSPECTED)
    assert report.findings == ()
    assert report.verdict.band is VerdictBand.INCONCLUSIVE


def test_mass_write_fires_with_evidence() -> None:
    events = _writes(MASS_FILE_WRITE_THRESHOLD)
    report = _report(events, run_outcome=RunOutcome.COMPLETED)

    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.rule == "rule.mass_file_write"
    assert len(finding.evidence) == MASS_FILE_WRITE_THRESHOLD
    assert all(ev.kind is EvidenceKind.EVENT for ev in finding.evidence)
    # Evidence indices point at the actual write events, in order.
    assert [ev.event_index for ev in finding.evidence] == list(range(MASS_FILE_WRITE_THRESHOLD))

    assert report.verdict.band is VerdictBand.LOW
    assert 0.0 < report.verdict.confidence < 1.0
    # The verdict's evidence is the findings' evidence rolled up.
    assert report.verdict.evidence == finding.evidence


def test_just_below_threshold_does_not_fire() -> None:
    report = _report(_writes(MASS_FILE_WRITE_THRESHOLD - 1), run_outcome=RunOutcome.COMPLETED)
    assert report.findings == ()
    assert report.verdict.band is VerdictBand.INCONCLUSIVE


def test_distinct_paths_not_write_count() -> None:
    """Rewriting one path many times is not a mass write."""
    events = [
        Event(sensor=EventSensor.FILESYSTEM, action="file.write", ts=float(i), target="C:/one.dat")
        for i in range(MASS_FILE_WRITE_THRESHOLD * 3)
    ]
    assert detect_findings(events) == []


def test_synthetic_trace_is_inconclusive_but_described() -> None:
    """A normal small run: nothing fires, but the dynamic features are populated."""
    report = _report(synthetic_trace(), run_outcome=RunOutcome.COMPLETED)
    assert report.verdict.band is VerdictBand.INCONCLUSIVE
    assert report.findings == ()
    assert report.dynamic_features.event_count == 6


def test_dynamic_features_built_when_not_supplied() -> None:
    report = _report(_writes(3), run_outcome=RunOutcome.COMPLETED)
    assert report.dynamic_features.distinct_files_written == 3
    assert report.events_analysed == 3


def test_analysis_for_plugs_into_the_replay_seam() -> None:
    """The bound analysis is a Callable[[list[Event]], AnalysisReport] the seam accepts."""
    analysis = analysis_for(run_id=RUN_ID, sample_sha256=SHA, run_outcome=RunOutcome.COMPLETED)
    report = replay_events(_writes(MASS_FILE_WRITE_THRESHOLD), analysis)
    assert isinstance(report, AnalysisReport)
    assert report.run_id == RUN_ID
    assert report.sample_sha256 == SHA
    assert report.verdict.band is VerdictBand.LOW


def test_stream_truncated_is_carried() -> None:
    report = _report(_writes(3), run_outcome=RunOutcome.COMPLETED, stream_truncated=True)
    assert report.stream_truncated is True
