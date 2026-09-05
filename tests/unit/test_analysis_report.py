"""v19 - the analysis report types.

The central property under test is the one that makes a verdict safe: a finding
cannot be constructed without evidence, and the lowest band is the honest
non-answer, not a claim of cleanliness.
"""

from __future__ import annotations

import uuid

import pytest
from pydantic import ValidationError

from app.analysis.features import DynamicFeatureVector
from app.analysis.report import (
    ANALYSIS_VERSION,
    AnalysisReport,
    EvidenceKind,
    EvidenceRef,
    Finding,
    Verdict,
    VerdictBand,
)

pytestmark = pytest.mark.unit


def test_finding_cannot_be_built_without_evidence() -> None:
    """AC-66 at the type level: no evidence, no finding."""
    with pytest.raises(ValidationError):
        Finding(rule="rule.x", summary="something", evidence=())


def test_finding_with_evidence_is_fine() -> None:
    finding = Finding(
        rule="rule.x",
        summary="something",
        evidence=(EvidenceRef.event(0),),
    )
    assert finding.evidence[0].kind is EvidenceKind.EVENT
    assert finding.evidence[0].event_index == 0


def test_evidence_ref_constructors() -> None:
    ev = EvidenceRef.event(3)
    assert ev.kind is EvidenceKind.EVENT
    assert ev.event_index == 3
    assert ev.feature_name is None

    sf = EvidenceRef.static_feature("whole_file_entropy")
    assert sf.kind is EvidenceKind.STATIC_FEATURE
    assert sf.feature_name == "whole_file_entropy"
    assert sf.event_index is None


def test_event_index_cannot_be_negative() -> None:
    with pytest.raises(ValidationError):
        EvidenceRef(kind=EvidenceKind.EVENT, event_index=-1)


def test_verdict_band_is_ordinal_with_inconclusive_at_the_floor() -> None:
    assert VerdictBand.INCONCLUSIVE < VerdictBand.LOW < VerdictBand.ELEVATED < VerdictBand.HIGH
    assert int(VerdictBand.INCONCLUSIVE) == 0


def test_verdict_defaults_to_inconclusive_with_no_evidence() -> None:
    verdict = Verdict()
    assert verdict.band is VerdictBand.INCONCLUSIVE
    assert verdict.confidence == 0.0
    assert verdict.evidence == ()


def test_confidence_is_bounded() -> None:
    with pytest.raises(ValidationError):
        Verdict(band=VerdictBand.HIGH, confidence=1.5)
    with pytest.raises(ValidationError):
        Verdict(band=VerdictBand.HIGH, confidence=-0.1)


def test_report_defaults_are_descriptive_and_inconclusive() -> None:
    report = AnalysisReport(
        run_id=uuid.uuid4(),
        sample_sha256="a" * 64,
        dynamic_features=DynamicFeatureVector(),
    )
    assert report.analysis_version == ANALYSIS_VERSION
    assert report.findings == ()
    assert report.verdict.band is VerdictBand.INCONCLUSIVE
    assert report.run_outcome is None


def test_report_is_frozen() -> None:
    report = AnalysisReport(
        run_id=uuid.uuid4(),
        sample_sha256="a" * 64,
        dynamic_features=DynamicFeatureVector(),
    )
    with pytest.raises(ValidationError):
        report.events_analysed = 5  # type: ignore[misc]
