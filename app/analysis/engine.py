"""The analysis engine - the function that turns a run's events into a verdict.

This is the seam Stage 6 hangs off. An analysis is a function from a run's events
to a result (:data:`app.telemetry.replay.Analysis`); ``analyse`` is exactly such a
function, so a stored run can be re-analysed with no provider and no machine the
moment a newer engine exists - the promise the telemetry store was built to keep
(AC-62), now collected by a real analysis rather than a summary.

v19 is the skeleton. It ships one rule, deliberately trivial and honest, purely to
prove the path: a mass-file-write pattern, the shape a run rewriting many distinct
paths shows. The rule pack, the machine-learning models, the anomaly and similarity
layers and the MITRE mapping are v20, v21 and v22. What matters here is the frame
they will slot into:

- Every finding carries the indices of the events it matched on, so it is
  explicable by construction.
- A run that observed nothing yields ``INCONCLUSIVE`` and never a verdict that could
  be read as clean - the refusal at the centre of the whole project.
- The verdict is conservative on purpose: one weak rule earns a low band and a low
  confidence, because a confident number with one heuristic behind it is the exact
  dishonesty the stage exists to avoid.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable

from app.analysis.features import DynamicFeatureVector, build_dynamic_feature_vector
from app.analysis.report import (
    ANALYSIS_VERSION,
    AnalysisReport,
    EvidenceRef,
    Finding,
    Verdict,
    VerdictBand,
)
from app.domain.enums import RunOutcome
from app.telemetry.event import Event, EventSensor

#: Distinct paths written before the mass-file-write rule fires. A named constant
#: rather than a literal, so the threshold has one home. Ten is a placeholder the
#: real rule pack (v21) will replace with a measured one; it is high enough that the
#: synthetic trace's single write does not trip it and low enough to be exercisable.
MASS_FILE_WRITE_THRESHOLD = 10

#: The confidence a single v19 rule earns. Low on purpose: one heuristic is weak
#: evidence, and the honest form of that is a small number, not a round one.
_SINGLE_RULE_CONFIDENCE = 0.25

#: Outcomes that describe a run in which the sample did not meaningfully execute.
#: A report over one of these can never be raised above ``INCONCLUSIVE``, because
#: there is no observed behaviour to raise it on - silence is not evidence of
#: anything except silence.
_NON_EXECUTING_OUTCOMES = frozenset(
    {RunOutcome.NO_ACTIVITY_OBSERVED, RunOutcome.EVASION_SUSPECTED}
)


def detect_findings(events: list[Event]) -> list[Finding]:
    """Run v19's rules over the events. One rule, for now."""
    findings: list[Finding] = []
    finding = _mass_file_write(events)
    if finding is not None:
        findings.append(finding)
    return findings


def _mass_file_write(events: list[Event]) -> Finding | None:
    """Fire when the run wrote to many distinct paths - a mass-write shape.

    Evidence is the index of every ``file.write`` event to a distinct path, so the
    finding points at exactly the events that raised it.
    """
    seen: set[str] = set()
    indices: list[int] = []
    for index, event in enumerate(events):
        if (
            event.sensor is EventSensor.FILESYSTEM
            and event.action == "file.write"
            and event.target is not None
            and event.target not in seen
        ):
            seen.add(event.target)
            indices.append(index)

    if len(seen) < MASS_FILE_WRITE_THRESHOLD:
        return None

    return Finding(
        rule="rule.mass_file_write",
        summary=f"Wrote to {len(seen)} distinct paths during the run.",
        evidence=tuple(EvidenceRef.event(index) for index in indices),
    )


def _verdict_from(findings: list[Finding], *, executed: bool) -> Verdict:
    """Combine findings into a band and a confidence.

    v19's combiner is deliberately blunt - any finding earns ``LOW`` - because the
    layered combiner that weighs rules against models against anomalies is v21.
    What is not blunt is the floor: a run that did not execute stays
    ``INCONCLUSIVE`` no matter what, so absence is never dressed as a judgement.
    """
    if not executed or not findings:
        return Verdict(band=VerdictBand.INCONCLUSIVE, confidence=0.0)

    evidence = tuple(ref for finding in findings for ref in finding.evidence)
    return Verdict(
        band=VerdictBand.LOW,
        confidence=_SINGLE_RULE_CONFIDENCE,
        evidence=evidence,
    )


def analyse(
    events: list[Event],
    *,
    run_id: uuid.UUID,
    sample_sha256: str,
    dynamic_features: DynamicFeatureVector | None = None,
    run_outcome: RunOutcome | None = None,
    stream_truncated: bool = False,
) -> AnalysisReport:
    """Analyse one run's events into a report.

    ``dynamic_features`` may be passed pre-built (for example when the caller
    already computed it); otherwise it is built from the events here. ``run_outcome``
    is recorded on the report and gates the verdict floor: a non-executing outcome
    can never be raised above ``INCONCLUSIVE``.
    """
    if dynamic_features is None:
        dynamic_features = build_dynamic_feature_vector(events)

    executed = run_outcome not in _NON_EXECUTING_OUTCOMES and len(events) > 0
    findings = detect_findings(events) if executed else []
    verdict = _verdict_from(findings, executed=executed)

    return AnalysisReport(
        analysis_version=ANALYSIS_VERSION,
        run_id=run_id,
        sample_sha256=sample_sha256,
        dynamic_features=dynamic_features,
        run_outcome=run_outcome,
        events_analysed=len(events),
        stream_truncated=stream_truncated,
        findings=tuple(findings),
        verdict=verdict,
    )


def analysis_for(
    *,
    run_id: uuid.UUID,
    sample_sha256: str,
    run_outcome: RunOutcome | None = None,
    stream_truncated: bool = False,
) -> Callable[[list[Event]], AnalysisReport]:
    """Bind a run's identity into an analysis function for the replay seam.

    ``replay_run`` and ``replay_sample`` take a ``Callable[[list[Event]], T]``; the
    run's identity is not in its events, so this closes over it and hands back a
    function of exactly that shape. ``replay_run(session, run_id, analysis_for(...))``
    then produces a full :class:`AnalysisReport` from a stored run.
    """

    def _analysis(events: list[Event]) -> AnalysisReport:
        return analyse(
            events,
            run_id=run_id,
            sample_sha256=sample_sha256,
            run_outcome=run_outcome,
            stream_truncated=stream_truncated,
        )

    return _analysis
