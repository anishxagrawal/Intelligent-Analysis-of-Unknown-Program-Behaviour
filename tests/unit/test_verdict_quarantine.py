"""v19 - AC-68: the verdict is born, and confined.

Every stage before Stage 6 is descriptive; the analysis engine is the one place a
judgement may live. These tests hold both halves of that: the descriptive outputs
the engine reads - the dynamic feature vector and the raw events - carry no verdict
vocabulary, and the verdict itself is reached only through ``app.analysis``.
"""

from __future__ import annotations

import json

import pytest

from app.analysis.engine import analyse
from app.analysis.features import build_dynamic_feature_vector
from app.telemetry.synthetic import synthetic_trace

pytestmark = pytest.mark.unit

#: The words a descriptive stage must never emit. The same set the AC-41 tests
#: scan Stage 2 output for, so the boundary is drawn with one vocabulary.
VERDICT_WORDS = ("malicious", "benign", "clean", "infected", "verdict", "suspicious")


def _blob(payload: object) -> str:
    return json.dumps(payload, default=str).lower()


def test_dynamic_feature_vector_is_verdict_free() -> None:
    """The behavioural features are measurements, not judgements."""
    vector = build_dynamic_feature_vector(synthetic_trace())
    blob = _blob(vector.model_dump(mode="json"))
    for word in VERDICT_WORDS:
        assert word not in blob, f"verdict word {word!r} leaked into the dynamic feature vector"


def test_the_event_schema_is_verdict_free() -> None:
    """Evidence that pre-judges itself is not evidence."""
    blob = _blob([event.model_dump(mode="json") for event in synthetic_trace()])
    for word in VERDICT_WORDS:
        assert word not in blob, f"verdict word {word!r} leaked into the event stream"


def test_the_field_names_of_a_dynamic_vector_are_verdict_free() -> None:
    fields = set(build_dynamic_feature_vector([]).model_dump())
    for name in fields:
        for word in VERDICT_WORDS:
            assert word not in name, f"verdict word {word!r} in a dynamic feature name"


def test_the_verdict_lives_in_the_analysis_package() -> None:
    """The one type that judges is reached through app.analysis and nowhere else."""
    from app.analysis.report import Verdict, VerdictBand

    assert Verdict.__module__.startswith("app.analysis")
    assert VerdictBand.__module__.startswith("app.analysis")


def test_a_produced_report_may_carry_the_verdict_the_features_may_not() -> None:
    """The judgement is allowed - in the verdict, and only there."""
    import uuid

    from app.domain.enums import RunOutcome

    report = analyse(
        synthetic_trace(),
        run_id=uuid.uuid4(),
        sample_sha256="a" * 64,
        run_outcome=RunOutcome.COMPLETED,
    )
    # The features half is verdict-free...
    assert "verdict" not in _blob(report.dynamic_features.model_dump(mode="json"))
    # ...while the report as a whole names its verdict, which is the point.
    assert "verdict" in _blob(report.model_dump(mode="json"))
