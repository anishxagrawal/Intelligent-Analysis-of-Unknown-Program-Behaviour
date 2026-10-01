"""v19 - AC-68 and v20 - AC-73: the verdict is born, confined, and stays confined.

Every stage before Stage 6 is descriptive; the analysis engine is the one place a
judgement may live. These tests hold both halves of that: the descriptive outputs
the engine reads - the dynamic feature vector and the raw events - carry no verdict
vocabulary, and the verdict itself is reached only through ``app.analysis``.

v20 added three more descriptive outputs *inside* ``app.analysis`` - the behaviour
graph, the action sequence and the embedding - and AC-73 extends the same check to
them. They sit in the one package allowed to judge, which makes them the likeliest
place for judgement to leak into a description by accident: a node kind called
``suspicious_process`` or an edge weight called ``threat`` would pass every other
test in the suite. A representation describes; only the verdict concludes.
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


# ---------------------------------------------------------------------------
# v20 - AC-73: the three behaviour representations stay descriptive
# ---------------------------------------------------------------------------


def _views() -> tuple[object, object, object]:
    from app.analysis.engine import build_views

    return build_views(synthetic_trace())


def test_the_behaviour_graph_is_verdict_free() -> None:
    """A node is a thing the sensors named; an edge is an interaction they observed."""
    graph, _, _ = _views()
    blob = _blob(graph.model_dump(mode="json"))  # type: ignore[attr-defined]
    for word in VERDICT_WORDS:
        assert word not in blob, f"verdict word {word!r} leaked into the behaviour graph"


def test_the_action_sequence_is_verdict_free() -> None:
    _, sequence, _ = _views()
    blob = _blob(sequence.model_dump(mode="json"))  # type: ignore[attr-defined]
    for word in VERDICT_WORDS:
        assert word not in blob, f"verdict word {word!r} leaked into the action sequence"


def test_the_embedding_is_verdict_free() -> None:
    _, _, embedding = _views()
    blob = _blob(embedding.model_dump(mode="json"))  # type: ignore[attr-defined]
    for word in VERDICT_WORDS:
        assert word not in blob, f"verdict word {word!r} leaked into the embedding"


def test_the_field_names_of_the_views_are_verdict_free() -> None:
    """The likeliest leak is a field name, not a value - a weight called ``threat``."""
    from app.analysis.graph import (
        BehaviourGraphSummary,
        GraphEdge,
        GraphNode,
        NodeKind,
    )
    from app.analysis.sequence import ActionSequenceSummary

    names: set[str] = set()
    names |= set(BehaviourGraphSummary().model_dump())
    names |= set(ActionSequenceSummary().model_dump())
    names |= set(GraphNode.model_fields)
    names |= set(GraphEdge.model_fields)
    names |= {kind.value for kind in NodeKind}

    for name in names:
        for word in VERDICT_WORDS:
            assert word not in name, f"verdict word {word!r} in a behaviour-view field name"


def test_the_views_are_reached_through_the_analysis_package() -> None:
    """Representations may sit beside the verdict; they may not sit outside the package."""
    from app.analysis.embedding import BehaviourEmbedding
    from app.analysis.graph import BehaviourGraph
    from app.analysis.sequence import ActionSequence

    for model in (BehaviourGraph, ActionSequence, BehaviourEmbedding):
        assert model.__module__.startswith("app.analysis")
