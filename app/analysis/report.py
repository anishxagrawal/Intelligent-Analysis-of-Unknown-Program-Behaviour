"""The analysis report - a conclusion with its evidence attached, or nothing.

This module holds the types Stage 6 produces, and it is where the project's
descriptive rule is finally, deliberately lifted: a :class:`Verdict` names a level
of concern, which no stage before Stage 6 was permitted to do. The whole design of
this file is spent making that safe rather than silent.

**A finding cannot exist without evidence.** :class:`Finding` requires at least one
:class:`EvidenceRef`, enforced by the type, so an unsupported claim cannot be
constructed - not "should not", cannot. "Explain this finding" is therefore
answered by construction, and Stage 7's rule that every language-model claim cite
an event id is already true of the structured input it will be handed.

**Evidence points at the run's own record.** An :class:`EvidenceRef` names either an
event, by its index into the run's canonical normalised stream (the stream is
deterministically ordered in v17 and retained in v18, so an index is a stable, non-
drifting reference), or a named field of the static feature vector. It never copies
the evidence's content, so evidence cannot come to disagree with the thing it cites.

**The report carries the shape of the run, not a copy of it.** v20 added the three
behaviour views - the graph, the sequence and the embedding - and the report holds a
summary of the first two and the whole of the third. The asymmetry is deliberate: a
graph and a sequence are exactly rebuildable from the retained events, so storing them
per report would duplicate the telemetry store in sample-derived text, while an
embedding is sixty-four floats that a similarity index is keyed to and that a later
build would recompute differently.

**The lowest verdict is not "clean".** The band defaults to ``INCONCLUSIVE`` - the
honest non-answer. Silence is reported as inconclusive with the evasion evidence
attached, never as a benign verdict inferred from absence, which is the refusal the
whole project is built around.
"""

from __future__ import annotations

import uuid
from enum import IntEnum

from pydantic import BaseModel, Field

from app.analysis.embedding import BehaviourEmbedding
from app.analysis.evidence import EvidenceKind, EvidenceRef
from app.analysis.features import DynamicFeatureVector
from app.analysis.graph import BehaviourGraphSummary
from app.analysis.sequence import ActionSequenceSummary
from app.domain.enums import RunOutcome

#: Re-exported so the import path v19 established keeps working. The definitions
#: moved to :mod:`app.analysis.evidence` in v20 because the behaviour graph cites
#: evidence too, and a graph summary lives on the report below - leaving the type
#: here would have made the two modules import each other.
__all__ = [
    "ANALYSIS_VERSION",
    "AnalysisReport",
    "EvidenceKind",
    "EvidenceRef",
    "Finding",
    "Verdict",
    "VerdictBand",
]

#: The analysis build that produced a report. Bumped when the engine's output for
#: the same events would change - a new or changed finding, a different verdict
#: mapping - so a stored report always says which engine reasoned over the run, and
#: a re-analysis on a newer build is distinguishable from the old one rather than
#: overwriting it. The report table is keyed by (run, analysis version).
#:
#: Bumped to "2" in v20: the report gained the three behaviour views, so a v20 engine
#: over the same events produces strictly more than a v19 one did. The old row is not
#: wrong and is not migrated - it is a v1 report, and keyed as one.
ANALYSIS_VERSION = "2"


class Finding(BaseModel):
    """One thing the engine matched, and the evidence that it matched on.

    ``evidence`` is required non-empty: a finding with nothing behind it cannot be
    built. This is the type-level form of AC-66.
    """

    model_config = {"frozen": True}

    #: A stable machine name for the rule or detector that raised this, dotted like
    #: an event action - ``rule.mass_file_write`` - so findings group and count.
    rule: str = Field(min_length=1)
    #: A short, human-readable description of what was matched. Descriptive of the
    #: behaviour, not of a verdict.
    summary: str = Field(min_length=1)
    #: The events and features this finding rests on. Non-empty by construction.
    evidence: tuple[EvidenceRef, ...] = Field(min_length=1)


class VerdictBand(IntEnum):
    """An ordinal level of concern - the project's first and only verdict scale.

    Ordinal rather than a raw score, and small, because in this stage a band with a
    named meaning is honest where a two-decimal number would imply a precision the
    evidence does not have. ``INCONCLUSIVE`` is the floor and the default: the
    honest answer when nothing matched or nothing ran, and never a claim of
    cleanliness.
    """

    INCONCLUSIVE = 0
    LOW = 1
    ELEVATED = 2
    HIGH = 3


class Verdict(BaseModel):
    """The engine's conclusion: a band, a confidence, and why.

    This is the one type in the project that carries a judgement. ``confidence`` is
    bounded to ``[0, 1]``; in v19, with a single trivial rule behind it, it stays
    deliberately low, because a high number with one weak rule behind it would be
    the exact dishonesty this stage is built to avoid.
    """

    model_config = {"frozen": True}

    band: VerdictBand = VerdictBand.INCONCLUSIVE
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    #: The evidence, rolled up from the findings, that the band rests on. Empty is
    #: legitimate and means exactly what it says: the band is ``INCONCLUSIVE`` and
    #: nothing supports raising it.
    evidence: tuple[EvidenceRef, ...] = ()


class AnalysisReport(BaseModel):
    """What Stage 6 produced for one run: the features, the findings, the verdict.

    Keyed downstream by (run id, analysis version) and stored insert-only, the way
    a static report is keyed by (sample, analyzer version). Descriptive parts and
    the one judgemental part live side by side here, but only the :class:`Verdict`
    is allowed to judge.
    """

    model_config = {"frozen": True}

    analysis_version: str = ANALYSIS_VERSION
    run_id: uuid.UUID
    #: The digest of the sample the run detonated, carried for the read API and for
    #: joining a run's analysis back to its static triage.
    sample_sha256: str
    dynamic_features: DynamicFeatureVector
    #: The outcome the detonation recorded for this run, carried so the analysis is
    #: read against it: a ``no_activity_observed`` run whose report is
    #: ``INCONCLUSIVE`` is the honest pairing the project is built around, and a
    #: reader can see the two together. ``None`` when the analysis was run over a
    #: bare event stream with no run record to hand.
    run_outcome: RunOutcome | None = None
    #: How many events the engine reasoned over, and whether that stream was capped
    #: upstream - so a verdict knows if it saw the whole run or a truncated one.
    events_analysed: int = 0
    stream_truncated: bool = False
    findings: tuple[Finding, ...] = ()
    verdict: Verdict = Field(default_factory=Verdict)

    # -- The behaviour views (v20) ----------------------------------------
    #: The shape of the run's behaviour graph: counts per node kind, edge count, and
    #: what the caps discarded. The summary rather than the graph, because a full
    #: graph is thousands of nodes of sample-derived text and is exactly rebuildable
    #: from the retained events. ``None`` on a report whose engine did not build it.
    graph_summary: BehaviourGraphSummary | None = None
    #: The shape of the run's action sequence: length, vocabulary, the common n-grams
    #: and the repetition ratio. Same reasoning - the full sequence is recomputable.
    sequence_summary: ActionSequenceSummary | None = None
    #: The run's behaviour embedding, stored whole because it is sixty-four floats and
    #: because the similarity index is keyed to exactly these numbers: recomputing it
    #: later from a different build would silently change what a stored neighbour
    #: meant.
    embedding: BehaviourEmbedding | None = None
