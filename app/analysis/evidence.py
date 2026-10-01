"""Evidence references - the pointer every claim in Stage 6 carries.

This type was part of :mod:`app.analysis.report` when v19 introduced it, and it moved
here in v20 for a structural reason worth stating: the behaviour graph cites evidence
on every edge, and the report carries a summary of the graph, so leaving the reference
type in the report module would make the two import each other. A reference is the
most widely depended-on type in the package - findings, edges, and the detection layers
to come all hold them - so it belongs at the bottom of the import graph rather than
beside the thing that happens to have needed it first.

:mod:`app.analysis.report` re-exports both names, so the v19 import path still reads
the same from outside.

**A reference names where the evidence is, never what it says.** An event is cited by
its index into the run's canonical normalised stream - deterministically ordered in
v17 and retained in v18, so an index is stable - and a static feature by its field
name. Copying the content in would let a citation drift out of agreement with the
record it cites, which is the one failure that would make the whole evidence chain
worthless.
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class EvidenceKind(StrEnum):
    """What an :class:`EvidenceRef` points at."""

    #: An event in the run's canonical normalised stream, referenced by index.
    EVENT = "event"
    #: A named field of the static feature vector.
    STATIC_FEATURE = "static_feature"


class EvidenceRef(BaseModel):
    """A pointer from a claim to the thing that supports it.

    Frozen, and content-free by design: it names *where* the evidence is, never what
    it says, so it cannot drift out of agreement with the run's stored record.
    """

    model_config = {"frozen": True}

    kind: EvidenceKind
    #: For ``EVENT``: the zero-based index into the run's canonical event stream.
    #: ``None`` for a static-feature reference.
    event_index: int | None = Field(default=None, ge=0)
    #: For ``STATIC_FEATURE``: the field name on the static feature vector.
    #: ``None`` for an event reference.
    feature_name: str | None = None

    @classmethod
    def event(cls, index: int) -> EvidenceRef:
        """Reference an event by its index into the run's normalised stream."""
        return cls(kind=EvidenceKind.EVENT, event_index=index)

    @classmethod
    def static_feature(cls, name: str) -> EvidenceRef:
        """Reference a named field of the static feature vector."""
        return cls(kind=EvidenceKind.STATIC_FEATURE, feature_name=name)
