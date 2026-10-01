"""The behaviour embedding - three views reduced to one comparable vector.

The feature vector, the graph and the sequence each describe a run in their own
shape. None of them answers "which other runs look like this one", because answering
it means comparing runs pairwise, and three dissimilar structures do not compare.
A fixed-width numeric vector does: two runs are as similar as the cosine of the angle
between their embeddings, and a similarity index can hold a million of them.

The method is **feature hashing** - every named feature is hashed to a bucket and
accumulated there - chosen for three reasons that matter more here than accuracy:

**It is deterministic across processes.** The hash is BLAKE2b from ``hashlib``, not
Python's ``hash``, which is randomised per interpreter for strings. An index written
today must still match a vector built next month in a different process, so a
per-process hash would quietly make stored neighbours wrong rather than merely
different.

**It needs no vocabulary and no training.** A new sensor action, or a run with a
thousand unseen n-grams, lands in the existing buckets. Nothing has to be refitted,
and no vocabulary file has to be shipped beside the model and kept in step with it.

**It carries no sample-derived text.** The input features are action tokens, n-grams
of them, and counts - the closed vocabulary the sequence module keeps deliberately
closed - and the output is a list of floats. An index built from these holds no path,
no host and no key, so similarity search cannot become a place attacker-controlled
text leaks into.

Collisions are the honest cost: two unrelated features can share a bucket, which adds
noise to a similarity score. With a few hundred live features and
:data:`EMBEDDING_DIM` buckets they are frequent enough to matter and are the reason
this is a *similarity* signal rather than a *match*. v21's layer weighs it as one
input among four, and never as proof on its own.

**Magnitude is divided out.** The vector is L2-normalised, so a run that did ten
thousand of something and a run that did ten of the same thing in the same proportions
sit close together. Volume is already recorded, exactly and unhashed, in the dynamic
feature vector; letting it dominate similarity too would make every busy run look
like every other busy run.
"""

from __future__ import annotations

import hashlib
import math

from pydantic import BaseModel, Field

from app.analysis.features import DynamicFeatureVector
from app.analysis.graph import BehaviourGraphSummary
from app.analysis.sequence import NGRAM_SIZES, ActionSequence

#: Schema version of the embedding. Bump it when the dimension, the hash, the
#: weighting or the set of contributing features changes - any of those makes a new
#: vector incomparable with a stored one, and an index keyed to the version can then
#: refuse the mismatch instead of returning neighbours that are not neighbours.
BEHAVIOUR_EMBEDDING_VERSION = "1"

#: Buckets in the vector. Small enough to store and compare cheaply per run, large
#: enough that the few hundred features a typical run produces are not overwhelmingly
#: collided. A power of two for no reason except that the next size up and down are
#: then obvious.
EMBEDDING_DIM = 64

#: Per-view weights, applied before normalisation. The sequence dominates because
#: order is the view the other two do not carry: the feature vector's counts and the
#: graph's shape are both largely recoverable from the sequence's distribution, while
#: the reverse is not true. They are named constants rather than literals so a later
#: version can retune them deliberately - and bump the version when it does.
SEQUENCE_WEIGHT = 1.0
GRAPH_WEIGHT = 0.5
FEATURE_WEIGHT = 0.5

#: Prefixes that keep the three views' features in separate namespaces, so a graph
#: count and a feature count that share a name are two features, not one.
_SEQUENCE_PREFIX = "seq"
_GRAPH_PREFIX = "graph"
_FEATURE_PREFIX = "feat"


class BehaviourEmbedding(BaseModel):
    """A run's behaviour as a fixed-width, unit-length vector.

    Frozen, and carrying its own version and dimension, so a consumer can refuse a
    vector it was not built to compare rather than comparing it anyway.
    """

    model_config = {"frozen": True}

    behaviour_embedding_version: str = BEHAVIOUR_EMBEDDING_VERSION
    dim: int = Field(default=EMBEDDING_DIM, gt=0)
    #: The buckets, L2-normalised. All zeros for a run with no features at all - a
    #: silent run - which is a legitimate vector that is similar to nothing,
    #: including other silent runs. That is deliberate: two runs that did nothing are
    #: not evidence of each other.
    values: tuple[float, ...] = ()
    #: Which views contributed, named, so a stored embedding says what it was built
    #: from even after the builder has moved on.
    sources: tuple[str, ...] = ()

    def cosine_similarity(self, other: BehaviourEmbedding) -> float:
        """Cosine similarity with another embedding of the same version and width.

        Both vectors are unit length by construction, so this is their dot product.
        Raises on a version or dimension mismatch rather than returning a number:
        comparing two embeddings built by different rules produces a score that looks
        exactly like a real one, and that is the failure worth being loud about.
        """
        if self.behaviour_embedding_version != other.behaviour_embedding_version:
            raise ValueError(
                "Cannot compare embeddings of different versions: "
                f"{self.behaviour_embedding_version} and {other.behaviour_embedding_version}."
            )
        if self.dim != other.dim:
            raise ValueError(f"Cannot compare embeddings of width {self.dim} and {other.dim}.")

        return sum(left * right for left, right in zip(self.values, other.values, strict=True))


def _bucket_and_sign(feature: str, dim: int) -> tuple[int, float]:
    """Hash a feature name to a bucket and a sign.

    The sign is the signed-hashing trick: without it, every feature adds and
    collisions can only inflate a bucket, so unrelated runs drift towards looking
    alike. With it, two colliding features cancel as often as they compound, and the
    noise collisions add is centred on zero instead of biased upward.
    """
    digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
    value = int.from_bytes(digest, "big")
    return value % dim, 1.0 if (value >> 63) & 1 else -1.0


def _accumulate(buckets: list[float], feature: str, weight: float, dim: int) -> None:
    """Add one weighted feature into its bucket."""
    index, sign = _bucket_and_sign(feature, dim)
    buckets[index] += sign * weight


def _scaled(count: float) -> float:
    """Compress a count before it is accumulated.

    ``log1p`` because these counts span orders of magnitude - one registry write and
    four hundred thousand syscalls in the same vector - and a linear weighting lets
    the largest single count decide the direction of the whole embedding.
    """
    return math.log1p(max(count, 0.0))


def build_behaviour_embedding(
    *,
    sequence: ActionSequence | None = None,
    graph_summary: BehaviourGraphSummary | None = None,
    dynamic_features: DynamicFeatureVector | None = None,
    dim: int = EMBEDDING_DIM,
) -> BehaviourEmbedding:
    """Build the embedding from whichever views are supplied.

    Every view is optional so the embedding is testable one contribution at a time,
    and so a caller holding only a sequence still gets a comparable vector. The
    ``sources`` field records what actually went in, because an embedding built from
    one view and one built from three are not the same kind of thing even when both
    are unit length.
    """
    buckets = [0.0] * dim
    sources: list[str] = []

    if sequence is not None:
        sources.append("sequence")
        for size in (1, *NGRAM_SIZES):
            for gram, count in sequence.ngrams(size).items():
                _accumulate(
                    buckets,
                    f"{_SEQUENCE_PREFIX}:{size}:{gram}",
                    _scaled(count) * SEQUENCE_WEIGHT,
                    dim,
                )

    if graph_summary is not None:
        sources.append("graph")
        for name, value in _numeric_fields(graph_summary.model_dump()):
            _accumulate(buckets, f"{_GRAPH_PREFIX}:{name}", _scaled(value) * GRAPH_WEIGHT, dim)

    if dynamic_features is not None:
        sources.append("features")
        for name, value in _numeric_fields(dynamic_features.model_dump()):
            _accumulate(buckets, f"{_FEATURE_PREFIX}:{name}", _scaled(value) * FEATURE_WEIGHT, dim)

    return BehaviourEmbedding(dim=dim, values=_normalised(buckets), sources=tuple(sources))


def _numeric_fields(payload: dict[str, object]) -> list[tuple[str, float]]:
    """The numeric fields of a dumped model, as name and value pairs.

    Booleans are included as one and zero - a truncation flag is a real feature - and
    deliberately read before the ``int`` check, because ``bool`` is a subclass of
    ``int`` and would otherwise be counted twice over. Strings, including every
    version field, are skipped: a version is not a behaviour, and hashing it in would
    make two runs look alike for having been built by the same code.
    """
    fields: list[tuple[str, float]] = []
    for name, value in sorted(payload.items()):
        if isinstance(value, bool):
            fields.append((name, 1.0 if value else 0.0))
        elif isinstance(value, int | float):
            fields.append((name, float(value)))
    return fields


def _normalised(buckets: list[float]) -> tuple[float, ...]:
    """Scale a bucket list to unit length, leaving an all-zero vector alone."""
    norm = math.sqrt(sum(value * value for value in buckets))
    if norm == 0.0:
        return tuple(buckets)
    return tuple(value / norm for value in buckets)
