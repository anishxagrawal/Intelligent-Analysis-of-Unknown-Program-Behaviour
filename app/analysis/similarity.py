"""The similarity index - "what else looks like this run", behind a protocol.

A variant of a known sample rarely matches it byte for byte and often does not match
a rule written for it either, but it usually *behaves* like it. Similarity search is
the layer that catches that case, and it is the one detection layer whose quality
depends entirely on how much history it holds - which is why the backend has to be
replaceable. An in-memory index is right for a thousand runs and wrong for a million;
a vector database is the reverse, and neither belongs in the callers.

So this module is a protocol and the one implementation that exists. The protocol was
not predicted: it is the methods :mod:`app.analysis.engine` and the v21 similarity
layer actually need - put a run's embedding in, ask for the nearest others, ask how
much history is behind an answer - and nothing beyond them. The same discipline that
produced ``SampleStorage`` in v1 and ``JobQueue`` in v3.

Two rules the index holds to:

**An index stores vectors and identifiers, never behaviour.** A hit names a run and a
sample digest. There is no path, no host and no label in here, because the embedding
it indexes has none either. Adding sample-derived text to make a result more readable
would put attacker-controlled strings into the one component most likely to be
replaced by a third-party service later.

**A version mismatch is an error, not a low score.** Embeddings built under different
rules are not comparable, and comparing them returns a number indistinguishable from
a real one. The index therefore pins the version of the first embedding it is given
and refuses anything else, loudly.
"""

from __future__ import annotations

import uuid
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, Field

from app.analysis.embedding import BehaviourEmbedding

#: Neighbours returned when a caller does not say. Ten because a similarity result is
#: read by a person or weighed by one layer of a combiner, and neither is served by a
#: hundred near-identical rows.
DEFAULT_SEARCH_LIMIT = 10


class SimilarityIndexError(Exception):
    """Base class for similarity index failures."""


class EmbeddingVersionMismatchError(SimilarityIndexError):
    """Raised when an embedding's version does not match the index's.

    Deliberately an error: the alternative is a score computed across two different
    feature spaces, which looks exactly like a valid one.
    """


class SimilarityHit(BaseModel):
    """One neighbour, and how close it is.

    Identifiers and a score. Nothing describing the behaviour, so a hit is something
    a caller resolves against the stores it already has rather than a second,
    divergent copy of a run's record.
    """

    model_config = {"frozen": True}

    run_id: uuid.UUID
    sample_sha256: str
    #: Cosine similarity in ``[-1, 1]``. Signed rather than clamped, because the
    #: signed hashing in the embedding makes a negative score meaningful - the two
    #: runs' feature distributions point away from each other - and clamping it to
    #: zero would throw that away.
    score: float = Field(ge=-1.0, le=1.0)


@runtime_checkable
class SimilarityIndex(Protocol):
    """Somewhere run embeddings can be kept and searched by closeness."""

    async def add(
        self, run_id: uuid.UUID, sample_sha256: str, embedding: BehaviourEmbedding
    ) -> None:
        """Index one run's embedding.

        Indexing the same run twice must be harmless: an analysis can be re-run, and
        the newer embedding replaces the older one for that run rather than producing
        a second entry that competes with it.
        """
        ...

    async def search(
        self,
        embedding: BehaviourEmbedding,
        *,
        limit: int = DEFAULT_SEARCH_LIMIT,
        exclude_run_id: uuid.UUID | None = None,
    ) -> list[SimilarityHit]:
        """The nearest indexed runs, closest first.

        ``exclude_run_id`` leaves a run out of its own results, which is what the
        caller wants every time the query vector is itself indexed.
        """
        ...

    async def size(self) -> int:
        """How many runs are indexed - the history behind any answer above."""
        ...


class InMemorySimilarityIndex:
    """A dictionary of embeddings, scanned exhaustively on every search.

    Honest about what it is: no approximate nearest-neighbour structure, no shards,
    no persistence. A linear scan over unit vectors is exact, has no index-build step
    to go stale, and is fast enough for the run counts this project will produce
    before a real backend is warranted. When that stops being true, the protocol above
    is the seam, and this class is what the replacement is tested against.

    It is also the default for the same reason every other default here is offline:
    a hosted vector database would mean shipping behavioural profiles of samples to a
    third party, which is the disclosure the reputation gate in v9 refuses by
    construction.
    """

    def __init__(self) -> None:
        self._embeddings: dict[uuid.UUID, tuple[str, BehaviourEmbedding]] = {}
        #: Pinned by the first embedding added. ``None`` until then, so an empty index
        #: accepts whatever version it is first given rather than a hardcoded one.
        self._version: str | None = None

    async def add(
        self, run_id: uuid.UUID, sample_sha256: str, embedding: BehaviourEmbedding
    ) -> None:
        """Index or re-index one run."""
        self._require_comparable(embedding)
        self._version = embedding.behaviour_embedding_version
        self._embeddings[run_id] = (sample_sha256, embedding)

    async def search(
        self,
        embedding: BehaviourEmbedding,
        *,
        limit: int = DEFAULT_SEARCH_LIMIT,
        exclude_run_id: uuid.UUID | None = None,
    ) -> list[SimilarityHit]:
        """Score every indexed run and return the closest.

        Ties break on the run id so the order is deterministic. Without that, two runs
        at identical distance would swap places between calls and a test asserting on
        the result would be flaky for a reason that has nothing to do with the data.
        """
        if limit < 1:
            raise ValueError("A search limit must be at least 1.")
        self._require_comparable(embedding)

        hits = [
            SimilarityHit(
                run_id=run_id,
                sample_sha256=sample_sha256,
                score=embedding.cosine_similarity(indexed),
            )
            for run_id, (sample_sha256, indexed) in self._embeddings.items()
            if run_id != exclude_run_id
        ]
        hits.sort(key=lambda hit: (-hit.score, str(hit.run_id)))
        return hits[:limit]

    async def size(self) -> int:
        """How many runs are indexed."""
        return len(self._embeddings)

    def _require_comparable(self, embedding: BehaviourEmbedding) -> None:
        """Refuse an embedding built under rules this index is not holding."""
        if self._version is not None and embedding.behaviour_embedding_version != self._version:
            raise EmbeddingVersionMismatchError(
                f"Index holds embedding version {self._version}; "
                f"given {embedding.behaviour_embedding_version}."
            )
