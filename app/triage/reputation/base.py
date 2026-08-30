"""What a reputation source is, and the gate in front of the ones that talk.

The protocol is small because reputation, for this system, is a small thing: a
digest goes in, and either a record comes back or nothing does. What matters is
not the shape but the discipline around it.

**Offline by default, enabled one source at a time.** Submitting a hash to a
third party tells that party this system holds the sample. For a targeted
sample that tells the attacker they were caught, which is the moment they change
infrastructure. So a network source that has not been explicitly enabled refuses
to perform a lookup at all, and refuses loudly rather than returning nothing -
"nobody had a record" and "we did not ask" must never look the same.

**A record is not a verdict.** ``known`` means a source had an entry for this
digest. What that entry meant to that source is in ``note`` and ``provenance``,
and what it means for this sample is a decision for a later stage.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable


class NetworkDisabledError(Exception):
    """A network source was asked to look something up while switched off."""


@dataclass(frozen=True, slots=True)
class ReputationRecord:
    """What one source had to say about one digest."""

    source: str

    #: Whether the source had an entry at all. Deliberately not "good" or "bad":
    #: sources disagree, and flattening their answers into a judgement here
    #: would throw away the disagreement.
    known: bool

    #: What the source's entry says, in its own terms.
    note: str = ""

    #: Where the entry came from within the source: a corpus name, a feed name,
    #: a dataset version. A record nobody can trace is an assertion.
    provenance: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "known": self.known,
            "note": self.note,
            "provenance": self.provenance,
        }


@runtime_checkable
class ReputationSource(Protocol):
    """Somewhere that might already know about a digest."""

    #: Stable name, recorded on every report that consulted this source.
    name: str

    #: Whether using this source discloses the sample to somebody else.
    network: bool

    #: Whether this source may be used at all.
    enabled: bool

    def lookup(self, sha256: str) -> ReputationRecord | None:
        """Return what this source knows, or ``None`` if it has no entry."""
        ...


class NetworkReputationSource:
    """Base class for any source whose use discloses the sample.

    The gate is structural: :meth:`lookup` refuses before :meth:`fetch` is
    reached, so a subclass cannot accidentally make a request by forgetting to
    check a flag. Enabling is per source and per deployment, because one feed
    being acceptable to an operator says nothing about another.
    """

    name = "network"
    network = True

    def __init__(self, *, enabled: bool = False) -> None:
        self.enabled = enabled

    def lookup(self, sha256: str) -> ReputationRecord | None:
        """Refuse unless enabled, then defer to the subclass."""
        if not self.enabled:
            raise NetworkDisabledError(
                f"Source {self.name!r} is a network source and is not enabled; "
                f"looking a sample up would disclose that this system holds it."
            )
        return self.fetch(sha256)

    def fetch(self, sha256: str) -> ReputationRecord | None:
        """Perform the actual lookup. Implemented by a subclass."""
        raise NotImplementedError
