"""Asking what is already known about a sample, without telling anyone you have it.

Reputation is the one part of triage that could reach outside the machine, and
that is exactly why it is built to reach outside only when explicitly told to.
Submitting a sample's hash to a third-party service discloses that you hold the
sample. For a commodity file that is harmless; for a targeted one it tells the
attacker their payload was caught, which can be the most damaging thing the whole
pipeline does. So the default is offline, per source, and every decision not to
consult a network source is logged rather than silent.

Two kinds of source, one protocol:

**Offline sources** answer from local data. The allowlist is the one this version
ships: a set of known-good hashes, each carrying provenance, so a match is a fact
with a source behind it rather than an unexplained "trusted".

**Network sources** answer by asking someone else, and are refused unless
:class:`ReputationSettings` enables them. The protocol carries ``requires_network``
so the gate is a property of the source, not a name check.

The boundary this module keeps: a reputation result is a *fact about what is
known*, never a verdict. "Present in the allowlist, provenance X" is a fact.
"Clean" is a judgement, and it is not made here - not least because an allowlist
match is only ever as good as the allowlist, and saying so is more honest than
collapsing it into a safety claim. Whatever weight a match carries is decided by
the priority rules in v10, under the guarantee that a match can never on its own
drive priority to a point that skips analysis.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from app.logging import get_logger

logger = get_logger(__name__)


@dataclass(frozen=True, slots=True)
class ReputationRecord:
    """What one source knows about one sample.

    ``present`` says whether the source had an entry at all; a source that has
    never heard of a hash returns ``None`` rather than a record with
    ``present=False``, so "not found" and "not consulted" stay distinct. The
    ``provenance`` is where the knowledge came from, because a claim with no
    source behind it is not evidence.
    """

    source: str
    present: bool
    provenance: str
    reference: str | None = None
    details: Mapping[str, Any] | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "present": self.present,
            "provenance": self.provenance,
            "reference": self.reference,
            "details": dict(self.details) if self.details else {},
        }


@runtime_checkable
class ReputationSource(Protocol):
    """A place that might know something about a sample by its hash."""

    #: Stable identifier, used in logs and in the report.
    name: str

    #: Whether consulting this source sends anything off the machine. The gate in
    #: :func:`evaluate` reads this rather than guessing from the name.
    requires_network: bool

    def lookup(self, sha256: str) -> ReputationRecord | None:
        """Return what is known about ``sha256``, or ``None`` if nothing is."""
        ...


@dataclass(frozen=True, slots=True)
class AllowlistEntry:
    """One known-good hash and where that knowledge comes from."""

    sha256: str
    provenance: str
    reference: str | None = None
    added: str | None = None

    def __post_init__(self) -> None:
        if len(self.sha256) != 64:
            raise ValueError(f"An allowlist entry needs a 64-character SHA-256: {self.sha256!r}.")
        if not self.provenance:
            raise ValueError(
                f"Allowlist entry {self.sha256} must record where it came from."
            )


class AllowlistSource:
    """An offline source backed by a set of known-good hashes with provenance.

    Offline by construction: it never touches the network, so it runs whatever
    the network setting is. A match is reported as a fact - "present in the
    allowlist, provenance X" - and nothing here turns that into a verdict.
    """

    name = "allowlist"
    requires_network = False

    def __init__(self, entries: Iterable[AllowlistEntry] = ()) -> None:
        self._entries = {entry.sha256.lower(): entry for entry in entries}

    def __len__(self) -> int:
        return len(self._entries)

    def lookup(self, sha256: str) -> ReputationRecord | None:
        entry = self._entries.get(sha256.lower())
        if entry is None:
            return None
        return ReputationRecord(
            source=self.name,
            present=True,
            provenance=entry.provenance,
            reference=entry.reference,
            details={"added": entry.added} if entry.added else None,
        )


#: The name recorded when a network source is skipped because network lookups are
#: disabled. Recorded, not silent: a reader can see the source exists and was not
#: consulted, rather than inferring its absence.
NOT_CONSULTED = "network_disabled"


def evaluate(
    sources: Sequence[ReputationSource],
    sha256: str,
    *,
    allow_network: bool,
) -> dict[str, Any]:
    """Consult the sources for ``sha256`` and return the facts, as a feature map.

    A network source is consulted only when ``allow_network`` is true. When it is
    not, the source is recorded as skipped and the skip is logged, so the report
    shows the source existed and was deliberately not asked - the opposite of
    quietly omitting it.

    The returned map is descriptive: which sources answered, whether the sample is
    in an allowlist, and the provenance of every match. There is no verdict and no
    score.
    """
    records: list[dict[str, Any]] = []
    consulted: list[str] = []
    skipped: list[str] = []

    for source in sources:
        if source.requires_network and not allow_network:
            skipped.append(source.name)
            logger.info(
                "reputation source skipped: network lookups are disabled",
                extra={"source": source.name, "reason": NOT_CONSULTED},
            )
            continue

        consulted.append(source.name)
        record = source.lookup(sha256)
        if record is not None:
            records.append(record.as_dict())

    allowlisted = any(
        record["source"] == AllowlistSource.name and record["present"] for record in records
    )

    return {
        "sources_consulted": consulted,
        "sources_skipped": skipped,
        "network_enabled": allow_network,
        "allowlisted": allowlisted,
        "records": records,
        "match_count": len(records),
    }


def default_sources(allowlist: AllowlistSource | None = None) -> tuple[ReputationSource, ...]:
    """The reputation sources this version runs.

    Just the allowlist, and it is offline. No network source ships enabled, or at
    all, in v9: the protocol and the gate are here so one can be added without the
    default ever having reached the network.
    """
    return (allowlist or AllowlistSource(),)
