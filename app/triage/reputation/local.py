"""Sources that answer without telling anyone.

Only one so far: the allowlist. It is the default and, in a deployment that
enables nothing else, the only source there is - which is the intended shape.
An air-gapped analysis pipeline that still answers "have we recorded this
before" is more useful than one that has to phone out to say anything at all.
"""

from __future__ import annotations

from app.triage.reputation.allowlist import Allowlist
from app.triage.reputation.base import ReputationRecord


class AllowlistSource:
    """The local known-good list, consulted by digest."""

    name = "allowlist"
    network = False

    def __init__(self, allowlist: Allowlist | None = None) -> None:
        self._allowlist = allowlist or Allowlist.empty()
        self.enabled = True

    @property
    def allowlist(self) -> Allowlist:
        return self._allowlist

    def lookup(self, sha256: str) -> ReputationRecord | None:
        """Return the allowlist entry for this digest, if there is one.

        The record repeats the entry's provenance rather than summarising it: a
        reader deciding what to do with "this digest is allowlisted" needs to
        know who listed it and when.
        """
        record = self._allowlist.lookup(sha256)
        if record is None:
            return None

        return ReputationRecord(
            source=self.name,
            known=True,
            note=record.note or f"listed on {record.added_at}",
            provenance=record.source,
        )
