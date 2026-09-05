"""What an API key is allowed to do.

Scopes rather than roles, and machine keys rather than user accounts. This is an
API consumed by other programs: a submission pipeline needs to submit and
nothing else, a dashboard needs to read job state and nothing else, and an
analyst tool needs to pull sample bytes. Those are three different levels of
danger and they should not travel together on one credential.

``samples:download`` is deliberately separate from ``jobs:read``. Reading that a
job finished is unremarkable; retrieving the bytes of a suspected malware sample
is the single most dangerous thing this API can be asked to do, and it should be
possible to grant everything else without granting that.

User accounts are out of scope for Stage 1, and adding them here would be scope
creep dressed as thoroughness. They belong to Stage 8.
"""

from __future__ import annotations

from enum import StrEnum


class Scope(StrEnum):
    """One permission a key may hold."""

    SUBMISSIONS_WRITE = "submissions:write"
    JOBS_READ = "jobs:read"
    SAMPLES_DOWNLOAD = "samples:download"

    #: Reading what static triage found. Separate from ``samples:download``
    #: because a report is text *about* a file rather than the file: a dashboard
    #: can be allowed to show what an analyzer observed without ever being
    #: allowed to fetch the bytes it observed it in.
    TRIAGE_READ = "triage:read"

    #: Requesting a fresh triage run of a sample already stored. Separate from
    #: ``triage:read`` because it spends work rather than only observing it: a
    #: re-triage decrypts the bytes and runs every analyzer again. Separate from
    #: ``submissions:write`` because it submits nothing - the sample already
    #: exists - so the credential that re-analyses the corpus need not also be
    #: the one that can add to it.
    TRIAGE_WRITE = "triage:write"

    #: Reading the Stage 6 analysis of a run - the verdict, its confidence, and
    #: the evidence behind it. Separate from ``triage:read`` because this is the
    #: one output in the system that carries a judgement: static triage describes,
    #: the analysis engine decides, and a credential can be allowed to see the
    #: description without being trusted with the decision. Separate from
    #: ``samples:download`` for the same reason a triage report is: it is text
    #: about a run, never the sample's bytes.
    ANALYSIS_READ = "analysis:read"


ALL_SCOPES: frozenset[Scope] = frozenset(Scope)


def parse_scopes(values: list[str]) -> frozenset[Scope]:
    """Turn stored scope strings into scopes, discarding anything unrecognised.

    An unknown scope grants nothing. A key written by an older or newer version
    of this code must never accidentally widen into a permission that did not
    exist when it was issued.
    """
    known = {scope.value: scope for scope in Scope}
    return frozenset(known[value] for value in values if value in known)
