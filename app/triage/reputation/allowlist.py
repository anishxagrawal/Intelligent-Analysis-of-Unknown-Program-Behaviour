"""A list of digests somebody recorded as known-good, with who and when.

This is the most dangerous data structure in the system: one line here makes the
pipeline stop looking at a file. So the question every entry has to answer is
not "is this file good" but "who said so, when, and on what basis".

Three consequences follow, and each is enforced at load rather than trusted:

**Provenance is mandatory.** An entry without a source and a date is refused. An
allowlist nobody can audit is an attacker's first target.

**A malformed file is refused, not ignored.** An allowlist that fails open
allows everything, which is the worst possible failure for a control whose whole
job is to say "stop looking".

**A record is not a verdict.** An entry says a digest was recorded as known-good
by a named source on a named date. What a later stage does with that is its own
decision, made from the record rather than from a word chosen here.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: A SHA-256 digest, as hex.
_DIGEST_LENGTH = 64
_HEX = frozenset("0123456789abcdef")


class AllowlistError(Exception):
    """An allowlist that cannot be trusted to mean what it says."""


@dataclass(frozen=True, slots=True)
class AllowlistRecord:
    """One digest somebody recorded, and the record's own provenance."""

    sha256: str
    source: str
    added_at: str
    note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "source": self.source,
            "added_at": self.added_at,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class Allowlist:
    """Digests recorded as known-good, keyed for lookup."""

    version: str
    records: dict[str, AllowlistRecord]

    @property
    def size(self) -> int:
        return len(self.records)

    def lookup(self, sha256: str) -> AllowlistRecord | None:
        """The record for a digest, or ``None``.

        Case-insensitive, because digests arrive from many tools and not all of
        them agree on case.
        """
        return self.records.get(sha256.strip().lower())

    @classmethod
    def empty(cls) -> Allowlist:
        """An allowlist with nothing in it, which is the default deployment."""
        return cls(version="empty", records={})

    @classmethod
    def load(cls, path: Path) -> Allowlist:
        """Read an allowlist from JSON, refusing anything that cannot be audited."""
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AllowlistError(f"Could not read allowlist {path}: {exc}") from exc

        try:
            return cls.from_dict(raw)
        except AllowlistError as exc:
            raise AllowlistError(f"Invalid allowlist {path}: {exc}") from exc

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Allowlist:
        version = str(raw.get("version", "")).strip() or "unversioned"
        records: dict[str, AllowlistRecord] = {}

        for entry in raw.get("entries", []):
            record = _record(entry)
            if record.sha256 in records:
                raise AllowlistError(
                    f"duplicate entry for {record.sha256}: two provenances and no way "
                    f"to say which one applied"
                )
            records[record.sha256] = record

        return cls(version=version, records=records)


def _record(entry: dict[str, Any]) -> AllowlistRecord:
    digest = str(entry.get("sha256", "")).strip().lower()
    if len(digest) != _DIGEST_LENGTH or not set(digest) <= _HEX:
        raise AllowlistError(f"entry has a malformed sha256: {entry.get('sha256')!r}")

    source = str(entry.get("source", "")).strip()
    if not source:
        raise AllowlistError(f"entry {digest} has no source; anonymous entries are refused")

    added_at = str(entry.get("added_at", "")).strip()
    if not added_at:
        raise AllowlistError(f"entry {digest} has no added_at date")

    return AllowlistRecord(
        sha256=digest,
        source=source,
        added_at=added_at,
        note=str(entry.get("note", "")).strip(),
    )
