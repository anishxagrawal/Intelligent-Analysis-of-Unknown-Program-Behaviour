"""Phase 9.4 - a known-good list, and why every entry has to say where it came from.

An allowlist is the most dangerous data structure in a malware analysis system.
It is the one place where a single line makes the pipeline stop looking, so the
question that matters for every entry is not "is this file good" but "who said
so, and when, and why".

Hence provenance on every entry, enforced at load. An allowlist that cannot say
where an entry came from is one nobody can audit, and an unauditable allowlist
is an attacker's first target.

The list also does not carry a verdict. An entry says "this digest was recorded
as known-good by this source on this date" - which is a statement about a
record, not about the file.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.triage.reputation.allowlist import Allowlist, AllowlistError

pytestmark = pytest.mark.unit

DIGEST = "a" * 64
OTHER = "b" * 64


def _entry(**overrides: object) -> dict[str, object]:
    entry = {
        "sha256": DIGEST,
        "source": "windows-11-clean-install",
        "added_at": "2026-01-15",
        "note": "system binary from a fresh installation",
    }
    entry.update(overrides)
    return entry


def _write(tmp_path: Path, entries: list[dict[str, object]], version: str = "1") -> Path:
    path = tmp_path / "allowlist.json"
    path.write_text(json.dumps({"version": version, "entries": entries}))
    return path


class TestLoading:
    def test_an_empty_allowlist_is_valid(self, tmp_path: Path) -> None:
        allowlist = Allowlist.load(_write(tmp_path, []))

        assert allowlist.size == 0
        assert allowlist.lookup(DIGEST) is None

    def test_an_entry_is_found_by_digest(self, tmp_path: Path) -> None:
        allowlist = Allowlist.load(_write(tmp_path, [_entry()]))

        record = allowlist.lookup(DIGEST)

        assert record is not None
        assert record.source == "windows-11-clean-install"

    def test_lookup_is_case_insensitive(self, tmp_path: Path) -> None:
        """Digests arrive from many places and not all of them agree on case."""
        allowlist = Allowlist.load(_write(tmp_path, [_entry()]))

        assert allowlist.lookup(DIGEST.upper()) is not None

    def test_an_unlisted_digest_returns_nothing(self, tmp_path: Path) -> None:
        allowlist = Allowlist.load(_write(tmp_path, [_entry()]))

        assert allowlist.lookup(OTHER) is None

    def test_the_list_carries_a_version(self, tmp_path: Path) -> None:
        allowlist = Allowlist.load(_write(tmp_path, [_entry()], version="2026-02"))

        assert allowlist.version == "2026-02"


class TestProvenance:
    def test_an_entry_without_a_source_is_refused(self, tmp_path: Path) -> None:
        """The whole point of the file: no anonymous entries."""
        path = _write(tmp_path, [_entry(source="")])

        with pytest.raises(AllowlistError, match="source"):
            Allowlist.load(path)

    def test_an_entry_without_a_date_is_refused(self, tmp_path: Path) -> None:
        path = _write(tmp_path, [_entry(added_at="")])

        with pytest.raises(AllowlistError, match="added_at"):
            Allowlist.load(path)

    def test_an_entry_with_a_malformed_digest_is_refused(self, tmp_path: Path) -> None:
        """A typo would silently allow nothing, or worse, something else."""
        path = _write(tmp_path, [_entry(sha256="not-a-digest")])

        with pytest.raises(AllowlistError, match="sha256"):
            Allowlist.load(path)

    def test_a_duplicate_digest_is_refused(self, tmp_path: Path) -> None:
        """Two entries, two provenances, and no way to say which one applied."""
        path = _write(tmp_path, [_entry(), _entry(source="somewhere-else")])

        with pytest.raises(AllowlistError, match="duplicate"):
            Allowlist.load(path)

    def test_the_note_travels_with_the_record(self, tmp_path: Path) -> None:
        allowlist = Allowlist.load(_write(tmp_path, [_entry()]))

        record = allowlist.lookup(DIGEST)

        assert record is not None
        assert record.note == "system binary from a fresh installation"


class TestFailureModes:
    def test_a_missing_file_is_refused_with_its_path(self, tmp_path: Path) -> None:
        with pytest.raises(AllowlistError, match=r"absent\.json"):
            Allowlist.load(tmp_path / "absent.json")

    def test_a_malformed_file_is_refused_rather_than_treated_as_empty(
        self, tmp_path: Path
    ) -> None:
        """An allowlist that fails open is one that allows everything."""
        path = tmp_path / "allowlist.json"
        path.write_text("{ not json")

        with pytest.raises(AllowlistError, match=r"allowlist\.json"):
            Allowlist.load(path)

    def test_an_empty_allowlist_can_be_built_without_a_file(self) -> None:
        """A deployment with no allowlist is the default, not an error."""
        assert Allowlist.empty().size == 0


class TestBoundary:
    def test_a_record_says_nothing_about_the_file_being_safe(self, tmp_path: Path) -> None:
        """It records that somebody listed a digest, which is a different claim."""
        allowlist = Allowlist.load(_write(tmp_path, [_entry()]))

        record = allowlist.lookup(DIGEST)

        assert record is not None
        # The field names, not the values: an operator may well call their
        # source "windows-11-clean-install", and censoring what they named their
        # own corpus would be a different kind of dishonesty.
        assert set(record.as_dict()) == {"sha256", "source", "added_at", "note"}

    def test_a_record_is_json_serialisable(self, tmp_path: Path) -> None:
        allowlist = Allowlist.load(_write(tmp_path, [_entry()]))
        record = allowlist.lookup(DIGEST)

        assert record is not None
        assert json.loads(json.dumps(record.as_dict()))["source"]
