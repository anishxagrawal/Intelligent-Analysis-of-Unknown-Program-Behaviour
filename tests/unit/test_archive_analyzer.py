"""Phase 8.4 - looking inside an archive without letting it look back.

An archive is the one input where reading the file and reading its contents are
different amounts of work, and where the difference is chosen by whoever built
it. Forty-two kilobytes of ZIP can declare four petabytes of contents. So this
analyzer is built around refusals rather than around extraction:

* the entry list comes from the central directory, which costs the size of the
  directory and nothing else
* entry contents are read only far enough to recognise a nested container, under
  a total budget, and never written to disk
* a declared expansion ratio beyond the configured limit means nothing is read
  at all, and the refusal is recorded as a finding

Refusing is a result, not an error. "This archive declares a 1000:1 expansion"
is a more useful line in a report than a worker that stopped responding.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.archive import ArchiveAnalyzer
from app.triage.base import Findings

pytestmark = pytest.mark.unit


def _zip(entries: dict[str, bytes], *, compress: bool = True) -> bytes:
    buffer = io.BytesIO()
    mode = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    with zipfile.ZipFile(buffer, "w", mode) as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def _with_encryption_flag(data: bytes) -> bytes:
    """Set the encryption bit in every header of an archive.

    Bit zero of the general purpose flags, which sits six bytes into a local
    file header and eight into a central directory record.
    """
    patched = bytearray(data)
    for signature, offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        position = patched.find(signature)
        while position != -1:
            flags = position + offset
            patched[flags] |= 0x1
            position = patched.find(signature, position + 1)
    return bytes(patched)


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> Findings:
    output = ArchiveAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    assert isinstance(output, Findings)
    return output


class TestIdentity:
    def test_it_claims_archives_and_office_documents(self) -> None:
        """An OOXML document is a ZIP, and inherits every limit proved here."""
        assert ArchiveAnalyzer().applies_to == frozenset({FileType.ARCHIVE, FileType.OOXML})
        assert ArchiveAnalyzer().name == "archive"


class TestListing:
    def test_entries_are_listed_with_their_sizes(self, tmp_path: Path) -> None:
        data = _zip({"readme.txt": b"hello" * 100, "data/inner.bin": b"\x00" * 50})

        features = _analyse(tmp_path, data).features

        assert features["entry_count"] == 2
        names = [entry["name"] for entry in features["entries"]]
        assert names == ["readme.txt", "data/inner.bin"]
        assert features["entries"][0]["uncompressed_size"] == 500

    def test_the_totals_are_reported(self, tmp_path: Path) -> None:
        data = _zip({"a.txt": b"a" * 1000, "b.txt": b"b" * 1000})

        features = _analyse(tmp_path, data).features

        assert features["uncompressed_total"] == 2000
        assert features["compressed_total"] > 0
        assert features["expansion_ratio"] > 1

    def test_an_entry_name_is_sanitised_and_never_used_as_a_path(
        self, tmp_path: Path
    ) -> None:
        """Zip Slip, refused by construction: nothing here opens an entry name."""
        data = _zip({"../../../../etc/passwd": b"harmless"})

        features = _analyse(tmp_path, data).features

        assert features["entries"][0]["name"] == "../../../../etc/passwd"
        assert not (tmp_path.parent / "etc").exists()

    def test_a_traversing_name_is_flagged_as_one(self, tmp_path: Path) -> None:
        """It is worth reporting, because a normal archive has no reason to do it."""
        data = _zip({"../escape.txt": b"x", "normal.txt": b"y"})

        features = _analyse(tmp_path, data).features

        assert features["entries_with_traversal"] == ["../escape.txt"]

    def test_an_encrypted_entry_is_reported_as_encrypted(self, tmp_path: Path) -> None:
        """A password-protected archive is common, and it bounds what can be read.

        The encryption flag is set directly in the headers because ``writestr``
        clears it: this fixture needs an archive that *claims* encryption, which
        is what an analyzer actually reads.
        """
        data = _with_encryption_flag(_zip({"secret.txt": b"x" * 32}))

        features = _analyse(tmp_path, data).features

        assert features["encrypted_entry_count"] == 1
        assert features["entries"][0]["encrypted"] is True

    def test_an_empty_archive_is_described_rather_than_refused(
        self, tmp_path: Path
    ) -> None:
        features = _analyse(tmp_path, _zip({})).features

        assert features["entry_count"] == 0
        assert features["entries"] == []


class TestNestedContainers:
    def test_a_nested_archive_is_recognised(self, tmp_path: Path) -> None:
        inner = _zip({"deep.txt": b"content"})
        data = _zip({"inner.zip": inner, "plain.txt": b"text"})

        features = _analyse(tmp_path, data).features

        entries = {entry["name"]: entry for entry in features["entries"]}
        assert entries["inner.zip"]["content_type"] == "archive"
        assert features["nested_archive_count"] == 1

    def test_an_executable_inside_an_archive_is_recognised(self, tmp_path: Path) -> None:
        from tests.corpus import minimal_pe

        data = _zip({"invoice.pdf": minimal_pe()})

        features = _analyse(tmp_path, data).features

        # The name says PDF; the bytes say PE. Both are reported, and neither
        # is allowed to overrule the other.
        assert features["entries"][0]["name"] == "invoice.pdf"
        assert features["entries"][0]["content_type"] == "pe"

    def test_recognition_reads_only_a_header_not_the_whole_entry(
        self, tmp_path: Path
    ) -> None:
        """A gigabyte entry costs a few hundred bytes of reading, not a gigabyte."""
        data = _zip({"big.bin": b"\x00" * (4 << 20)})

        features = _analyse(tmp_path, data, max_read_bytes=4096).features

        assert features["entries"][0]["content_type"] == "unknown"
        assert features["bytes_read"] <= 4096


class TestRefusals:
    def test_a_declared_expansion_beyond_the_limit_is_refused(
        self, tmp_path: Path
    ) -> None:
        """AC-30 and AC-35: the bomb is refused, and the refusal is the finding."""
        data = _zip({"bomb.bin": b"\x00" * (8 << 20)})

        output = _analyse(tmp_path, data, max_expansion_ratio=10)

        assert "max_expansion_ratio" in output.caps_hit
        assert output.features["refused"] is True
        assert output.features["bytes_read"] == 0
        # The entry list still comes back: it costs the central directory only.
        assert output.features["entry_count"] == 1

    def test_a_refusal_says_what_the_archive_declared(self, tmp_path: Path) -> None:
        data = _zip({"bomb.bin": b"\x00" * (8 << 20)})

        features = _analyse(tmp_path, data, max_expansion_ratio=10).features

        assert features["uncompressed_total"] == 8 << 20
        assert features["expansion_ratio"] > 10

    def test_a_declared_total_beyond_the_limit_is_refused(self, tmp_path: Path) -> None:
        data = _zip({"a.bin": b"\x00" * 4096}, compress=False)

        output = _analyse(tmp_path, data, max_uncompressed_bytes=1024)

        assert "max_uncompressed_bytes" in output.caps_hit
        assert output.features["refused"] is True

    def test_too_many_entries_hits_a_cap(self, tmp_path: Path) -> None:
        data = _zip({f"file{index:03d}.txt": b"x" for index in range(40)})

        output = _analyse(tmp_path, data, max_entries=10)

        assert "max_entries" in output.caps_hit
        assert len(output.features["entries"]) == 10
        assert output.features["entry_count"] == 40

    def test_a_reasonable_archive_is_not_refused(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, _zip({"notes.txt": b"a modest amount of text"}))

        assert features.features["refused"] is False
        assert features.caps_hit == ()


class TestUnsupportedContainers:
    @pytest.mark.parametrize(
        ("name", "data"),
        [
            ("gzip", b"\x1f\x8b\x08\x00" + b"\x00" * 64),
            ("rar", b"Rar!\x1a\x07\x00" + b"\x00" * 64),
            ("7z", b"7z\xbc\xaf\x27\x1c" + b"\x00" * 64),
        ],
    )
    def test_a_container_this_version_cannot_open_is_reported_not_guessed(
        self, tmp_path: Path, name: str, data: bytes
    ) -> None:
        """Only ZIP is inspected in v8. Saying so beats an empty entry list."""
        features = _analyse(tmp_path, data).features

        assert features["container"] == "unsupported"
        assert features["entries"] == []
        assert name in features["notes"][0] or "zip" in features["notes"][0].lower()

    def test_a_truncated_zip_raises_rather_than_reporting_an_empty_archive(
        self, tmp_path: Path
    ) -> None:
        data = _zip({"a.txt": b"content"})[:20]

        with pytest.raises(Exception, match=r"(?i)zip|archive|file"):
            ArchiveAnalyzer().analyze(_write(tmp_path, data))


class TestBoundary:
    def test_no_entry_contents_are_copied_into_the_report(self, tmp_path: Path) -> None:
        data = _zip({"secret.txt": b"SECRETCONTENTHERE" * 4})

        assert "SECRETCONTENTHERE" not in repr(_analyse(tmp_path, data).features)

    def test_nothing_is_written_to_disk(self, tmp_path: Path) -> None:
        """Extraction is not part of inspection, and never has been here."""
        before = set(tmp_path.rglob("*"))
        _analyse(tmp_path, _zip({"a.txt": b"x", "b/c.txt": b"y"}))

        assert set(tmp_path.rglob("*")) == before | {tmp_path / "sample.bin"}

    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        features = _analyse(tmp_path, _zip({"a.txt": b"x"})).features

        assert json.loads(json.dumps(features))["entry_count"] == 1

    def test_nothing_in_the_output_judges_the_file(self, tmp_path: Path) -> None:
        text = repr(_analyse(tmp_path, _zip({"a.exe": b"x"})).features).lower()

        for word in ("malicious", "benign", "suspicious", "bomb", "verdict"):
            assert word not in text
