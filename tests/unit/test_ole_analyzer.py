"""Phase 8.5 - compound files, and the macros inside them.

A ``.doc`` or ``.xls`` is a small filesystem in a file: storages, streams, and a
directory tree describing them. What matters for triage is short - which streams
exist, whether there is a VBA project, and what the macro source says - and all
of it is recorded as text about the sample rather than as anything runnable.

The macro source is the sharp edge in this phase. It is attacker-written code,
recovered from an attacker-supplied container, and it will eventually be shown
to an analyst and passed to a language model. So it is decompressed, escaped,
bounded and stored as a string, and nothing in this system ever compiles,
evaluates or interprets it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.ole import OleStructureAnalyzer, decompress_vba
from app.triage.base import Findings
from tests.corpus import OleBuilder, compress_vba, macro_ole, minimal_ole

pytestmark = pytest.mark.unit


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> Findings:
    output = OleStructureAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    assert isinstance(output, Findings)
    return output


class TestIdentity:
    def test_it_claims_compound_files(self) -> None:
        assert OleStructureAnalyzer().applies_to == frozenset({FileType.OLE})
        assert OleStructureAnalyzer().name == "ole_structure"


class TestStreams:
    def test_streams_are_listed_with_their_sizes(self, tmp_path: Path) -> None:
        data = (
            OleBuilder()
            .with_stream("WordDocument", b"body text")
            .with_stream("Data/Table", b"table data")
            .build()
        )

        features = _analyse(tmp_path, data).features

        names = [entry["name"] for entry in features["streams"]]
        assert "WordDocument" in names
        assert "Data/Table" in names
        assert all(entry["size_bytes"] > 0 for entry in features["streams"])

    def test_the_stream_count_is_reported(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_ole()).features

        assert features["stream_count"] == 1

    def test_a_stream_name_from_the_file_is_sanitised(self, tmp_path: Path) -> None:
        """Stream names are chosen by whoever built the document."""
        data = OleBuilder().with_stream("Odd\x01Name", b"content").build()

        features = _analyse(tmp_path, data).features

        assert features["streams"][0]["name"] == "Odd\\x01Name"

    def test_too_many_streams_hits_a_cap(self, tmp_path: Path) -> None:
        builder = OleBuilder()
        for index in range(20):
            builder = builder.with_stream(f"Stream{index:02d}", b"data")

        output = _analyse(tmp_path, builder.build(), max_streams=5)

        assert output.caps_hit == ("max_streams",)
        assert len(output.features["streams"]) == 5
        assert output.features["stream_count"] == 20


class TestMacroDetection:
    def test_a_document_with_no_macros_says_so(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_ole()).features

        assert features["macros_present"] is False
        assert features["macro_modules"] == []

    def test_a_vba_project_is_detected(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, macro_ole()).features

        assert features["macros_present"] is True
        assert features["vba_streams"]

    def test_an_ole10native_embedded_object_is_reported(self, tmp_path: Path) -> None:
        """A packaged file inside a document, which is how droppers ship payloads."""
        data = OleBuilder().with_stream("ObjectPool/_1/\x01Ole10Native", b"payload").build()

        features = _analyse(tmp_path, data).features

        assert features["embedded_object_count"] == 1

    def test_an_encrypted_document_is_reported_as_encrypted(self, tmp_path: Path) -> None:
        """Encrypted Office files are common and bound what can be read."""
        data = OleBuilder().with_stream("EncryptedPackage", b"ciphertext").build()

        features = _analyse(tmp_path, data).features

        assert features["encrypted"] is True


class TestMacroSource:
    def test_module_source_is_recovered(self, tmp_path: Path) -> None:
        source = 'Sub AutoOpen()\n    Shell "cmd.exe /c calc"\nEnd Sub'

        features = _analyse(tmp_path, macro_ole(source)).features

        modules = features["macro_modules"]
        assert modules[0]["name"] == "VBA/Module1"
        assert "Shell" in modules[0]["source"]

    def test_the_source_is_stored_as_text_and_nothing_else(self, tmp_path: Path) -> None:
        """The property that matters: it is a string in a report, never code.

        Nothing in this system compiles, evaluates or interprets it. This test
        exists so that a future change which does would have to delete it.
        """
        features = _analyse(tmp_path, macro_ole('Sub X()\n  Kill "C:\\\\file"\nEnd Sub')).features

        assert isinstance(features["macro_modules"][0]["source"], str)

    def test_source_is_bounded(self, tmp_path: Path) -> None:
        long_source = "' comment line\n" * 5000

        output = _analyse(tmp_path, macro_ole(long_source), max_macro_bytes=256)

        module = output.features["macro_modules"][0]
        assert len(module["source"]) <= 256
        assert module["truncated"] is True
        assert "max_macro_bytes" in output.caps_hit

    def test_a_module_that_cannot_be_decompressed_is_recorded_not_dropped(
        self, tmp_path: Path
    ) -> None:
        """A recovery failure is a fact about the sample and belongs in the report."""
        data = (
            OleBuilder()
            .with_stream("VBA/_VBA_PROJECT", b"\x00" * 64)
            .with_stream("VBA/Module1", b"\xff\xff not a compressed container \xff")
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert features["macros_present"] is True
        module = next(
            entry for entry in features["macro_modules"] if entry["name"] == "VBA/Module1"
        )
        assert module["source"] is None
        assert module["reason"]

    def test_auto_execution_names_are_reported_without_being_judged(
        self, tmp_path: Path
    ) -> None:
        """``AutoOpen`` is a fact about the macro, not a verdict about the file."""
        features = _analyse(tmp_path, macro_ole("Sub AutoOpen()\nEnd Sub")).features

        assert features["auto_execution_names"] == ["AutoOpen"]


class TestVbaDecompression:
    def test_it_reverses_the_fixture_compressor(self) -> None:
        assert decompress_vba(compress_vba(b"hello world")) == b"hello world"

    def test_it_reads_compressed_chunks(self) -> None:
        """Office writes compressed chunks; the fixture writes stored ones.

        A decompressor that only handles the fixture's form would pass every
        test here and fail on every real document, so the compressed form is
        exercised directly.
        """
        # One compressed chunk: a header saying "four bytes, compressed", a flag
        # byte saying "literal then copy", the letter A, and a copy token that
        # repeats the byte before it three times.
        chunk = b"\x01" + b"\x03\xb0" + b"\x02" + b"A" + b"\x00\x00"

        assert decompress_vba(chunk) == b"AAAA"

    def test_it_refuses_a_container_without_the_signature(self) -> None:
        with pytest.raises(ValueError, match="signature"):
            decompress_vba(b"\x02 no signature here")

    def test_it_refuses_to_expand_beyond_the_limit(self) -> None:
        """The same refusal an archive gets, for the same reason."""
        with pytest.raises(ValueError, match="limit"):
            decompress_vba(compress_vba(b"x" * 100_000), max_output=1024)


class TestMalformed:
    def test_a_file_that_is_not_a_compound_file_raises(self, tmp_path: Path) -> None:
        with pytest.raises(Exception, match=r"(?i)ole|compound|not"):
            OleStructureAnalyzer().analyze(_write(tmp_path, b"MZ not a document"))

    def test_a_truncated_compound_file_raises_rather_than_half_reporting(
        self, tmp_path: Path
    ) -> None:
        truncated = OleBuilder().with_stream("WordDocument", b"body").build(truncate_to=200)

        with pytest.raises((OSError, ValueError)):
            OleStructureAnalyzer().analyze(_write(tmp_path, truncated))


class TestBoundary:
    def test_no_stream_bytes_other_than_macro_source_reach_the_report(
        self, tmp_path: Path
    ) -> None:
        data = OleBuilder().with_stream("WordDocument", b"SECRETBODYTEXT" * 4).build()

        assert "SECRETBODYTEXT" not in repr(_analyse(tmp_path, data).features)

    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        features = _analyse(tmp_path, macro_ole()).features

        assert json.loads(json.dumps(features))["macros_present"] is True

    def test_nothing_in_the_output_judges_the_file(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, macro_ole('Sub AutoOpen()\nShell "cmd"\nEnd Sub')).features

        rendered = repr({key: value for key, value in features.items() if key != "macro_modules"})
        for word in ("malicious", "benign", "suspicious", "verdict", "threat"):
            assert word not in rendered.lower()
