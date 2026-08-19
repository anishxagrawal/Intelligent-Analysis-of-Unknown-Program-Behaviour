"""Phase 7.3 - what a PE says it needs, and what it says it offers.

Imports are the most useful thing static analysis gets from a PE. They are also
the part most often absent: a packed file typically imports two or three
functions, because everything it really uses is resolved after it unpacks
itself. That absence is a signal in v9, so it has to be recorded accurately
here - "no imports" and "we did not look" must never be the same value.

imphash gets its own tests because it is only meaningful if the import table was
really parsed. A stable hash of nothing is still a stable hash.

This is a separate analyzer from `pe_structure` on purpose. A broken import
table then costs the imports and leaves the headers, which is the containment
rule from v6 applied inside one format.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.pe import PeSymbolsAnalyzer
from app.triage.base import Findings
from tests.corpus import PeBuilder, minimal_pe

pytestmark = pytest.mark.unit


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> Findings:
    output = PeSymbolsAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    assert isinstance(output, Findings)
    return output


class TestIdentity:
    def test_it_claims_pe_files_only(self) -> None:
        assert PeSymbolsAnalyzer().applies_to == frozenset({FileType.PE})
        assert PeSymbolsAnalyzer().name == "pe_symbols"


class TestImports:
    def test_imported_functions_are_listed_with_their_library(self, tmp_path: Path) -> None:
        data = (
            PeBuilder()
            .with_imports(
                {
                    "kernel32.dll": ["CreateFileA", "ExitProcess"],
                    "ws2_32.dll": ["connect"],
                }
            )
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert features["import_count"] == 3
        assert features["imported_libraries"] == ["kernel32.dll", "ws2_32.dll"]
        assert {"library": "kernel32.dll", "name": "CreateFileA", "ordinal": None} in features[
            "imports"
        ]

    def test_a_file_with_no_import_directory_reports_zero_rather_than_nothing(
        self, tmp_path: Path
    ) -> None:
        """"No imports" is a finding. "We did not look" is not, and they must differ."""
        features = _analyse(tmp_path, minimal_pe()).features

        assert features["import_count"] == 0
        assert features["imports"] == []
        assert features["import_directory_present"] is False

    def test_imphash_is_computed_when_there_are_imports(self, tmp_path: Path) -> None:
        data = PeBuilder().with_imports({"kernel32.dll": ["ExitProcess"]}).build()

        features = _analyse(tmp_path, data).features

        assert isinstance(features["imphash"], str)
        assert len(features["imphash"]) == 32

    def test_imphash_is_none_when_there_is_nothing_to_hash(self, tmp_path: Path) -> None:
        """pefile returns an empty string; an empty string reads like a value."""
        features = _analyse(tmp_path, minimal_pe()).features

        assert features["imphash"] is None

    def test_the_same_imports_produce_the_same_imphash(self, tmp_path: Path) -> None:
        """The property the whole hash exists for: fingerprinting the build."""
        first = _analyse(
            tmp_path, PeBuilder().with_imports({"kernel32.dll": ["ExitProcess"]}).build()
        ).features
        second = _analyse(
            tmp_path,
            PeBuilder(timestamp=123).with_imports({"kernel32.dll": ["ExitProcess"]}).build(),
        ).features

        assert first["imphash"] == second["imphash"]

    def test_different_imports_produce_a_different_imphash(self, tmp_path: Path) -> None:
        first = _analyse(
            tmp_path, PeBuilder().with_imports({"kernel32.dll": ["ExitProcess"]}).build()
        ).features
        second = _analyse(
            tmp_path, PeBuilder().with_imports({"kernel32.dll": ["CreateFileA"]}).build()
        ).features

        assert first["imphash"] != second["imphash"]

    def test_an_unparseable_import_table_yields_no_imports_rather_than_invented_ones(
        self, tmp_path: Path
    ) -> None:
        """A control character in a symbol name makes pefile discard the table.

        That is the library's decision and this analyzer does not overrule it.
        What matters is what gets recorded: no imports, the directory reported
        absent, and the parser's own warnings kept - never a name reconstructed
        from bytes the parser refused.
        """
        data = PeBuilder().with_imports({"kernel32.dll": ["Exit\x02Process"]}).build()

        features = _analyse(tmp_path, data).features

        assert features["imports"] == []
        assert features["import_count"] == 0
        assert features["import_directory_present"] is False
        assert features["imphash"] is None

    def test_too_many_imports_hits_a_cap(self, tmp_path: Path) -> None:
        data = (
            PeBuilder()
            .with_imports({"kernel32.dll": [f"Function{index}" for index in range(20)]})
            .build()
        )

        output = _analyse(tmp_path, data, max_imports=5)

        assert output.caps_hit == ("max_imports",)
        assert len(output.features["imports"]) == 5
        # The count is of what is there, not of what was listed.
        assert output.features["import_count"] == 20


class TestExports:
    def test_exported_functions_are_listed(self, tmp_path: Path) -> None:
        data = PeBuilder().with_exports("sample.dll", ["Start", "Stop"]).build()

        features = _analyse(tmp_path, data).features

        assert features["export_count"] == 2
        assert sorted(entry["name"] for entry in features["exports"]) == ["Start", "Stop"]

    def test_the_exported_library_name_is_reported(self, tmp_path: Path) -> None:
        """A library's own name is chosen by whoever built it, so it is evidence."""
        data = PeBuilder().with_exports("evil-name.dll", ["Start"]).build()

        features = _analyse(tmp_path, data).features

        assert features["export_name"] == "evil-name.dll"

    def test_a_file_with_no_exports_reports_zero(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_pe()).features

        assert features["export_count"] == 0
        assert features["export_name"] is None

    def test_too_many_exports_hits_a_cap(self, tmp_path: Path) -> None:
        data = (
            PeBuilder()
            .with_exports("sample.dll", [f"Function{index}" for index in range(20)])
            .build()
        )

        output = _analyse(tmp_path, data, max_exports=5)

        assert output.caps_hit == ("max_exports",)
        assert output.features["export_count"] == 20
        assert len(output.features["exports"]) == 5


class TestMalformed:
    def test_a_file_that_is_not_a_pe_raises(self, tmp_path: Path) -> None:
        with pytest.raises(Exception, match=r"(?i)pe|format|dos"):
            PeSymbolsAnalyzer().analyze(_write(tmp_path, b"nothing here"))

    def test_an_import_directory_pointing_nowhere_is_survived(self, tmp_path: Path) -> None:
        """A directory entry can name an address the file does not contain.

        pefile reports what it can and warns about the rest, and the analyzer
        keeps both rather than treating a partial table as a complete one.
        """
        data = PeBuilder().with_imports({"kernel32.dll": ["ExitProcess"]}).build(
            lie_about_import_directory=0x7FFF0000
        )

        output = _analyse(tmp_path, data)

        assert output.features["import_count"] == 0
        assert output.features["parser_warnings"] or output.features["import_directory_present"]


class TestBoundary:
    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        data = (
            PeBuilder()
            .with_imports({"kernel32.dll": ["ExitProcess"]})
            .with_exports("sample.dll", ["Start"])
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert json.loads(json.dumps(features))["import_count"] == 1

    def test_nothing_in_the_output_judges_the_file(self, tmp_path: Path) -> None:
        data = PeBuilder().with_imports({"kernel32.dll": ["ExitProcess"]}).build()

        text = repr(_analyse(tmp_path, data).features).lower()

        for word in ("malicious", "benign", "clean", "suspicious", "verdict"):
            assert word not in text
