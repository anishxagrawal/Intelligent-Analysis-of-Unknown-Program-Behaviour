"""Phase 8.3 - the resource tree, and what is hiding in it.

Resources are where a PE keeps its icons, its dialogs, its version block - and,
often enough to be worth looking, an entire second file. A dropper that carries
its payload as an RCDATA resource looks like an ordinary application everywhere
except here.

So this analyzer reports two things about every resource: what the file says it
is, and what its leading bytes say it is. Those disagree more often than they
agree in interesting samples, and the disagreement is recorded rather than
resolved.

Detection reuses the Stage 1 detector registry rather than a second table of
magic bytes. One place decides what ``MZ`` means, and it is already tested.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.pe import PeResourcesAnalyzer
from app.triage.base import Findings
from tests.corpus import PeBuilder, minimal_elf, minimal_pe

pytestmark = pytest.mark.unit

RT_ICON = 3
RT_RCDATA = 10
RT_VERSION = 16


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> Findings:
    output = PeResourcesAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    assert isinstance(output, Findings)
    return output


class TestIdentity:
    def test_it_claims_pe_files_only(self) -> None:
        assert PeResourcesAnalyzer().applies_to == frozenset({FileType.PE})
        assert PeResourcesAnalyzer().name == "pe_resources"


class TestResourceTree:
    def test_resources_are_listed_with_their_type_and_size(self, tmp_path: Path) -> None:
        data = (
            PeBuilder()
            .with_resources([(RT_ICON, 1, b"\x00" * 128), (RT_RCDATA, 2, b"payload" * 8)])
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert features["resource_count"] == 2
        kinds = [entry["type"] for entry in features["resources"]]
        assert kinds == ["RT_ICON", "RT_RCDATA"]
        assert features["resources"][0]["size_bytes"] == 128

    def test_an_unnamed_resource_type_is_reported_by_number(self, tmp_path: Path) -> None:
        data = PeBuilder().with_resources([(4242, 1, b"data here")]).build()

        features = _analyse(tmp_path, data).features

        assert features["resources"][0]["type"] == "4242"

    def test_resource_entropy_is_measured_from_the_file(self, tmp_path: Path) -> None:
        data = PeBuilder().with_resources([(RT_RCDATA, 1, bytes(range(256)) * 4)]).build()

        features = _analyse(tmp_path, data).features

        assert features["resources"][0]["entropy"] > 7.9

    def test_a_file_with_no_resources_reports_zero(self, tmp_path: Path) -> None:
        """Not an error, and not missing data: most executables have none."""
        features = _analyse(tmp_path, minimal_pe()).features

        assert features["resource_count"] == 0
        assert features["resources"] == []
        assert features["resource_directory_present"] is False

    def test_the_total_resource_size_is_reported(self, tmp_path: Path) -> None:
        data = (
            PeBuilder()
            .with_resources([(RT_ICON, 1, b"\x00" * 100), (RT_RCDATA, 2, b"\x00" * 200)])
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert features["resource_bytes_total"] == 300


class TestEmbeddedFiles:
    def test_an_executable_carried_as_a_resource_is_recognised(
        self, tmp_path: Path
    ) -> None:
        """The finding this analyzer exists for."""
        data = PeBuilder().with_resources([(RT_RCDATA, 1, minimal_pe())]).build()

        features = _analyse(tmp_path, data).features

        assert features["resources"][0]["embedded_type"] == "pe"
        assert features["embedded_file_count"] == 1

    def test_an_elf_carried_by_a_windows_binary_is_recognised(
        self, tmp_path: Path
    ) -> None:
        data = PeBuilder().with_resources([(RT_RCDATA, 1, minimal_elf())]).build()

        features = _analyse(tmp_path, data).features

        assert features["resources"][0]["embedded_type"] == "elf"

    def test_an_archive_carried_as_a_resource_is_recognised(self, tmp_path: Path) -> None:
        import io
        import zipfile

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("inner.txt", "harmless")

        data = PeBuilder().with_resources([(RT_RCDATA, 1, buffer.getvalue())]).build()

        features = _analyse(tmp_path, data).features

        assert features["resources"][0]["embedded_type"] == "archive"

    def test_an_ordinary_resource_is_reported_as_unknown_not_guessed(
        self, tmp_path: Path
    ) -> None:
        """v4's rule again: nothing recognised it, and that is the answer."""
        data = PeBuilder().with_resources([(RT_ICON, 1, b"\x89PNGnope" * 8)]).build()

        features = _analyse(tmp_path, data).features

        assert features["resources"][0]["embedded_type"] == "unknown"
        assert features["embedded_file_count"] == 0

    def test_recognition_is_reported_beside_the_declared_type_not_instead_of_it(
        self, tmp_path: Path
    ) -> None:
        """What the file says and what the bytes say are two separate facts."""
        data = PeBuilder().with_resources([(RT_ICON, 1, minimal_pe())]).build()

        entry = _analyse(tmp_path, data).features["resources"][0]

        assert entry["type"] == "RT_ICON"
        assert entry["embedded_type"] == "pe"


class TestCaps:
    def test_too_many_resources_hits_a_cap(self, tmp_path: Path) -> None:
        entries = [(RT_RCDATA, index, b"data" * 4) for index in range(1, 30)]

        output = _analyse(tmp_path, PeBuilder().with_resources(entries).build(), max_resources=5)

        assert output.caps_hit == ("max_resources",)
        assert len(output.features["resources"]) == 5
        assert output.features["resource_count"] == 29


class TestMalformed:
    def test_a_file_that_is_not_a_pe_raises(self, tmp_path: Path) -> None:
        with pytest.raises(Exception, match=r"(?i)pe|format|dos"):
            PeResourcesAnalyzer().analyze(_write(tmp_path, b"not a pe at all"))

    def test_a_resource_pointing_outside_the_file_is_measured_as_empty(
        self, tmp_path: Path
    ) -> None:
        """A directory entry can name an address the file does not contain."""
        data = PeBuilder().with_resources([(RT_RCDATA, 1, b"payload")]).build(
            lie_about_resource_directory=0x7FFF0000
        )

        output = _analyse(tmp_path, data)

        assert output.features["resource_count"] == 0
        assert output.features["parser_warnings"] or not output.features[
            "resource_directory_present"
        ]


class TestBoundary:
    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        data = PeBuilder().with_resources([(RT_VERSION, 1, b"version data")]).build()

        assert json.loads(json.dumps(_analyse(tmp_path, data).features))["resource_count"] == 1

    def test_no_resource_bytes_are_copied_into_the_report(self, tmp_path: Path) -> None:
        """A report describes a sample; it does not carry pieces of one.

        Copying resource bytes into a JSON document would put executable content
        into the database, into API responses, and eventually into a browser.
        """
        data = PeBuilder().with_resources([(RT_RCDATA, 1, b"SECRETPAYLOADBYTES" * 4)]).build()

        assert "SECRETPAYLOADBYTES" not in repr(_analyse(tmp_path, data).features)

    def test_nothing_in_the_output_judges_the_file(self, tmp_path: Path) -> None:
        data = PeBuilder().with_resources([(RT_RCDATA, 1, minimal_pe())]).build()

        text = repr(_analyse(tmp_path, data).features).lower()

        for word in ("malicious", "benign", "suspicious", "dropper", "verdict"):
            assert word not in text
