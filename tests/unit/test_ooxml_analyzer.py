"""Phase 8.6 - Office documents, and the four things they can do before you read them.

An OOXML file is a ZIP of XML parts, and almost all of it is layout. Four
features are worth pulling out because each one lets a document reach outside
itself the moment it opens:

* a VBA project, which is code
* an external relationship, which is a fetch
* an attached remote template, which is a fetch that then supplies more code
* a DDE field, which is a command handed to another application

None of those is malicious by itself. Every corporate template on earth carries
external relationships. What this analyzer produces is the list, with the part
each came from, and no opinion at all about what it means.

Every limit proved in phase 8.4 applies here unchanged, because an OOXML file is
a ZIP: entry counts, expansion ratios, and total decompressed bytes.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.ooxml import OoxmlDocumentAnalyzer
from app.triage.base import Findings
from tests.corpus import OoxmlBuilder, minimal_docx

pytestmark = pytest.mark.unit


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> Findings:
    output = OoxmlDocumentAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    assert isinstance(output, Findings)
    return output


class TestIdentity:
    def test_it_claims_ooxml_documents(self) -> None:
        assert OoxmlDocumentAnalyzer().applies_to == frozenset({FileType.OOXML})
        assert OoxmlDocumentAnalyzer().name == "ooxml_document"


class TestParts:
    def test_parts_are_listed(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_docx()).features

        assert "word/document.xml" in features["parts"]
        assert features["part_count"] >= 3

    def test_the_document_kind_is_reported(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_docx()).features

        assert features["document_type"] == "word"

    def test_a_spreadsheet_is_recognised_as_one(self, tmp_path: Path) -> None:
        data = OoxmlBuilder(kind="xl").with_part("xl/workbook.xml", "<workbook/>").build()

        features = _analyse(tmp_path, data).features

        assert features["document_type"] == "excel"

    def test_an_unrecognised_layout_is_reported_as_unknown(self, tmp_path: Path) -> None:
        data = OoxmlBuilder(kind=None).with_part("custom/thing.xml", "<thing/>").build()

        features = _analyse(tmp_path, data).features

        assert features["document_type"] == "unknown"

    def test_too_many_parts_hits_a_cap(self, tmp_path: Path) -> None:
        builder = OoxmlBuilder()
        for index in range(30):
            builder = builder.with_part(f"word/media/item{index:02d}.xml", "<x/>")

        output = _analyse(tmp_path, builder.build(), max_parts=5)

        assert "max_parts" in output.caps_hit
        assert len(output.features["parts"]) == 5
        assert output.features["part_count"] > 5


class TestMacros:
    def test_a_document_with_no_macros_says_so(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_docx()).features

        assert features["macros_present"] is False

    def test_a_vba_project_part_is_detected(self, tmp_path: Path) -> None:
        """The part is an OLE file; what is inside it is the OLE analyzer's job."""
        data = OoxmlBuilder().with_binary_part("word/vbaProject.bin", b"\xd0\xcf\x11\xe0").build()

        features = _analyse(tmp_path, data).features

        assert features["macros_present"] is True
        assert features["vba_project_parts"] == ["word/vbaProject.bin"]


class TestExternalRelationships:
    def test_an_external_relationship_is_reported_with_its_target(
        self, tmp_path: Path
    ) -> None:
        data = (
            OoxmlBuilder()
            .with_relationship(
                "word/_rels/document.xml.rels",
                type_="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image",
                target="http://example.com/logo.png",
                external=True,
            )
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert features["external_relationship_count"] == 1
        entry = features["external_relationships"][0]
        assert entry["target"] == "http://example.com/logo.png"
        assert entry["part"] == "word/_rels/document.xml.rels"

    def test_an_external_target_is_defanged(self, tmp_path: Path) -> None:
        """A relationship target is a URL in a report, and reports get rendered."""
        data = (
            OoxmlBuilder()
            .with_relationship(
                "word/_rels/document.xml.rels",
                type_="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image",
                target="http://example.com/logo.png",
                external=True,
            )
            .build()
        )

        entry = _analyse(tmp_path, data).features["external_relationships"][0]

        assert entry["defanged"] == "hxxp://example[.]com/logo[.]png"

    def test_an_internal_relationship_is_not_reported_as_external(
        self, tmp_path: Path
    ) -> None:
        data = (
            OoxmlBuilder()
            .with_relationship(
                "word/_rels/document.xml.rels",
                type_="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles",
                target="styles.xml",
                external=False,
            )
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert features["external_relationship_count"] == 0

    def test_an_attached_remote_template_is_called_out(self, tmp_path: Path) -> None:
        """A template fetched at open time can bring macros with it."""
        data = (
            OoxmlBuilder()
            .with_relationship(
                "word/_rels/settings.xml.rels",
                type_=(
                    "http://schemas.openxmlformats.org/officeDocument/2006/"
                    "relationships/attachedTemplate"
                ),
                target="http://example.com/template.dotm",
                external=True,
            )
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert features["remote_template_count"] == 1
        assert features["remote_templates"][0]["target"] == "http://example.com/template.dotm"


class TestDdeFields:
    def test_a_dde_field_is_reported(self, tmp_path: Path) -> None:
        body = (
            '<w:document xmlns:w="x"><w:body><w:instrText>'
            "DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe"
            "</w:instrText></w:body></w:document>"
        )
        data = OoxmlBuilder().with_part("word/document.xml", body).build()

        features = _analyse(tmp_path, data).features

        assert features["dde_field_count"] == 1
        assert "DDEAUTO" in features["dde_fields"][0]["text"]

    def test_a_document_with_no_fields_reports_none(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_docx()).features

        assert features["dde_field_count"] == 0

    def test_field_text_is_stored_as_text(self, tmp_path: Path) -> None:
        """It is a command line written by whoever built the document."""
        body = (
            '<w:document xmlns:w="x"><w:body><w:instrText>'
            "DDE cmd &quot;/c calc&quot;"
            "</w:instrText></w:body></w:document>"
        )
        data = OoxmlBuilder().with_part("word/document.xml", body).build()

        entry = _analyse(tmp_path, data).features["dde_fields"][0]

        assert isinstance(entry["text"], str)
        assert entry["part"] == "word/document.xml"


class TestLimits:
    def test_a_part_larger_than_the_limit_is_not_read_whole(self, tmp_path: Path) -> None:
        # Content that does not compress, so this test exercises the part cap
        # rather than the expansion-ratio refusal that guards it.
        import random

        random.seed(0)
        filler = "".join(random.choice("abcdefghijklmnop") for _ in range(200_000))
        data = OoxmlBuilder().with_part("word/document.xml", f"<w:t>{filler}</w:t>").build()

        output = _analyse(tmp_path, data, max_part_bytes=4096)

        assert "max_part_bytes" in output.caps_hit

    def test_a_decompression_bomb_is_refused_here_too(self, tmp_path: Path) -> None:
        """AC-30 and AC-35, inherited from the archive limits rather than re-argued."""
        data = OoxmlBuilder().with_part("word/document.xml", "<w:t>" + "a" * (8 << 20)).build()

        output = _analyse(tmp_path, data, max_expansion_ratio=10)

        assert "max_expansion_ratio" in output.caps_hit
        assert output.features["refused"] is True
        assert output.features["external_relationships"] == []


class TestMalformed:
    def test_a_file_that_is_not_a_zip_raises(self, tmp_path: Path) -> None:
        with pytest.raises(Exception, match=r"(?i)zip|ooxml|file"):
            OoxmlDocumentAnalyzer().analyze(_write(tmp_path, b"MZ not a document"))

    def test_a_part_that_is_not_valid_xml_is_recorded_rather_than_fatal(
        self, tmp_path: Path
    ) -> None:
        data = (
            OoxmlBuilder()
            .with_part("word/_rels/document.xml.rels", "<Relationships><broken>")
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert features["unreadable_parts"] == ["word/_rels/document.xml.rels"]

    def test_a_part_declaring_a_dtd_is_refused_before_parsing(
        self, tmp_path: Path
    ) -> None:
        """The billion-laughs shape, refused by policy rather than by the parser.

        ElementTree expands internal entities, so declining this depends on a
        limit inside libexpat that this project does not control. No legitimate
        OOXML part carries a DTD, so every part that does is refused before it
        is parsed and recorded as unreadable.
        """
        bomb = (
            '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol">'
            '<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">'
            "]><Relationships>&lol2;</Relationships>"
        )
        data = OoxmlBuilder().with_part("word/_rels/document.xml.rels", bomb).build()

        features = _analyse(tmp_path, data).features

        assert features["unreadable_parts"] == ["word/_rels/document.xml.rels"]


class TestBoundary:
    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        assert json.loads(json.dumps(_analyse(tmp_path, minimal_docx()).features))["part_count"]

    def test_no_document_text_is_copied_wholesale_into_the_report(
        self, tmp_path: Path
    ) -> None:
        """A report describes a document; it is not a copy of one."""
        body = (
            '<w:document xmlns:w="x"><w:body>'
            "<w:t>CONFIDENTIALBODYTEXT</w:t>"
            "</w:body></w:document>"
        )
        data = OoxmlBuilder().with_part("word/document.xml", body).build()

        assert "CONFIDENTIALBODYTEXT" not in repr(_analyse(tmp_path, data).features)

    def test_nothing_in_the_output_judges_the_file(self, tmp_path: Path) -> None:
        data = OoxmlBuilder().with_binary_part("word/vbaProject.bin", b"\xd0\xcf\x11\xe0").build()

        text = repr(_analyse(tmp_path, data).features).lower()

        for word in ("malicious", "benign", "suspicious", "verdict", "threat"):
            assert word not in text
