"""One test per v8 acceptance criterion, and the pipeline they run in.

v8 is the version where sample-derived *text* enters the system: strings,
indicator candidates, archive entry names, macro source. Everything here is
therefore about two properties at once - that the content is extracted, and that
extracting it changes nothing about how this system behaves.
"""

from __future__ import annotations

import hashlib
import io
import zipfile
from pathlib import Path

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.domain.models import Sample
from app.filetypes.base import FileType
from app.storage.memory import InMemoryStorage
from app.triage.analyzers.archive import ArchiveAnalyzer
from app.triage.analyzers.indicators import IndicatorsAnalyzer
from app.triage.analyzers.ole import OleStructureAnalyzer
from app.triage.analyzers.ooxml import OoxmlDocumentAnalyzer
from app.triage.analyzers.strings import StringsAnalyzer
from app.triage.base import TriageStatus
from app.triage.isolation import IsolationLimits
from app.triage.service import TriageService, default_registry
from tests.corpus import OoxmlBuilder, macro_ole, minimal_docx

pytestmark = [pytest.mark.acceptance, pytest.mark.asyncio]


@pytest.fixture
def storage() -> InMemoryStorage:
    return InMemoryStorage()


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


async def _sample(
    session: AsyncSession,
    storage: InMemoryStorage,
    tmp_path: Path,
    payload: bytes,
    file_type: FileType,
) -> Sample:
    digest = hashlib.sha256(payload).hexdigest()
    source = tmp_path / f"{digest}.source"
    source.write_bytes(payload)
    await storage.put(digest, source)

    sample = Sample(
        sha256=digest,
        sha1=hashlib.sha1(payload).hexdigest(),
        md5=hashlib.md5(payload).hexdigest(),
        size_bytes=len(payload),
        file_type=file_type,
    )
    session.add(sample)
    await session.commit()
    return sample


def _service(session: AsyncSession, storage: InMemoryStorage, tmp_path: Path) -> TriageService:
    return TriageService(
        session=session,
        storage=storage,
        workspace=tmp_path / "workspace",
        registry=default_registry(),
        limits=IsolationLimits(timeout_seconds=30.0),
    )


async def test_ac34_strings_and_indicators_are_candidates_with_offsets(
    tmp_path: Path,
) -> None:
    """AC-34. Every extracted value carries where it came from, and stays text."""
    payload = b"\x00" * 32 + b"beacon to http://example.com/report and stop\x00"
    path = _write(tmp_path, payload)

    strings = StringsAnalyzer().analyze(path).features
    indicators = IndicatorsAnalyzer().analyze(path).features

    assert strings["strings"][0]["offset"] == 32
    candidate = indicators["indicators"][0]
    assert candidate["kind"] == "url"
    assert candidate["value"] == "http://example.com/report"
    assert candidate["offset"] == 32
    # Rendered defanged, so no report turns it into a live link.
    assert candidate["defanged"] == "hxxp://example[.]com/report"


async def test_ac34_extracted_text_is_never_used_as_a_path(tmp_path: Path) -> None:
    """The half of AC-34 that matters most: a sample cannot choose what is read."""
    secret = tmp_path / "secret.txt"
    secret.write_text("MUSTNOTBEREAD")
    payload = f"open {secret} now\x00".encode()

    features = IndicatorsAnalyzer().analyze(_write(tmp_path, payload)).features

    assert "MUSTNOTBEREAD" not in repr(features)


async def test_ac35_archive_limits_are_enforced(tmp_path: Path) -> None:
    """AC-35. Entry count, expansion ratio and total size all bound the work.

    Nesting depth is bounded at one by construction rather than by a counter:
    nothing here extracts, so a nested archive is recorded as nested and never
    opened. A depth limit is a property of a recursive reader, and this reader
    is not one.
    """
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for index in range(30):
            archive.writestr(f"file{index:03d}.txt", b"content")

    output = ArchiveAnalyzer(max_entries=5).analyze(_write(tmp_path, buffer.getvalue()))

    assert "max_entries" in output.caps_hit
    assert len(output.features["entries"]) == 5
    assert output.features["entry_count"] == 30


async def test_ac30_a_decompression_bomb_is_refused_and_recorded(tmp_path: Path) -> None:
    """AC-30, the part v6 could not meet: the bomb is refused before it expands."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("bomb.bin", b"\x00" * (16 << 20))

    output = ArchiveAnalyzer().analyze(_write(tmp_path, buffer.getvalue()))

    assert "max_expansion_ratio" in output.caps_hit
    assert output.features["refused"] is True
    assert output.features["bytes_read"] == 0
    # The declared size is still reported: the refusal explains itself.
    assert output.features["uncompressed_total"] == 16 << 20


async def test_ac36_macros_are_extracted_from_ole_as_inert_data(tmp_path: Path) -> None:
    """AC-36, legacy documents."""
    source = 'Sub AutoOpen()\n    Shell "cmd.exe /c calc"\nEnd Sub'

    features = OleStructureAnalyzer().analyze(_write(tmp_path, macro_ole(source))).features

    assert features["macros_present"] is True
    module = features["macro_modules"][0]
    assert isinstance(module["source"], str)
    assert "Shell" in module["source"]
    assert features["auto_execution_names"] == ["AutoOpen"]


async def test_ac36_macros_and_external_references_are_found_in_ooxml(
    tmp_path: Path,
) -> None:
    """AC-36, modern documents, plus the two other ways one reaches outside itself."""
    data = (
        OoxmlBuilder()
        .with_binary_part("word/vbaProject.bin", b"\xd0\xcf\x11\xe0")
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

    features = OoxmlDocumentAnalyzer().analyze(_write(tmp_path, data)).features

    assert features["macros_present"] is True
    assert features["remote_template_count"] == 1
    assert features["remote_templates"][0]["defanged"].startswith("hxxp://")


class TestEndToEnd:
    async def test_a_document_is_triaged_by_the_document_analyzers(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        sample = await _sample(session, storage, tmp_path, minimal_docx(), FileType.OOXML)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        assert report.status is TriageStatus.COMPLETE
        assert report.features["ooxml_document"]["document_type"] == "word"
        # Its ZIP nature is described too, by the analyzer that knows about ZIPs.
        assert report.features["archive"]["container"] == "zip"

    async def test_a_compound_document_is_triaged_by_the_ole_analyzer(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        sample = await _sample(session, storage, tmp_path, macro_ole(), FileType.OLE)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        assert report.features["ole_structure"]["macros_present"] is True

    async def test_text_analyzers_run_on_every_file_whatever_it_is(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """A file nothing recognises is the file whose text matters most."""
        payload = b"\x00\x01\x02 contact http://example.com/c2 for orders \x03\x04"
        sample = await _sample(session, storage, tmp_path, payload, FileType.UNKNOWN)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        assert report.features["strings"]["string_count"] >= 1
        assert report.features["indicators"]["counts_by_kind"]["url"] == 1

    async def test_no_verdict_vocabulary_survives_the_content_analyzers(
        self, session: AsyncSession, storage: InMemoryStorage, tmp_path: Path
    ) -> None:
        """AC-41, re-checked with six more analyzers writing into a report.

        Sample-derived text is excluded from the check: a sample may name its own
        function ``IsMalicious``, and censoring what a file says about itself
        would be a different kind of dishonesty from the one this rule guards.
        """
        sample = await _sample(session, storage, tmp_path, minimal_docx(), FileType.OOXML)

        report = await _service(session, storage, tmp_path).triage(sample)
        await session.commit()

        keys = repr(sorted(report.features)) + repr([entry["name"] for entry in report.results])
        for word in ("malicious", "benign", "clean", "verdict", "threat", "score"):
            assert word not in keys.lower()
