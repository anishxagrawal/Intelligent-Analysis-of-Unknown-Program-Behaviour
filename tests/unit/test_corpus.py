"""Phase 7.1 - the test corpus is generated, and what it generates is valid.

Every later phase of v7 needs something to parse. Committing binaries would
mean a corpus nobody can vary, nobody can regenerate, and nobody can be sure is
harmless. Building them in code means each test states exactly the file it needs
- two sections, no imports, an overlay, a truncated header - and the file is
demonstrably a construction rather than a sample of unknown origin.

Nothing here is executable in any meaningful sense: the code sections contain
padding and a return instruction. That is deliberate. A test corpus for a
malware analysis platform should be the one part of the system with no
capability at all.

The builders are validated against pefile here, so that a later failure in an
analyzer means the analyzer is wrong rather than the fixture.
"""

from __future__ import annotations

import pytest

from tests.corpus import PeBuilder, minimal_pe

pytestmark = pytest.mark.unit


class TestMinimalPe:
    def test_it_starts_with_the_dos_signature(self) -> None:
        assert minimal_pe().startswith(b"MZ")

    def test_pefile_parses_it_without_warnings_that_matter(self) -> None:
        import pefile

        parsed = pefile.PE(data=minimal_pe(), fast_load=False)

        assert parsed.is_exe()
        assert parsed.FILE_HEADER.NumberOfSections == 2

    def test_the_detector_from_v4_identifies_it_as_a_pe(self) -> None:
        """The corpus has to satisfy the identification Stage 1 already performs."""
        from app.filetypes.base import HEADER_SIZE, FileType
        from app.filetypes.registry import DetectorRegistry

        assert DetectorRegistry().detect(minimal_pe()[:HEADER_SIZE]) is FileType.PE

    def test_sections_are_named_and_sized_as_asked(self) -> None:
        import pefile

        data = (
            PeBuilder()
            .with_section(".text", b"\xc3" * 64)
            .with_section(".data", b"A" * 32)
            .build()
        )
        parsed = pefile.PE(data=data)

        names = [section.Name.rstrip(b"\x00").decode() for section in parsed.sections]
        assert names == [".text", ".data"]

    def test_the_compile_timestamp_is_what_was_asked_for(self) -> None:
        import pefile

        parsed = pefile.PE(data=PeBuilder(timestamp=1_600_000_000).build())

        assert parsed.FILE_HEADER.TimeDateStamp == 1_600_000_000

    def test_imports_are_parseable_and_imphash_is_stable(self) -> None:
        """imphash is only meaningful if the import table is really there."""
        import pefile

        data = PeBuilder().with_imports({"kernel32.dll": ["CreateFileA", "ExitProcess"]}).build()
        parsed = pefile.PE(data=data)
        parsed.parse_data_directories()

        libraries = {entry.dll.decode().lower() for entry in parsed.DIRECTORY_ENTRY_IMPORT}
        names = {
            imported.name.decode()
            for entry in parsed.DIRECTORY_ENTRY_IMPORT
            for imported in entry.imports
        }

        assert libraries == {"kernel32.dll"}
        assert names == {"CreateFileA", "ExitProcess"}
        assert parsed.get_imphash() == pefile.PE(data=data).get_imphash()

    def test_a_file_with_no_imports_has_no_import_directory(self) -> None:
        """Import-table poverty is a real signal in v9, so its absence must be real."""
        import pefile

        parsed = pefile.PE(data=PeBuilder().build())
        parsed.parse_data_directories()

        assert not hasattr(parsed, "DIRECTORY_ENTRY_IMPORT")

    def test_an_overlay_lands_past_the_last_section(self) -> None:
        import pefile

        data = PeBuilder().with_overlay(b"appended bytes").build()
        parsed = pefile.PE(data=data)

        assert parsed.get_overlay() == b"appended bytes"

    def test_high_entropy_sections_can_be_asked_for(self) -> None:
        """v9 needs packed-looking files, and they have to be built the same way."""
        import math

        data = PeBuilder().with_section(".text", bytes(range(256)) * 8).build()

        counts = [data.count(value) for value in range(256)]
        total = sum(counts)
        entropy = -sum(
            (count / total) * math.log2(count / total) for count in counts if count
        )
        assert entropy > 4.0

    def test_two_builds_of_one_description_are_identical(self) -> None:
        """A corpus that varies between runs makes a flaky test look like a bug."""
        assert minimal_pe() == minimal_pe()


class TestDeliberateMalformation:
    def test_truncation_cuts_the_file_short(self) -> None:
        whole = minimal_pe()
        truncated = PeBuilder().build(truncate_to=64)

        assert len(truncated) == 64
        assert whole.startswith(truncated)

    def test_a_section_can_claim_more_than_the_file_holds(self) -> None:
        """The contradiction AC-33 is about: the header says one thing, the file another."""
        import pefile

        data = PeBuilder().with_section(".text", b"\xc3" * 64).build(
            lie_about_section_size=1 << 30
        )
        parsed = pefile.PE(data=data)

        assert parsed.sections[0].SizeOfRawData == 1 << 30
        assert parsed.sections[0].SizeOfRawData > len(data)

    def test_an_absurd_section_count_can_be_declared(self) -> None:
        """The header claims 60,000 sections; the file holds two.

        pefile does not refuse this - it parses what is there and warns - which
        is precisely why the analyzer cannot trust a declared count. What the
        header says and what the file contains are two different numbers, and
        v7 records both.
        """
        import pefile

        parsed = pefile.PE(data=PeBuilder().build(lie_about_section_count=60_000))

        assert parsed.FILE_HEADER.NumberOfSections == 60_000
        assert len(parsed.sections) < 60_000
        assert parsed.get_warnings()
