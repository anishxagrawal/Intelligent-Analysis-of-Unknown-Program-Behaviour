"""Phase 7.1 - one shape for what a parsed executable looks like.

Three formats arrive in v7 and each library describes them differently. Without
a normalised model, every consumer downstream - the feature vector in v10, the
packing signals in v9 - would have to know which parser produced the report it
is reading, and would grow a branch per format that nobody maintains.

Two rules are enforced here rather than in each analyzer, because each analyzer
would eventually forget one:

**A name from a file is data.** Section names, library names and symbol names
are attacker-controlled. They are sanitised on the way in - escaped, bounded,
never interpreted - and they are never used as a path.

**A header claim is a claim.** A section may say it holds a gigabyte inside a
two-kilobyte file. What the header says and what the file contains are two
separate numbers, and where they disagree the disagreement is recorded rather
than resolved.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.triage.structure import (
    ExecutableStructure,
    ImportedSymbol,
    SectionInfo,
    measure_range,
    sanitise_name,
)

pytestmark = pytest.mark.unit


class TestSanitiseName:
    def test_an_ordinary_name_survives_unchanged(self) -> None:
        assert sanitise_name(b".text") == ".text"

    def test_trailing_nulls_are_stripped(self) -> None:
        assert sanitise_name(b".text\x00\x00\x00") == ".text"

    def test_control_characters_are_escaped_rather_than_dropped(self) -> None:
        """Dropping them would make two different names look identical."""
        assert sanitise_name(b".te\x01xt") == ".te\\x01xt"

    def test_invalid_utf8_does_not_raise(self) -> None:
        assert sanitise_name(b"\xff\xfe.text") == "\\xff\\xfe.text"

    def test_a_name_is_bounded(self) -> None:
        """A section name field is eight bytes; a symbol name has no such limit."""
        assert len(sanitise_name(b"A" * 10_000)) <= 256

    def test_a_traversal_looking_name_is_kept_as_text(self) -> None:
        """It is evidence, not an instruction. It is stored, and never opened."""
        assert sanitise_name(b"../../etc/passwd") == "../../etc/passwd"

    def test_an_empty_name_is_reported_as_empty_rather_than_invented(self) -> None:
        assert sanitise_name(b"") == ""


class TestMeasureRange:
    @pytest.fixture
    def sample(self, tmp_path: Path) -> Path:
        path = tmp_path / "sample.bin"
        path.write_bytes(b"\x00" * 512 + bytes(range(256)) * 2)
        return path

    def test_it_measures_the_bytes_that_are_there(self, sample: Path) -> None:
        measured = measure_range(sample, offset=512, declared_size=512)

        assert measured.actual_size == 512
        assert measured.entropy == pytest.approx(8.0)
        assert measured.beyond_end is False

    def test_a_range_past_the_end_is_clamped_and_flagged(self, sample: Path) -> None:
        """AC-33 in its smallest form."""
        measured = measure_range(sample, offset=512, declared_size=1 << 30)

        assert measured.actual_size == 512
        assert measured.beyond_end is True

    def test_a_range_starting_past_the_end_measures_nothing(self, sample: Path) -> None:
        measured = measure_range(sample, offset=1 << 20, declared_size=16)

        assert measured.actual_size == 0
        assert measured.entropy == 0.0
        assert measured.beyond_end is True

    def test_an_empty_range_is_not_an_error(self, sample: Path) -> None:
        measured = measure_range(sample, offset=0, declared_size=0)

        assert measured.actual_size == 0
        assert measured.beyond_end is False

    def test_a_negative_offset_is_refused(self, sample: Path) -> None:
        """Parsed values are attacker-controlled and are not assumed sane."""
        with pytest.raises(ValueError, match="offset"):
            measure_range(sample, offset=-1, declared_size=16)


class TestSectionInfo:
    def test_a_section_declaring_more_than_it_holds_is_a_contradiction(self) -> None:
        section = SectionInfo(
            name=".text",
            virtual_address=0x1000,
            virtual_size=64,
            raw_offset=512,
            declared_size=1 << 30,
            actual_size=512,
            entropy=1.0,
        )

        assert section.contradicts_file is True

    def test_a_consistent_section_contradicts_nothing(self) -> None:
        section = SectionInfo(
            name=".text",
            virtual_address=0x1000,
            virtual_size=64,
            raw_offset=512,
            declared_size=512,
            actual_size=512,
            entropy=1.0,
        )

        assert section.contradicts_file is False

    def test_it_serialises_to_json_safe_values(self) -> None:
        """Reports are stored as JSONB, so anything unserialisable fails at the edge."""
        import json

        section = SectionInfo(
            name=".text",
            virtual_address=0x1000,
            virtual_size=64,
            raw_offset=512,
            declared_size=512,
            actual_size=512,
            entropy=6.5,
            flags=("code", "execute"),
        )

        assert json.loads(json.dumps(section.as_dict()))["name"] == ".text"


class TestExecutableStructure:
    def _structure(self, **overrides: object) -> ExecutableStructure:
        defaults: dict[str, object] = {
            "format": "pe",
            "machine": "amd64",
            "entry_point": 0x1000,
            "sections": (
                SectionInfo(
                    name=".text",
                    virtual_address=0x1000,
                    virtual_size=64,
                    raw_offset=512,
                    declared_size=512,
                    actual_size=512,
                    entropy=1.0,
                    flags=("code",),
                ),
            ),
        }
        defaults.update(overrides)
        return ExecutableStructure(**defaults)  # type: ignore[arg-type]

    def test_features_are_json_serialisable(self) -> None:
        import json

        features = self._structure().as_features()

        assert json.loads(json.dumps(features))["format"] == "pe"

    def test_contradictions_are_collected_from_the_sections(self) -> None:
        structure = self._structure(
            sections=(
                SectionInfo(
                    name=".text",
                    virtual_address=0x1000,
                    virtual_size=64,
                    raw_offset=512,
                    declared_size=1 << 30,
                    actual_size=512,
                    entropy=1.0,
                ),
            )
        )

        assert any("declares" in note for note in structure.as_features()["contradictions"])

    def test_imports_are_summarised_as_well_as_listed(self) -> None:
        """The count is what v9's import-poverty signal reads; the list is the evidence."""
        structure = self._structure(
            imports=(
                ImportedSymbol(library="kernel32.dll", name="CreateFileA"),
                ImportedSymbol(library="kernel32.dll", name="ExitProcess"),
                ImportedSymbol(library="user32.dll", name=None, ordinal=12),
            )
        )

        features = structure.as_features()

        assert features["import_count"] == 3
        assert features["imported_libraries"] == ["kernel32.dll", "user32.dll"]
        assert {"library": "user32.dll", "name": None, "ordinal": 12} in features["imports"]

    def test_an_entry_point_outside_every_section_is_recorded(self) -> None:
        """A packing signal in v9, and a fact here."""
        structure = self._structure(entry_point=0x900000)

        assert any("entry point" in note for note in structure.as_features()["contradictions"])

    def test_no_verdict_vocabulary_appears_in_the_feature_names(self) -> None:
        features = self._structure().as_features()

        forbidden = {"malicious", "benign", "clean", "suspicious", "score", "verdict"}
        assert not forbidden & set(features)
