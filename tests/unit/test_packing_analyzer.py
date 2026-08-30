"""Phase 9.1 - packing signals, and the discipline of not naming a packer.

Everything this analyzer reports is a description of how a file was built:
entropy per section, how many functions it imports, what its sections are
called, where its entry point sits. Installers, protected commercial software
and compressed game assets all produce the same shapes, which is why the output
is a list of named signals with the numbers behind each one, and an ordinal
indication computed from them by rules that are written down.

Two refusals define the phase:

**No packer name, no version.** "Packed with UPX 3.96" needs signatures that age
badly, and a wrong name is worse than none. "Three of the four high-entropy
signals are present" is checkable against the file forever.

**No verdict.** Packing is not maliciousness. Every commercial installer on a
corporate desktop is packed, and a report that treats the two as the same thing
teaches its readers to ignore it.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.packing import (
    PACKING_RULES_VERSION,
    PackingSignalsAnalyzer,
)
from app.triage.base import Findings
from tests.corpus import PeBuilder, minimal_pe

pytestmark = pytest.mark.unit

#: Bytes that carry maximum entropy: every value, equally often.
HIGH_ENTROPY = bytes(range(256)) * 8

#: Ordinary-looking code: repetitive, low entropy.
LOW_ENTROPY = b"\xc3\x90" * 512


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> Findings:
    output = PackingSignalsAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    assert isinstance(output, Findings)
    return output


def _signals(output: Findings) -> list[str]:
    return [signal["name"] for signal in output.features["signals"]]


def _ordinary_pe() -> bytes:
    """A file with nothing unusual about its construction."""
    return (
        PeBuilder()
        .with_section(".text", LOW_ENTROPY)
        .with_section(".data", b"configuration values\x00" * 8)
        .with_imports(
            {
                "kernel32.dll": [
                    "CreateFileA",
                    "ReadFile",
                    "WriteFile",
                    "CloseHandle",
                    "GetLastError",
                    "ExitProcess",
                ],
                "user32.dll": ["MessageBoxA", "GetDesktopWindow"],
            }
        )
        .build()
    )


class TestIdentity:
    def test_it_claims_pe_files(self) -> None:
        assert PackingSignalsAnalyzer().applies_to == frozenset({FileType.PE})
        assert PackingSignalsAnalyzer().name == "packing_signals"

    def test_the_rule_version_is_recorded(self, tmp_path: Path) -> None:
        """A signal computed by rules is only explicable if the rules are versioned."""
        features = _analyse(tmp_path, _ordinary_pe()).features

        assert features["rules_version"] == PACKING_RULES_VERSION


class TestEntropySignals:
    def test_a_high_entropy_section_is_reported(self, tmp_path: Path) -> None:
        data = PeBuilder().with_section(".text", HIGH_ENTROPY).build()

        output = _analyse(tmp_path, data)

        assert "high_entropy_sections" in _signals(output)

    def test_the_signal_carries_the_sections_and_their_values(
        self, tmp_path: Path
    ) -> None:
        """Evidence, not an assertion: a reader can check every number."""
        data = PeBuilder().with_section(".text", HIGH_ENTROPY).build()

        signal = next(
            entry
            for entry in _analyse(tmp_path, data).features["signals"]
            if entry["name"] == "high_entropy_sections"
        )

        assert signal["evidence"][0]["name"] == ".text"
        assert signal["evidence"][0]["entropy"] > 7.5

    def test_an_executable_section_with_high_entropy_is_its_own_signal(
        self, tmp_path: Path
    ) -> None:
        """Compressed resources are ordinary; compressed *code* is the interesting case."""
        data = PeBuilder().with_section(".text", HIGH_ENTROPY).build()

        assert "high_entropy_executable_section" in _signals(_analyse(tmp_path, data))

    def test_ordinary_code_produces_no_entropy_signal(self, tmp_path: Path) -> None:
        output = _analyse(tmp_path, _ordinary_pe())

        assert "high_entropy_sections" not in _signals(output)
        assert "high_entropy_executable_section" not in _signals(output)


class TestImportSignals:
    def test_a_file_with_almost_no_imports_is_reported(self, tmp_path: Path) -> None:
        """A packed file resolves what it needs after it unpacks itself."""
        data = PeBuilder().with_imports({"kernel32.dll": ["LoadLibraryA"]}).build()

        assert "import_poverty" in _signals(_analyse(tmp_path, data))

    def test_a_file_with_no_import_directory_at_all_is_reported(
        self, tmp_path: Path
    ) -> None:
        assert "no_import_directory" in _signals(_analyse(tmp_path, minimal_pe()))

    def test_an_ordinary_import_table_produces_no_signal(self, tmp_path: Path) -> None:
        signals = _signals(_analyse(tmp_path, _ordinary_pe()))

        assert "import_poverty" not in signals
        assert "no_import_directory" not in signals

    def test_the_threshold_is_configurable(self, tmp_path: Path) -> None:
        """Every threshold here is a judgement call, so none of them is hidden."""
        output = _analyse(tmp_path, _ordinary_pe(), min_imports=50)

        assert "import_poverty" in _signals(output)


class TestSectionSignals:
    def test_a_nonstandard_section_name_is_reported(self, tmp_path: Path) -> None:
        data = PeBuilder().with_section("UPX0", LOW_ENTROPY).build()

        signals = _signals(_analyse(tmp_path, data))

        assert "nonstandard_section_names" in signals

    def test_a_nonstandard_name_is_reported_without_naming_a_packer(
        self, tmp_path: Path
    ) -> None:
        """The name is evidence. Concluding a product from it is not this analyzer's job."""
        data = PeBuilder().with_section("UPX0", LOW_ENTROPY).build()

        rendered = repr(_analyse(tmp_path, data).features).lower()

        for product in ("upx 3", "aspack", "themida", "vmprotect", "petite"):
            assert product not in rendered

    def test_standard_names_produce_no_signal(self, tmp_path: Path) -> None:
        assert "nonstandard_section_names" not in _signals(_analyse(tmp_path, _ordinary_pe()))

    def test_a_writable_executable_section_is_reported(self, tmp_path: Path) -> None:
        """Self-modifying code needs it, and almost nothing else does."""
        data = PeBuilder().with_section(".text", LOW_ENTROPY, characteristics=0xE0000020).build()

        assert "writable_executable_section" in _signals(_analyse(tmp_path, data))

    def test_a_section_far_larger_in_memory_than_on_disk_is_reported(
        self, tmp_path: Path
    ) -> None:
        """Room reserved for something that will be written at run time."""
        data = PeBuilder().with_section(".text", LOW_ENTROPY).build(
            lie_about_virtual_size=1 << 20
        )

        assert "virtual_size_far_exceeds_raw" in _signals(_analyse(tmp_path, data))


class TestEntryPointSignals:
    def test_an_entry_point_outside_every_section_is_reported(
        self, tmp_path: Path
    ) -> None:
        data = PeBuilder().build(lie_about_entry_point=0x7FFFFFFF)

        assert "entry_point_outside_sections" in _signals(_analyse(tmp_path, data))

    def test_an_entry_point_in_a_later_section_is_reported(self, tmp_path: Path) -> None:
        """Unpacking stubs commonly live in the last section, not the first."""
        data = (
            PeBuilder()
            .with_section(".text", LOW_ENTROPY)
            .with_section(".data", b"payload here" * 32)
            .build(lie_about_entry_point=0x2000)
        )

        assert "entry_point_outside_first_section" in _signals(_analyse(tmp_path, data))

    def test_an_ordinary_entry_point_produces_no_signal(self, tmp_path: Path) -> None:
        signals = _signals(_analyse(tmp_path, _ordinary_pe()))

        assert "entry_point_outside_sections" not in signals
        assert "entry_point_outside_first_section" not in signals


class TestOverlay:
    def test_a_large_overlay_is_reported(self, tmp_path: Path) -> None:
        data = PeBuilder().with_section(".text", LOW_ENTROPY).with_overlay(HIGH_ENTROPY * 4).build()

        assert "large_overlay" in _signals(_analyse(tmp_path, data))

    def test_no_overlay_produces_no_signal(self, tmp_path: Path) -> None:
        assert "large_overlay" not in _signals(_analyse(tmp_path, _ordinary_pe()))


class TestIndication:
    def test_an_ordinary_file_indicates_nothing(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, _ordinary_pe()).features

        assert features["packing_indication"] == "none"
        assert features["contributing_signals"] == []

    def test_a_file_with_every_signal_indicates_strongly(self, tmp_path: Path) -> None:
        data = (
            PeBuilder()
            .with_section("UPX1", HIGH_ENTROPY, characteristics=0xE0000020)
            .with_imports({"kernel32.dll": ["LoadLibraryA"]})
            .with_overlay(HIGH_ENTROPY * 4)
            .build()
        )

        features = _analyse(tmp_path, data).features

        assert features["packing_indication"] == "high"
        assert len(features["contributing_signals"]) >= 4

    def test_the_indication_names_the_signals_that_produced_it(
        self, tmp_path: Path
    ) -> None:
        """Explicable by construction: the inputs are listed beside the output."""
        data = PeBuilder().with_section(".text", HIGH_ENTROPY).build()

        features = _analyse(tmp_path, data).features

        assert set(features["contributing_signals"]) <= {
            signal["name"] for signal in features["signals"]
        }

    def test_the_indication_is_ordinal_and_not_a_probability(
        self, tmp_path: Path
    ) -> None:
        """A number between zero and one would be read as a likelihood of harm."""
        features = _analyse(tmp_path, _ordinary_pe()).features

        assert features["packing_indication"] in {"none", "low", "medium", "high"}
        assert "probability" not in features
        assert "score" not in features


class TestMalformed:
    def test_a_file_that_is_not_a_pe_raises(self, tmp_path: Path) -> None:
        with pytest.raises(Exception, match=r"(?i)pe|format|dos"):
            PackingSignalsAnalyzer().analyze(_write(tmp_path, b"not an executable"))

    def test_a_truncated_pe_raises_rather_than_reporting_no_signals(
        self, tmp_path: Path
    ) -> None:
        """"No signals" and "we could not look" must not be the same answer."""
        with pytest.raises(Exception, match=r"(?i)pe|format|dos|headers"):
            PackingSignalsAnalyzer().analyze(_write(tmp_path, PeBuilder().build(truncate_to=64)))


class TestBoundary:
    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        data = PeBuilder().with_section("UPX0", HIGH_ENTROPY).build()

        assert json.loads(json.dumps(_analyse(tmp_path, data).features))["signals"]

    def test_nothing_in_the_output_judges_the_file(self, tmp_path: Path) -> None:
        data = PeBuilder().with_section("UPX0", HIGH_ENTROPY).build()

        text = repr(_analyse(tmp_path, data).features).lower()

        for word in ("malicious", "benign", "clean", "suspicious", "verdict", "threat"):
            assert word not in text
