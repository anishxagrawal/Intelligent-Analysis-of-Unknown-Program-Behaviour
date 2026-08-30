"""v10 phase 1 - the static feature vector.

The vector is a contract, so the tests read like one: the version is present and
stable, every field has a defined value even when its analyzer never ran, and the
projection reads the right key from the right analyzer. The schema-validation part
of AC-40 is proved by construction - a vector that does not fit the model cannot be
built.

The projection is tested against the analyzer output shapes this codebase actually
ships (``packing_signals``, ``rule_matches``, ``code_signing`` and the structure
analyzers), not against a hypothetical one.
"""

from __future__ import annotations

import json

import pytest
from pydantic import ValidationError

from app.filetypes.base import FileType
from app.triage.vector import (
    FEATURE_VECTOR_VERSION,
    StaticFeatureVector,
    build_feature_vector,
)

pytestmark = pytest.mark.unit

DIGEST = "a" * 64

VERDICT_WORDS = ("clean", "malicious", "benign", "safe", "threat", "infected")


def _vector(
    features: dict[str, object], *, file_type: FileType = FileType.PE
) -> StaticFeatureVector:
    return build_feature_vector(
        sha256=DIGEST,
        analyzer_version="2",
        file_type=file_type,
        features=features,
    )


class TestSchema:
    def test_the_version_is_stamped_on_every_vector(self) -> None:
        assert _vector({}).feature_vector_version == FEATURE_VECTOR_VERSION

    def test_a_vector_is_frozen(self) -> None:
        vector = _vector({})
        with pytest.raises(ValidationError):
            vector.size_bytes = 5  # type: ignore[misc]

    def test_the_file_type_must_be_a_file_type(self) -> None:
        with pytest.raises(ValidationError):
            StaticFeatureVector(sha256=DIGEST, analyzer_version="2", file_type="not-a-type")  # type: ignore[arg-type]


class TestDefaults:
    def test_an_empty_report_produces_a_total_vector_of_defaults(self) -> None:
        vector = _vector({})

        assert vector.size_bytes == 0
        assert vector.section_count == 0
        assert vector.packing_indicator_count == 0
        assert vector.signature_present is False
        assert vector.allowlisted is False
        assert vector.rule_tags == ()

    def test_a_missing_analyzer_never_raises(self) -> None:
        # Only some analyzers present; the rest default rather than KeyError.
        vector = _vector({"byte_profile": {"size_bytes": 10, "shannon_entropy": 3.5}})

        assert vector.size_bytes == 10
        assert vector.whole_file_entropy == 3.5
        assert vector.macros_present is False


class TestProjection:
    def test_it_reads_each_field_from_the_right_analyzer(self) -> None:
        features = {
            "byte_profile": {"size_bytes": 4096, "shannon_entropy": 6.1},
            "chunk_entropy": {"max_entropy": 7.9, "mean_entropy": 5.0},
            "pe_structure": {
                "section_count": 4,
                "is_dll": True,
                "export_count": 2,
                "sections": [
                    {"name": ".text", "entropy": 6.5},
                    {"name": ".data", "entropy": 7.9},
                ],
            },
            "pe_symbols": {"import_count": 3, "export_count": 2},
            "packing_signals": {
                "signal_count": 2,
                "contributing_signals": [
                    "writable_executable_section",
                    "entry_point_outside_sections",
                    "import_poverty",
                ],
                "signals": [
                    {
                        "name": "high_entropy_sections",
                        "evidence": [{"name": ".data", "entropy": 7.9}],
                    },
                ],
            },
            "strings": {"string_count": 12},
            "indicators": {"indicator_count": 3, "counts_by_kind": {"url": 2, "ipv4": 1}},
            "rule_matches": {
                "match_count": 1,
                "matches": [{"rule": "download_and_run_apis", "hits": []}],
            },
            "code_signing": {"signature_present": True, "chain_verified": False},
            "reputation": {"allowlisted": True},
        }
        vector = _vector(features)

        assert vector.size_bytes == 4096
        assert vector.max_window_entropy == 7.9
        assert vector.section_count == 4
        assert vector.max_section_entropy == 7.9
        assert vector.is_dll is True
        assert vector.imported_symbol_count == 3
        assert vector.exports_present is True
        assert vector.entry_point_outside_sections is True
        assert vector.packing_indicator_count == 2
        assert vector.high_entropy_section_count == 1
        assert vector.writable_executable_section_present is True
        assert vector.sparse_import_table is True
        assert vector.string_count == 12
        assert vector.indicator_count == 3
        assert vector.url_indicator_count == 2
        assert vector.rule_match_count == 1
        assert vector.rule_tags == ("download_and_run_apis",)
        assert vector.signature_present is True
        assert vector.signature_chain_verified is False
        assert vector.allowlisted is True

    def test_structure_coalesces_across_formats(self) -> None:
        """An ELF uses the ELF analyzers; the vector shape does not change."""
        features = {
            "elf_structure": {
                "section_count": 7,
                "sections": [{"name": ".text", "entropy": 7.5}],
            },
        }
        vector = _vector(features, file_type=FileType.ELF)

        assert vector.section_count == 7
        assert vector.max_section_entropy == 7.5

    def test_no_verdict_vocabulary_in_the_vector(self) -> None:
        """AC-41: no verdict word appears anywhere in the vector."""
        vector = _vector(
            {
                "packing_signals": {"signal_count": 4},
                "code_signing": {"signature_present": True},
            }
        )
        blob = json.dumps(vector.model_dump(mode="json")).lower()
        for word in VERDICT_WORDS:
            assert word not in blob
