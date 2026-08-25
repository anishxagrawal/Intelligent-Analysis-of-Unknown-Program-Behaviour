"""v10 - the artifact orchestrator that both the worker and the API use.

One place derives the three artifacts, so the stored copy and any recomputed copy
agree. These tests check the orchestration wires the three together and that the
export chosen for a DLL profile comes from the file's own export table.
"""

from __future__ import annotations

import pytest

from app.filetypes.base import FileType
from app.triage.artifacts import compute_artifacts, preferred_export
from app.triage.features import FEATURE_VECTOR_VERSION

pytestmark = pytest.mark.unit

DIGEST = "a" * 64


class TestComputeArtifacts:
    def test_it_produces_all_three_artifacts_and_a_priority(self) -> None:
        features = {
            "byte_profile": {"size_bytes": 100, "shannon_entropy": 5.0},
            "pe_structure": {"section_count": 3, "is_dll": True},
            "pe_symbols": {"exports": [{"name": "Start"}], "export_count": 1},
            "pe_packing": {"indicator_count": 2, "max_section_entropy": 7.8},
        }
        artifacts = compute_artifacts(
            sha256=DIGEST,
            analyzer_version="2",
            file_type=FileType.PE,
            features=features,
        )

        assert artifacts.feature_vector["feature_vector_version"] == FEATURE_VECTOR_VERSION
        assert artifacts.feature_vector["is_dll"] is True
        assert artifacts.triage_signal["priority"]
        assert isinstance(artifacts.triage_priority, int)
        # The DLL profile picked the export from the file's export table.
        assert artifacts.detonation_profile["execution_method"] == "host_process"
        assert artifacts.detonation_profile["suggested_arguments"] == ["Start"]

    def test_the_feature_vector_serialises_to_json_types(self) -> None:
        artifacts = compute_artifacts(
            sha256=DIGEST, analyzer_version="2", file_type=FileType.ELF, features={}
        )
        # file_type is an enum; model_dump(mode="json") renders it as its value.
        assert artifacts.feature_vector["file_type"] == "elf"


class TestPreferredExport:
    def test_it_picks_the_first_named_export(self) -> None:
        features = {"pe_symbols": {"exports": [{"name": None}, {"name": "Real"}]}}
        assert preferred_export(features) == "Real"

    def test_it_is_none_without_a_named_export(self) -> None:
        assert preferred_export({"pe_symbols": {"exports": [{"name": None}]}}) is None
        assert preferred_export({}) is None
