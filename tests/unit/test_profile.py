"""v10 phase 3 - the detonation profile.

AC-42 in miniature: a profile is produced for every file type, and every field
carries the evidence that chose it. The tests check the mapping from file type to
execution method, the two cases that most change how a sample must be run - a DLL
and a macro document - and the timeout bump for packed samples, and they assert an
evidence entry exists for each decision.
"""

from __future__ import annotations

import pytest

from app.filetypes.base import FileType
from app.triage.features import StaticFeatureVector
from app.triage.profile import (
    PACKED_TIMEOUT_MULTIPLIER,
    PROFILE_VERSION,
    ExecutionMethod,
    build_profile,
)

pytestmark = pytest.mark.unit

DIGEST = "a" * 64


def _vector(file_type: FileType = FileType.PE, **overrides: object) -> StaticFeatureVector:
    base: dict[str, object] = {
        "sha256": DIGEST,
        "analyzer_version": "2",
        "file_type": file_type,
    }
    base.update(overrides)
    return StaticFeatureVector(**base)  # type: ignore[arg-type]


class TestExecutionMethod:
    def test_a_pe_executable_runs_directly(self) -> None:
        profile = build_profile(file_type=FileType.PE, vector=_vector(is_dll=False))
        assert profile.execution_method is ExecutionMethod.DIRECT

    def test_a_dll_runs_through_a_host_process_with_an_export(self) -> None:
        profile = build_profile(
            file_type=FileType.PE,
            vector=_vector(is_dll=True),
            preferred_export="Start",
        )
        assert profile.execution_method is ExecutionMethod.HOST_PROCESS
        assert profile.suggested_arguments == ("Start",)
        assert "Start" in profile.evidence["suggested_arguments"]

    def test_a_dll_without_a_usable_export_still_uses_a_host_process(self) -> None:
        profile = build_profile(file_type=FileType.PE, vector=_vector(is_dll=True))
        assert profile.execution_method is ExecutionMethod.HOST_PROCESS
        assert profile.suggested_arguments == ("DllMain",)

    def test_a_script_goes_to_an_interpreter(self) -> None:
        profile = build_profile(file_type=FileType.SCRIPT, vector=_vector(FileType.SCRIPT))
        assert profile.execution_method is ExecutionMethod.INTERPRETER

    def test_a_document_opens_in_a_macro_enabled_host(self) -> None:
        profile = build_profile(
            file_type=FileType.OOXML, vector=_vector(FileType.OOXML, macros_present=True)
        )
        assert profile.execution_method is ExecutionMethod.MACRO_ENABLED_HOST
        assert "macros are present" in profile.evidence["execution_method"]

    def test_an_archive_is_a_container(self) -> None:
        profile = build_profile(file_type=FileType.ARCHIVE, vector=_vector(FileType.ARCHIVE))
        assert profile.execution_method is ExecutionMethod.CONTAINER

    def test_an_unknown_type_is_unsupported_with_a_reason(self) -> None:
        profile = build_profile(file_type=FileType.UNKNOWN, vector=_vector(FileType.UNKNOWN))
        assert profile.execution_method is ExecutionMethod.UNSUPPORTED
        assert "unknown" in profile.evidence["execution_method"]


class TestTimeout:
    def test_a_packed_sample_gets_a_longer_window(self) -> None:
        profile = build_profile(
            file_type=FileType.PE, vector=_vector(packing_indicator_count=2)
        )
        assert profile.timeout_multiplier == PACKED_TIMEOUT_MULTIPLIER

    def test_an_unpacked_sample_gets_the_default_window(self) -> None:
        profile = build_profile(file_type=FileType.PE, vector=_vector())
        assert profile.timeout_multiplier == 1.0


class TestEveryFileType:
    """AC-42: a profile is produced for every file type, with evidence per field."""

    @pytest.mark.parametrize("file_type", list(FileType))
    def test_a_profile_exists_with_evidence_for_every_field(self, file_type: FileType) -> None:
        profile = build_profile(file_type=file_type, vector=_vector(file_type))

        assert profile.profile_version == PROFILE_VERSION
        for field_name in (
            "execution_method",
            "timeout_multiplier",
            "privilege_level",
            "suggested_arguments",
        ):
            assert field_name in profile.evidence
            assert profile.evidence[field_name]


class TestBoundary:
    def test_no_verdict_vocabulary_in_the_profile(self) -> None:
        profile = build_profile(
            file_type=FileType.PE, vector=_vector(is_dll=True, packing_indicator_count=2)
        )
        text = repr(profile.as_features()).lower()

        for word in ("malicious", "benign", "clean", "infected", "verdict", "score"):
            assert word not in text
