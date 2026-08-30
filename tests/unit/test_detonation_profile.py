"""The detonation profile: how Stage 3 should run this sample, and why.

The profile recommends an execution method, arguments, a privilege level and a
timeout multiplier, and records the evidence that chose each field. It is a
recommendation for an orchestrator, computed by versioned rules from the static
report - not a claim about the sample. Every supported container format produces
one (AC-42), and nothing in it is a verdict (AC-41).
"""

from __future__ import annotations

import json

import pytest

from app.filetypes.base import FileType
from app.triage.base import AnalyzerResult, TriageReport
from app.triage.profile import (
    PROFILE_RULES_VERSION,
    DetonationProfile,
    build_detonation_profile,
)

pytestmark = pytest.mark.unit

VERDICT_WORDS = ("clean", "malicious", "benign", "safe", "threat", "infected")

#: The four canonical execution methods named in the plan.
METHODS = {"direct", "host_process", "interpreter", "macro_enabled_host_application", "none"}


def _report(*results: AnalyzerResult) -> TriageReport:
    return TriageReport.from_results(sha256="a" * 64, analyzer_version="1", results=list(results))


def _profile(*results: AnalyzerResult, file_type: FileType) -> DetonationProfile:
    return build_detonation_profile(_report(*results), file_type)


def test_profile_carries_the_current_rules_version() -> None:
    profile = _profile(
        AnalyzerResult.ok("pe_structure", {"is_dll": False}), file_type=FileType.PE
    )
    assert profile.profile_rules_version == PROFILE_RULES_VERSION


def test_an_executable_pe_runs_directly() -> None:
    profile = _profile(
        AnalyzerResult.ok("pe_structure", {"is_dll": False, "subsystem": "windows_gui"}),
        file_type=FileType.PE,
    )
    assert profile.execution_method == "direct"
    assert profile.arguments == []


def test_a_dll_runs_through_a_host_process_with_a_chosen_export() -> None:
    profile = _profile(
        AnalyzerResult.ok("pe_structure", {"is_dll": True, "subsystem": "windows_gui"}),
        AnalyzerResult.ok(
            "pe_symbols",
            {
                "export_count": 2,
                "exports": [
                    {"name": "DoWork", "ordinal": 1, "address": 0x1000},
                    {"name": "Helper", "ordinal": 2, "address": 0x1100},
                ],
            },
        ),
        file_type=FileType.PE,
    )
    assert profile.execution_method == "host_process"
    assert "DoWork" in profile.arguments
    assert "arguments" in profile.evidence


def test_a_dll_with_only_ordinal_exports_is_called_by_ordinal() -> None:
    profile = _profile(
        AnalyzerResult.ok("pe_structure", {"is_dll": True}),
        AnalyzerResult.ok(
            "pe_symbols",
            {"export_count": 1, "exports": [{"name": "", "ordinal": 7, "address": 0x1000}]},
        ),
        file_type=FileType.PE,
    )
    assert profile.execution_method == "host_process"
    assert profile.arguments == ["#7"]


def test_a_dll_with_no_usable_export_falls_back_to_the_hosts_choice() -> None:
    profile = _profile(
        AnalyzerResult.ok("pe_structure", {"is_dll": True}),
        AnalyzerResult.ok("pe_symbols", {"export_count": 0, "exports": []}),
        file_type=FileType.PE,
    )
    assert profile.execution_method == "host_process"
    assert profile.arguments == []


def test_an_elf_runs_directly() -> None:
    profile = _profile(
        AnalyzerResult.ok("elf_structure", {"elf_type": "ET_EXEC"}), file_type=FileType.ELF
    )
    assert profile.execution_method == "direct"


def test_a_script_runs_under_an_interpreter() -> None:
    profile = _profile(file_type=FileType.SCRIPT)
    assert profile.execution_method == "interpreter"


def test_a_macro_document_opens_in_a_macro_enabled_host() -> None:
    for file_type, analyzer in (
        (FileType.OLE, "ole_structure"),
        (FileType.OOXML, "ooxml_document"),
    ):
        profile = _profile(
            AnalyzerResult.ok(analyzer, {"macros_present": True}), file_type=file_type
        )
        assert profile.execution_method == "macro_enabled_host_application"
        assert "macro" in profile.evidence["execution_method"].lower()


def test_a_packed_sample_gets_a_longer_timeout() -> None:
    packed = _profile(
        AnalyzerResult.ok("pe_structure", {"is_dll": False}),
        AnalyzerResult.ok("packing_signals", {"packing_indication": "high", "signal_count": 4}),
        file_type=FileType.PE,
    )
    plain = _profile(
        AnalyzerResult.ok("pe_structure", {"is_dll": False}),
        AnalyzerResult.ok("packing_signals", {"packing_indication": "none", "signal_count": 0}),
        file_type=FileType.PE,
    )
    assert packed.timeout_multiplier > plain.timeout_multiplier
    assert "packing" in packed.evidence["timeout_multiplier"].lower()


def test_a_native_subsystem_binary_is_run_with_elevated_privilege() -> None:
    profile = _profile(
        AnalyzerResult.ok("pe_structure", {"is_dll": False, "subsystem": "native"}),
        file_type=FileType.PE,
    )
    assert profile.privilege == "admin"


def test_every_file_type_produces_a_profile_with_evidence_for_each_field() -> None:
    """AC-42: a profile exists for every supported file type, evidence per field."""
    for file_type in FileType:
        profile = build_detonation_profile(_report(), file_type)
        assert profile.execution_method in METHODS
        # Evidence for each of the four decided fields.
        for field in ("execution_method", "arguments", "privilege", "timeout_multiplier"):
            assert field in profile.evidence
            assert profile.evidence[field]


def test_supported_types_get_a_real_execution_method() -> None:
    supported = {
        FileType.PE: "direct",
        FileType.ELF: "direct",
        FileType.MACH_O: "direct",
        FileType.SCRIPT: "interpreter",
        FileType.OLE: "macro_enabled_host_application",
        FileType.OOXML: "macro_enabled_host_application",
    }
    for file_type, method in supported.items():
        profile = build_detonation_profile(_report(), file_type)
        assert profile.execution_method == method


def test_profile_contains_no_verdict_vocabulary() -> None:
    profile = _profile(
        AnalyzerResult.ok("pe_structure", {"is_dll": True}),
        AnalyzerResult.ok("packing_signals", {"packing_indication": "high", "signal_count": 4}),
        file_type=FileType.PE,
    )
    blob = json.dumps(profile.model_dump()).lower()
    for word in VERDICT_WORDS:
        assert word not in blob, f"verdict word {word!r} leaked into the detonation profile"
