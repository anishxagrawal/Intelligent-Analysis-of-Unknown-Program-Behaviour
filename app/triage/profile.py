"""The detonation profile: a recommendation for how Stage 3 should run a sample.

Static triage cannot run anything, but it can read enough of a file's shape to
say how it would have to be run: an executable runs directly, a DLL runs through
a host process against one of its exports, a script runs under an interpreter,
and a macro-bearing document runs by being opened in the application that hosts
its macros. The profile records that recommendation, plus the privilege level
and a timeout multiplier for samples whose construction suggests they will take
longer to do anything, and it attaches the evidence that chose each field.

It is a recommendation, not an instruction and not a verdict. Stage 3 owns the
decision; the profile owns the reasoning it starts from. Every field carries its
evidence for exactly that reason - so the orchestrator, and a human reading after
the fact, can see why each choice was made and override it.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict

from app.filetypes.base import FileType


class _FeatureCarrier(Protocol):
    """Anything that carries a report's namespaced features.

    Both the domain ``TriageReport`` and the persisted ``StaticReport`` row
    satisfy this, so the profile builds from either without importing a concrete
    type it does not need.
    """

    @property
    def features(self) -> Mapping[str, Mapping[str, Any]]: ...


#: Version of the rules below. Bump it when a mapping or a multiplier changes
#: meaning, so a stored profile stays explicable.
PROFILE_RULES_VERSION = "1"

#: Timeout multipliers by packing indication. A packed sample spends real time
#: unpacking itself before it does anything observable, and a fixed timeout that
#: suits an unpacked file cuts a packed one off mid-unpack.
PACKING_TIMEOUT_MULTIPLIERS = {"high": 3.0, "medium": 2.0, "low": 1.5}

#: PE subsystems that need to run with elevated privilege to do anything. A
#: native-subsystem image is a driver; run as a normal user it cannot load.
ELEVATED_SUBSYSTEMS = frozenset({"native"})


class DetonationProfile(BaseModel):
    """How Stage 3 is recommended to run one sample, and why.

    ``evidence`` maps each decided field to the reason it was decided, so no
    field is a bare assertion. Descriptive: nothing here says the sample is
    harmful, only how it would execute.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    profile_rules_version: str
    file_type: str
    execution_method: str
    arguments: list[str]
    privilege: str
    timeout_multiplier: float
    evidence: dict[str, str]


def build_detonation_profile(report: _FeatureCarrier, file_type: FileType) -> DetonationProfile:
    """Recommend how to detonate ``report``'s sample, with evidence per field."""
    evidence: dict[str, str] = {}
    method, arguments = _method(report, file_type, evidence)
    privilege = _privilege(report, file_type, evidence)
    multiplier = _timeout_multiplier(report, evidence)

    return DetonationProfile(
        profile_rules_version=PROFILE_RULES_VERSION,
        file_type=file_type.value,
        execution_method=method,
        arguments=arguments,
        privilege=privilege,
        timeout_multiplier=multiplier,
        evidence=evidence,
    )


def _method(
    report: _FeatureCarrier, file_type: FileType, evidence: dict[str, str]
) -> tuple[str, list[str]]:
    """The execution method and its arguments, recording why in ``evidence``."""
    if file_type is FileType.PE:
        if _flag(report, "pe_structure", "is_dll"):
            return _dll_method(report, evidence)
        evidence["execution_method"] = "the PE is an executable image, so it runs directly"
        evidence["arguments"] = "an executable takes no launch arguments from static triage"
        return "direct", []

    if file_type in (FileType.ELF, FileType.MACH_O):
        evidence["execution_method"] = (
            f"a {file_type.value} program is an executable image, so it runs directly"
        )
        evidence["arguments"] = "an executable takes no launch arguments from static triage"
        return "direct", []

    if file_type is FileType.SCRIPT:
        evidence["execution_method"] = (
            "the container is a script; the analysis environment selects the interpreter "
            "from the shebang or extension"
        )
        evidence["arguments"] = "the script path is the only argument, supplied by the environment"
        return "interpreter", []

    if file_type in (FileType.OLE, FileType.OOXML):
        analyzer = "ole_structure" if file_type is FileType.OLE else "ooxml_document"
        has_macros = _flag(report, analyzer, "macros_present")
        evidence["execution_method"] = (
            "the document is opened in its macro-enabled host application"
            + (
                "; macros were detected and run on open"
                if has_macros
                else "; no macros were detected, so opening exercises the parser only"
            )
        )
        evidence["arguments"] = "the document path is the only argument, supplied by the host"
        return "macro_enabled_host_application", []

    # Archive, PDF, unknown and anything added later: no single automated
    # execution method. Said plainly rather than guessed.
    evidence["execution_method"] = (
        f"no automated execution method applies to a {file_type.value} container; "
        "its handling is decided by the analysis environment"
    )
    evidence["arguments"] = "no launch arguments apply without an execution method"
    return "none", []


def _dll_method(report: _FeatureCarrier, evidence: dict[str, str]) -> tuple[str, list[str]]:
    """A DLL runs through a host process against a chosen export."""
    export = _chosen_export(report)
    if export is not None:
        evidence["execution_method"] = "the PE is a DLL, so a host process loads it"
        evidence["arguments"] = f"export {export!r} was chosen as the entry to call"
        return "host_process", [export]

    evidence["execution_method"] = "the PE is a DLL, so a host process loads it"
    evidence["arguments"] = (
        "no named export was recovered; the host process selects an ordinal at run time"
    )
    return "host_process", []


def _chosen_export(report: _FeatureCarrier) -> str | None:
    """The first named export, or an ordinal reference, or nothing.

    A name is preferred because it is stable and legible; an ordinal is the
    fallback the loader itself uses when there is no name.
    """
    exports = _value(report, "pe_symbols", "exports")
    if not isinstance(exports, list):
        return None
    for entry in exports:
        if isinstance(entry, dict):
            name = entry.get("name")
            if isinstance(name, str) and name:
                return name
    for entry in exports:
        if isinstance(entry, dict) and isinstance(entry.get("ordinal"), int):
            return f"#{entry['ordinal']}"
    return None


def _privilege(report: _FeatureCarrier, file_type: FileType, evidence: dict[str, str]) -> str:
    """User by default; elevated only where the format cannot load without it."""
    if file_type is FileType.PE:
        subsystem = _value(report, "pe_structure", "subsystem")
        if isinstance(subsystem, str) and subsystem in ELEVATED_SUBSYSTEMS:
            evidence["privilege"] = (
                f"the {subsystem!r} subsystem indicates a driver, which cannot load as a "
                "normal user"
            )
            return "admin"
    evidence["privilege"] = "run as a normal user; no static evidence requires elevation"
    return "user"


def _timeout_multiplier(report: _FeatureCarrier, evidence: dict[str, str]) -> float:
    """Longer for packed samples, which spend time unpacking before acting."""
    indication = _value(report, "packing_signals", "packing_indication")
    if isinstance(indication, str):
        multiplier = PACKING_TIMEOUT_MULTIPLIERS.get(indication)
        if multiplier is not None:
            evidence["timeout_multiplier"] = (
                f"packing indication {indication!r} suggests time spent unpacking before "
                "observable activity"
            )
            return multiplier
    evidence["timeout_multiplier"] = "no packing indication; the base timeout applies"
    return 1.0


def _value(report: _FeatureCarrier, analyzer: str, key: str) -> Any:
    section = report.features.get(analyzer)
    if not section:
        return None
    return section.get(key)


def _flag(report: _FeatureCarrier, analyzer: str, key: str) -> bool:
    return bool(_value(report, analyzer, key))
