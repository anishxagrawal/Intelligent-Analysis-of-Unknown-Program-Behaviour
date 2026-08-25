"""The detonation profile: how Stage 3 should try to run a sample.

Static triage cannot say whether a file is dangerous, but it can say a great deal
about how to make it *act*, and that is what a detonation profile is: a
recommendation, computed by versioned rules, that Stage 3 consumes when it sets up
an execution. A DLL does nothing when double-clicked and everything when its export
is called through a host process; a macro-laden document needs the application that
runs macros; a script needs its interpreter. Getting this wrong wastes a
detonation - the most expensive thing the pipeline does - on a sample that never
ran.

Two things keep it honest:

**Every field carries its evidence.** The profile records not just "run through a
host process" but *why* - "the PE is marked as a DLL". A recommendation a person
cannot check is one they cannot correct, and Stage 3 operators will need to correct
these.

**A profile is produced for every file type, including the ones this version cannot
run.** An archive is reported as a container to unpack, not given a fabricated
execution method; an unknown file is reported as unsupported with the reason. A
profile that quietly omitted the hard cases would let them fall through Stage 3
unnoticed, which is worse than naming them.

It is still not a verdict. Recommending that a sample be run with a longer timeout
because it looks packed says nothing about whether it is malicious - only that a
packed sample takes longer to reveal itself, and cutting it off early would waste
the run.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from app.filetypes.base import FileType
from app.triage.features import StaticFeatureVector

#: The version of the profile rules. Bump it whenever a rule changes, so a stored
#: recommendation is always paired with the logic that produced it.
PROFILE_VERSION = "1"

#: The timeout multiplier applied when a sample looks packed or otherwise likely to
#: delay. Packed samples spend their first seconds unpacking, and a stub that sleeps
#: before acting is a known evasion; a longer window costs some queue time and buys
#: the difference between "no activity observed" and actually seeing the payload.
PACKED_TIMEOUT_MULTIPLIER = 2.0


class ExecutionMethod(StrEnum):
    """How Stage 3 should attempt to run the sample."""

    #: Run the file itself.
    DIRECT = "direct"

    #: Load through a host process and call an export - a DLL run via rundll32.
    HOST_PROCESS = "host_process"

    #: Hand the file to its language interpreter.
    INTERPRETER = "interpreter"

    #: Open in the application that runs its macros - a document in an office host.
    MACRO_ENABLED_HOST = "macro_enabled_host"

    #: Open in a viewer application - a PDF in a reader.
    DOCUMENT_VIEWER = "document_viewer"

    #: Not executable on its own: unpack it and triage the contents.
    CONTAINER = "container"

    #: No execution method is known for this file type in this version.
    UNSUPPORTED = "unsupported"


class PrivilegeLevel(StrEnum):
    """The privilege Stage 3 should grant the detonation."""

    STANDARD = "standard"
    ELEVATED = "elevated"


@dataclass(frozen=True, slots=True)
class DetonationProfile:
    """A recommendation for how to detonate one sample, with evidence per field."""

    profile_version: str
    file_type: FileType
    execution_method: ExecutionMethod
    suggested_arguments: tuple[str, ...]
    privilege_level: PrivilegeLevel
    timeout_multiplier: float
    #: One entry per decision, mapping the field name to the reason it was chosen.
    evidence: dict[str, str] = field(default_factory=dict)

    def as_features(self) -> dict[str, Any]:
        return {
            "profile_version": self.profile_version,
            "file_type": self.file_type.value,
            "execution_method": self.execution_method.value,
            "suggested_arguments": list(self.suggested_arguments),
            "privilege_level": self.privilege_level.value,
            "timeout_multiplier": self.timeout_multiplier,
            "evidence": dict(self.evidence),
        }


def build_profile(
    *,
    file_type: FileType,
    vector: StaticFeatureVector,
    preferred_export: str | None = None,
) -> DetonationProfile:
    """Recommend how to detonate a sample of ``file_type`` given its features.

    ``preferred_export`` is the export a DLL should be run through, chosen by the
    caller from the report's export list (a name from the file, so data). It is
    optional: a DLL with no usable export is still recommended for a host process,
    with the default entry noted, rather than being demoted to a method that would
    not run it.
    """
    method, arguments, method_evidence = _method(file_type, vector, preferred_export)
    multiplier, timeout_evidence = _timeout(vector)

    evidence = {
        "execution_method": method_evidence,
        "timeout_multiplier": timeout_evidence,
        "privilege_level": "standard privilege unless evidence calls for more; none here does",
        "suggested_arguments": _argument_evidence(method, arguments),
    }

    return DetonationProfile(
        profile_version=PROFILE_VERSION,
        file_type=file_type,
        execution_method=method,
        suggested_arguments=arguments,
        privilege_level=PrivilegeLevel.STANDARD,
        timeout_multiplier=multiplier,
        evidence=evidence,
    )


def _method(
    file_type: FileType, vector: StaticFeatureVector, preferred_export: str | None
) -> tuple[ExecutionMethod, tuple[str, ...], str]:
    """The execution method, its arguments, and the evidence for choosing it."""
    if file_type is FileType.PE:
        if vector.is_dll:
            export = preferred_export or "DllMain"
            return (
                ExecutionMethod.HOST_PROCESS,
                (export,),
                "PE is marked as a DLL, so it is run through a host process calling an export",
            )
        return (
            ExecutionMethod.DIRECT,
            (),
            "PE is an executable image, so it is run directly",
        )
    if file_type in {FileType.ELF, FileType.MACH_O}:
        return (
            ExecutionMethod.DIRECT,
            (),
            f"{file_type.value} is an executable image, so it is run directly",
        )
    if file_type is FileType.SCRIPT:
        return (
            ExecutionMethod.INTERPRETER,
            (),
            "a script is handed to its interpreter rather than executed as a binary",
        )
    if file_type in {FileType.OLE, FileType.OOXML}:
        detail = "an office document is opened in a macro-enabled host application"
        if vector.macros_present:
            detail += "; macros are present"
        return (ExecutionMethod.MACRO_ENABLED_HOST, (), detail)
    if file_type is FileType.PDF:
        return (
            ExecutionMethod.DOCUMENT_VIEWER,
            (),
            "a PDF is opened in a viewer application",
        )
    if file_type is FileType.ARCHIVE:
        return (
            ExecutionMethod.CONTAINER,
            (),
            "an archive is not executable on its own: unpack it and triage the contents",
        )
    return (
        ExecutionMethod.UNSUPPORTED,
        (),
        f"no execution method is known for file type {file_type.value} in this version",
    )


def _timeout(vector: StaticFeatureVector) -> tuple[float, str]:
    """The timeout multiplier and why it was chosen."""
    if vector.packing_indicator_count >= 1:
        return (
            PACKED_TIMEOUT_MULTIPLIER,
            (
                f"{vector.packing_indicator_count} packing indicator(s): a packed sample "
                "spends its first seconds unpacking, so it is given a longer window"
            ),
        )
    return (1.0, "no packing indicators, so the default window applies")


def _argument_evidence(method: ExecutionMethod, arguments: tuple[str, ...]) -> str:
    if method is ExecutionMethod.HOST_PROCESS and arguments:
        return f"the host process calls the export {arguments[0]!r}"
    return "no arguments are required for this execution method"
