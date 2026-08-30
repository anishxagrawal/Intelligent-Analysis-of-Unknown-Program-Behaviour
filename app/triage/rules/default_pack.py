"""The rule pack this project ships with.

Small on purpose. A pack that fires on everything is a pack nobody reads, and
every rule here has to justify the line it will add to a report. The rules
describe *capabilities a file names*: an API it imports, a command form it
contains, a document feature it declares. None of them says what that means -
plenty of legitimate software downloads files and starts processes - and the
descriptions are written so a reader can tell what fired without opening the
sample.

Operators are expected to extend this with their own pack; ``load_pack`` reads
one from disk and the version of whichever pack ran lands on the report.

Two rules the pack deliberately does not contain:

**No packer identification.** Naming a product from a section name needs
signatures that age badly, and v9's packing analyzer already reports the
underlying evidence.

**No verdict words.** A rule called ``trojan_downloader`` would be a
classification, and classification needs dynamic evidence this stage does not
have.
"""

from __future__ import annotations

from typing import Any

from app.triage.rules.engine import RulePack

#: Bump when a rule is added, removed, or changes meaning. It is recorded on
#: every report that ran this pack.
DEFAULT_PACK_VERSION = "builtin-1"

DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "name": "encoded_powershell_command",
        "description": (
            "A PowerShell command line carrying a base64-encoded script, which hides "
            "what is being run from anything reading the command line."
        ),
        "patterns": [
            {"text": "-EncodedCommand", "nocase": True, "wide": True},
            {"text": "-enc ", "nocase": True, "wide": True},
            {"text": "FromBase64String", "wide": True},
        ],
    },
    {
        "name": "scripting_host_automation",
        "description": (
            "Names the Windows scripting host objects used to run commands or write "
            "files from a script."
        ),
        "patterns": [
            {"text": "WScript.Shell", "wide": True},
            {"text": "Scripting.FileSystemObject", "wide": True},
            {"text": "Shell.Application", "wide": True},
        ],
    },
    {
        "name": "download_and_run_apis",
        "description": (
            "Imports both a way to fetch a file and a way to start a process, which "
            "together are the shape of a downloader."
        ),
        "condition": {"count": 2},
        "patterns": [
            {"text": "URLDownloadToFile", "wide": True},
            {"text": "InternetOpenUrl", "wide": True},
            {"text": "WinHttpOpenRequest", "wide": True},
            {"text": "ShellExecute", "wide": True},
            {"text": "CreateProcess", "wide": True},
        ],
    },
    {
        "name": "process_injection_apis",
        "description": (
            "Imports the combination used to write code into another process and run "
            "it there: allocate, write, and start a thread."
        ),
        "condition": {"count": 3},
        "patterns": [
            {"text": "VirtualAllocEx", "wide": True},
            {"text": "WriteProcessMemory", "wide": True},
            {"text": "CreateRemoteThread", "wide": True},
            {"text": "NtUnmapViewOfSection", "wide": True},
            {"text": "SetThreadContext", "wide": True},
            {"text": "QueueUserAPC", "wide": True},
        ],
    },
    {
        "name": "persistence_registry_keys",
        "description": (
            "Names a registry location that starts a program at login or boot."
        ),
        "patterns": [
            {"text": "CurrentVersion\\\\Run", "nocase": True, "wide": True},
            {"text": "CurrentVersion\\\\RunOnce", "nocase": True, "wide": True},
            {"text": "CurrentControlSet\\\\Services", "nocase": True, "wide": True},
        ],
    },
    {
        "name": "vba_auto_execution",
        "description": (
            "A document macro that runs when the document is opened or closed, "
            "without the reader choosing to run anything."
        ),
        "applies_to": ["ole", "ooxml"],
        "patterns": [
            {"text": "AutoOpen"},
            {"text": "Document_Open"},
            {"text": "Workbook_Open"},
            {"text": "AutoExec"},
        ],
    },
    {
        "name": "vba_shell_execution",
        "description": "A document macro that starts a program.",
        "applies_to": ["ole", "ooxml"],
        "patterns": [
            {"text": "Shell("},
            {"text": "CreateObject("},
        ],
    },
    {
        "name": "dotnet_assembly_marker",
        "description": (
            "Carries the .NET metadata signature, so the real logic is managed code "
            "that a native disassembler will not show."
        ),
        "patterns": [{"hex": "42534a42", "label": "BSJB metadata signature"}],
    },
    {
        "name": "embedded_executable_header",
        "description": (
            "Contains a DOS header followed by a PE signature somewhere other than "
            "the start of the file, which is what carrying a second executable looks "
            "like."
        ),
        "condition": "all",
        "patterns": [
            {"hex": "4d5a90000300", "label": "DOS header"},
            {"hex": "50450000", "label": "PE signature"},
        ],
    },
]


def default_pack() -> RulePack:
    """The built-in pack, validated on every call.

    Validated rather than cached: the validation is cheap, and a pack that only
    fails to load in production is the failure mode this is guarding against.
    """
    return RulePack.from_dict({"version": DEFAULT_PACK_VERSION, "rules": DEFAULT_RULES})
