"""The rule pack this version ships, and its version.

A pack, not a framework: a handful of rules over content this project already
extracts, each one describing a shape that is worth being able to find later
without claiming to know what it means. The rules here look for embedded or
encoded executables, common launcher and command strings, and script-host
invocations - the things that are interesting to *look at* in Stage 4's
telemetry, which is exactly why recording them here as candidates rather than
findings is the honest thing to do.

Every tag is descriptive. There is no tag that says a file is bad, because a
rule cannot know that: an installer legitimately carries an embedded executable,
and a system administration script legitimately launches PowerShell. The tag
says what is present; the significance is a question for evidence Stage 2 does
not have.

**The version is date-based and is bumped whenever a rule changes.** It is
recorded on every report, so a match is always paired with the pack that produced
it. Bumping it is what turns an improved rule into a re-triage rather than a
silent disagreement between two reports.
"""

from __future__ import annotations

from app.triage.rules.engine import Match, Pattern, Rule, RulePack

#: The shipped pack version. Date plus a within-day counter. Bump it whenever any
#: rule below changes - a new rule, a changed pattern, a changed tag - because the
#: report keys a match to this string.
RULE_PACK_VERSION = "2026.08.1"


#: The rules, in evaluation order. Order is stable so two runs of one sample
#: produce the same report, and it is the order reported when the time budget
#: stops a run early.
_RULES: tuple[Rule, ...] = (
    Rule(
        name="pe_dos_stub",
        description=(
            "The message a PE's DOS stub prints when run under DOS. Present in "
            "every ordinary PE and in an executable embedded inside another file."
        ),
        patterns=(
            Pattern("dos_stub", b"This program cannot be run in DOS mode"),
        ),
        tags=("pe_marker",),
    ),
    Rule(
        name="base64_pe_header",
        description=(
            "A PE header ('MZ...') in Base64. A common way to carry an executable "
            "as text through a channel that expects text."
        ),
        patterns=(
            # Base64 of the first bytes of a typical MZ header.
            Pattern("b64_mz", b"TVqQAA"),
            Pattern("b64_mz_alt", b"TVpQAA"),
        ),
        tags=("encoded_executable",),
    ),
    Rule(
        name="powershell_encoded_command",
        description=(
            "PowerShell invoked with an encoded command line. Legitimate tooling "
            "uses it; so does obfuscated delivery. Recorded, not judged."
        ),
        patterns=(
            Pattern("enc", b"-EncodedCommand", nocase=True, wide=True),
            Pattern("enc_short", b"-enc ", nocase=True, wide=True),
            Pattern("noprofile", b"-NoProfile", nocase=True, wide=True),
        ),
        match=Match.ANY,
        tags=("script_launcher",),
    ),
    Rule(
        name="shell_command_execution",
        description=(
            "A shell being handed a command to run. A building block of many "
            "delivery chains and of much ordinary automation alike."
        ),
        patterns=(
            Pattern("cmd_c", b"cmd.exe /c", nocase=True, wide=True),
            Pattern("cmd_k", b"cmd.exe /k", nocase=True, wide=True),
            Pattern("powershell", b"powershell", nocase=True, wide=True),
            Pattern("wscript_shell", b"WScript.Shell", nocase=True, wide=True),
        ),
        match=Match.ANY,
        tags=("command_execution",),
    ),
    Rule(
        name="script_downloader",
        description=(
            "Calls that fetch content over the network from a script. Present in "
            "updaters and installers as well as in downloaders."
        ),
        patterns=(
            Pattern("net_webclient", b"Net.WebClient", nocase=True, wide=True),
            Pattern("downloadstring", b"DownloadString", nocase=True, wide=True),
            Pattern("invoke_webrequest", b"Invoke-WebRequest", nocase=True, wide=True),
            Pattern("urlmon", b"URLDownloadToFile", nocase=True, wide=True),
        ),
        match=Match.ANY,
        tags=("network_fetch",),
    ),
)


#: The pack the triage analyzer evaluates. Assembled once at import.
DEFAULT_RULE_PACK = RulePack(version=RULE_PACK_VERSION, rules=_RULES)
