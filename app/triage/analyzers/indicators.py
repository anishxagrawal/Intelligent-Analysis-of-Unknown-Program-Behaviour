"""Candidate indicators: things in a file's text worth looking for later.

The word *candidate* is doing real work here. A URL in a string table is not
network activity. It is a string with the shape of a URL, in a file that has not
been run. Whether the sample ever contacts it is a question Stage 4 answers, and
whether that matters is Stage 6's. What this analyzer produces is a list of
things to look for in the telemetry, each with the offset it came from.

That distinction is the difference between a report an analyst trusts and one
they stop reading. A pipeline that presents extracted strings as observed
behaviour says every sample carrying a documentation URL phoned home.

Three rules, all tested:

**Nothing is validated.** No DNS lookup, no connection, no reputation check.
The network is not touched, and cannot be: an extracted host is text.

**Nothing is opened.** A path found in a sample is evidence about the sample. If
anything here passed one to the filesystem, a sample would get to choose what
this system reads.

**Everything network-shaped is defanged.** Reports get read in browsers, chat
clients and terminals, all of which turn URLs into links. The raw value is kept
beside the defanged one because Stage 6 has to match these against telemetry,
and telemetry is not defanged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.filetypes.base import FileType
from app.triage.analyzers.strings import StringsAnalyzer
from app.triage.base import Findings

#: How many candidates are listed. The count of what was found survives the cap.
DEFAULT_MAX_INDICATORS = 1024

URL = "url"
IPV4 = "ipv4"
IPV6 = "ipv6"
DOMAIN = "domain"
EMAIL = "email"
REGISTRY_KEY = "registry_key"
WINDOWS_PATH = "windows_path"
UNIX_PATH = "unix_path"

#: Kinds that name something on a network, and are therefore defanged.
NETWORK_KINDS = frozenset({URL, IPV4, IPV6, DOMAIN, EMAIL})

#: Extensions that make a dotted name a filename rather than a hostname.
#: ``kernel32.dll`` has the shape of a domain, and reporting it as one would
#: bury the real hosts in noise from every import table ever written.
_FILE_SUFFIXES = frozenset(
    {
        "dll",
        "exe",
        "sys",
        "bin",
        "dat",
        "tmp",
        "log",
        "txt",
        "cfg",
        "ini",
        "xml",
        "json",
        "so",
        "dylib",
        "png",
        "jpg",
        "ico",
        "pdb",
        "manifest",
    }
)

#: Registry roots, long and short. The short forms appear as often as the long
#: ones in real samples.
_REGISTRY_ROOTS = (
    "HKEY_LOCAL_MACHINE",
    "HKEY_CURRENT_USER",
    "HKEY_CLASSES_ROOT",
    "HKEY_USERS",
    "HKEY_CURRENT_CONFIG",
    "HKLM",
    "HKCU",
    "HKCR",
    "HKU",
)

PATTERNS: dict[str, re.Pattern[str]] = {
    # Stops at whitespace, quotes and angle brackets, then trailing punctuation
    # is trimmed: a sentence ending in a URL should not put the full stop in it.
    URL: re.compile(r"\b(?:https?|ftp|ftps)://[^\s\"'<>{}|\\^`]+"),
    IPV4: re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    IPV6: re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"),
    EMAIL: re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b"),
    DOMAIN: re.compile(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}\b"),
    REGISTRY_KEY: re.compile(
        r"\b(?:" + "|".join(_REGISTRY_ROOTS) + r")\\[^\s\"'<>|]{2,300}"
    ),
    WINDOWS_PATH: re.compile(r"\b[A-Za-z]:\\[^\s\"'<>|*?]{2,300}"),
    UNIX_PATH: re.compile(r"(?:/[A-Za-z0-9._+-]{1,64}){2,}"),
}

#: Characters a sentence puts after a URL that are not part of it.
_TRAILING = ".,;:!?)]}'\""


@dataclass(frozen=True, slots=True)
class _Candidate:
    kind: str
    value: str
    offset: int
    start: int
    end: int


class IndicatorsAnalyzer:
    """Network, filesystem and registry candidates found in a file's text."""

    name = "indicators"
    applies_to: frozenset[FileType] | None = None

    def __init__(
        self,
        *,
        max_indicators: int = DEFAULT_MAX_INDICATORS,
        strings: StringsAnalyzer | None = None,
    ) -> None:
        self._max_indicators = max_indicators
        # Its own extraction rather than the strings analyzer's output.
        # Analyzers run in separate processes and must not depend on each
        # other's results; the cost is one extra pass over the file, and the
        # benefit is that a broken strings analyzer costs only strings.
        self._strings = strings or StringsAnalyzer()

    def analyze(self, path: Path) -> Findings:
        """Find candidates in every readable run, keeping where each came from."""
        extracted = self._strings.analyze(path)

        candidates: list[_Candidate] = []
        for entry in extracted.features["strings"]:
            candidates.extend(_scan(entry["text"], int(entry["offset"])))

        total = len(candidates)
        caps_hit: list[str] = []
        listed = candidates
        if total > self._max_indicators:
            caps_hit.append("max_indicators")
            listed = candidates[: self._max_indicators]

        counts: dict[str, int] = {}
        for candidate in candidates:
            counts[candidate.kind] = counts.get(candidate.kind, 0) + 1

        features: dict[str, Any] = {
            "indicator_count": total,
            "indicators_listed": len(listed),
            "counts_by_kind": dict(sorted(counts.items())),
            "indicators": [
                {
                    "kind": candidate.kind,
                    "value": candidate.value,
                    "defanged": defang(candidate.kind, candidate.value),
                    "offset": candidate.offset,
                }
                for candidate in listed
            ],
        }
        # The caps the string extraction hit are the caps this analyzer hit:
        # a candidate cannot be found in text that was never read.
        return Findings(features, caps_hit=tuple(sorted({*caps_hit, *extracted.caps_hit})))


def _scan(text: str, offset: int) -> list[_Candidate]:
    """Every candidate in one readable run.

    Kinds are matched in a fixed order and later kinds may not overlap earlier
    ones. That is what keeps the host of a URL from being reported a second time
    as a bare domain: the URL is the finding, and its host is part of it.
    """
    found: list[_Candidate] = []
    order = (URL, EMAIL, IPV6, IPV4, REGISTRY_KEY, WINDOWS_PATH, UNIX_PATH, DOMAIN)

    for kind in order:
        for match in PATTERNS[kind].finditer(text):
            value = match.group().rstrip(_TRAILING) if kind == URL else match.group()
            if not value:
                continue

            start, end = match.start(), match.start() + len(value)
            if any(candidate.start < end and start < candidate.end for candidate in found):
                continue
            if not _plausible(kind, value):
                continue

            found.append(_Candidate(kind=kind, value=value, offset=offset, start=start, end=end))

    found.sort(key=lambda candidate: candidate.start)
    return found


def _plausible(kind: str, value: str) -> bool:
    """Reject shapes that are certainly something else.

    Deliberately shallow. The point of a candidate is that it has not been
    judged, so this only removes the cases where the shape itself is wrong -
    an octet above 255, or a dotted name whose last part is a file extension.
    """
    if kind == IPV4:
        return all(part.isdigit() and int(part) <= 255 for part in value.split("."))
    if kind == DOMAIN:
        return value.rsplit(".", 1)[-1].lower() not in _FILE_SUFFIXES
    return True


def defang(kind: str, value: str) -> str:
    """Render a network indicator so that nothing turns it into a live link.

    Reports are read in browsers, chat clients and terminals, and all of them
    make URLs clickable. A defanged form cannot be clicked by accident and
    cannot be pasted into a browser without a deliberate edit.

    Only network kinds are defanged. A registry key or a filesystem path is not
    something a client makes clickable, and mangling it would only make it
    harder to compare against telemetry later.
    """
    if kind not in NETWORK_KINDS:
        return value

    defanged = value.replace("http", "hxxp").replace("ftp", "fxp")
    defanged = defanged.replace(".", "[.]")
    if kind == IPV6:
        # No dots to neuter, and a bare IPv6 address is still something a
        # client may try to make into a link.
        defanged = defanged.replace(":", "[:]")
    return defanged
