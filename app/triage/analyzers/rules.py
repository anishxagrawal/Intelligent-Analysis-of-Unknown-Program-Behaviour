"""Running the rule pack over a sample.

Universal, like the byte-profile and strings analyzers: rules match bytes, and a
file no format parser will touch still has bytes to match. So this runs on
everything, ``unknown`` included, which is the case where a content rule is often
the only thing that has anything to say.

Two caps bound it, and both are recorded rather than hidden. The scan is limited
to a leading window of the file, because a rule pack is not a reason to read a
gigabyte into a child process; a file larger than the window is matched over the
window and the report says so. And the pack itself carries a wall-clock budget,
so a large pack over a large window stops rather than running unbounded. Every
stop is a recorded cap, never a silent truncation - the rule this project holds
everywhere.

The pack version is reported on every result, matches or none, because "the pack
ran and found nothing" and "an older pack ran" are different statements and a
reader months later needs to tell them apart.
"""

from __future__ import annotations

from pathlib import Path

from app.filetypes.base import FileType
from app.triage.base import Findings
from app.triage.rules.engine import RulePack, tags_present
from app.triage.rules.pack import DEFAULT_RULE_PACK

#: How many leading bytes are scanned. Generous enough for headers, script bodies
#: and embedded payloads near the front of a file; bounded so a rule scan never
#: costs more memory than the analysis it supports. A file larger than this is
#: scanned over the window and the cap is recorded.
DEFAULT_MAX_SCAN_BYTES = 64 << 20  # 64 MiB

#: The cap name recorded when a file is larger than the scan window.
SCAN_WINDOW_CAP = "max_scan_bytes"


class RuleMatchAnalyzer:
    """Evaluate the rule pack against a sample and report what matched."""

    name = "rule_match"
    #: ``None`` means every file type, ``unknown`` included.
    applies_to: frozenset[FileType] | None = None

    def __init__(
        self,
        *,
        pack: RulePack = DEFAULT_RULE_PACK,
        max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
    ) -> None:
        self._pack = pack
        self._max_scan_bytes = max_scan_bytes

    def analyze(self, path: Path) -> Findings:
        """Scan the leading window of the file and evaluate the pack over it."""
        file_size = path.stat().st_size
        caps: list[str] = []

        to_read = file_size
        if file_size > self._max_scan_bytes:
            caps.append(SCAN_WINDOW_CAP)
            to_read = self._max_scan_bytes

        with path.open("rb") as handle:
            haystack = handle.read(to_read)

        result = self._pack.evaluate(haystack)
        caps.extend(result.caps_hit)

        features = {
            "rule_pack_version": self._pack.version,
            "rules_total": result.rules_total,
            "rules_evaluated": result.rules_evaluated,
            "match_count": len(result.matches),
            "matched_rules": [match.as_dict() for match in result.matches],
            "tags": list(tags_present(result)),
            "scanned_bytes": to_read,
            "file_size": file_size,
        }
        return Findings(features, caps_hit=tuple(caps))
