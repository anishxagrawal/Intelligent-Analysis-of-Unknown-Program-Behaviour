"""Running a rule pack against a sample.

Thin by design: the engine matches, the pack holds the rules, and this module's
whole job is to read a bounded window of the file, hand it over, and record what
came back along with the version of the pack that produced it.

Two properties are worth stating.

**A match says where, not what.** Every hit carries an offset, so anybody can
open the file and check it. No sample bytes are copied into the report - the
sample is already stored, and a report that quotes it becomes a second copy in
a place designed for text.

**The pack version is part of the result.** Rules change; a match found under
one pack means something different under another. Without the version on the
report, a stored match is an assertion nobody can re-derive.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from app.filetypes.base import FileType
from app.triage.base import Findings
from app.triage.rules.default_pack import default_pack
from app.triage.rules.engine import DEFAULT_MAX_HITS_PER_PATTERN, RulePack

#: How much of the file is scanned. Literal search is linear, so this bounds the
#: work exactly, which is the reason the engine has no regular expressions:
#: there is no input for which this analyzer takes longer than the file is big.
DEFAULT_MAX_SCAN_BYTES = 32 << 20


class RuleMatchAnalyzer:
    """Which rules from the configured pack fire on this sample."""

    name = "rule_matches"
    applies_to: frozenset[FileType] | None = None

    def __init__(
        self,
        *,
        pack: RulePack | None = None,
        file_type: FileType | None = None,
        max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
        max_hits_per_pattern: int = DEFAULT_MAX_HITS_PER_PATTERN,
    ) -> None:
        self._pack = pack or default_pack()
        # The registry knows the sample's type and the analyzer protocol does
        # not pass it, so it is configured here. An unconfigured analyzer scans
        # as ``unknown`` rather than as "any type": a rule written for documents
        # firing on a file whose type nobody established would be a match made
        # out of ignorance.
        self._file_type = file_type or FileType.UNKNOWN
        self._max_scan_bytes = max_scan_bytes
        self._max_hits_per_pattern = max_hits_per_pattern

    @property
    def pack(self) -> RulePack:
        return self._pack

    def analyze(self, path: Path) -> Findings:
        """Evaluate the pack over the first ``max_scan_bytes`` of the file."""
        with path.open("rb") as handle:
            data = handle.read(self._max_scan_bytes)

        caps_hit: list[str] = []
        if path.stat().st_size > len(data):
            caps_hit.append("max_scan_bytes")

        matches = self._pack.evaluate(
            data,
            file_type=self._file_type,
            max_hits_per_pattern=self._max_hits_per_pattern,
        )

        applicable = [
            rule
            for rule in self._pack.rules
            if not rule.applies_to
            or self._file_type is None
            or self._file_type in rule.applies_to
        ]

        features: dict[str, Any] = {
            "rule_pack_version": self._pack.version,
            "rules_evaluated": len(applicable),
            "scanned_bytes": len(data),
            "match_count": len(matches),
            "matches": [match.as_dict() for match in matches],
        }
        return Findings(features, caps_hit=tuple(caps_hit))
