"""Asking what is already known about a sample, without telling anyone new.

The analyzer hashes the file, asks each configured source, and records three
different things that a single "no result" would otherwise conflate:

* sources that answered and had a record
* sources that were skipped, because using them would disclose the sample and
  nobody enabled them
* sources that were asked and failed, which is an operational fact rather than a
  fact about the file

The default deployment has one source - the local allowlist - and consults
nothing else. That is not a limitation to be worked around: an analysis pipeline
that has to phone out before it can say anything is one that cannot be run
air-gapped, and being able to run air-gapped is the point.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from app.filetypes.base import FileType
from app.logging import get_logger
from app.triage.base import Findings
from app.triage.reputation.base import NetworkDisabledError, ReputationSource
from app.triage.reputation.local import AllowlistSource

logger = get_logger(__name__)

_CHUNK_SIZE = 1 << 20


class ReputationAnalyzer:
    """What the configured sources already know about this sample."""

    name = "reputation"
    applies_to: frozenset[FileType] | None = None

    def __init__(self, *, sources: Sequence[ReputationSource] | None = None) -> None:
        # The allowlist alone by default. Anything that discloses the sample is
        # added by an operator who decided to, not by a default.
        self._sources: tuple[ReputationSource, ...] = tuple(
            sources if sources is not None else [AllowlistSource()]
        )

    @property
    def sources(self) -> tuple[ReputationSource, ...]:
        return self._sources

    def analyze(self, path: Path) -> Findings:
        """Hash the file and ask each source what it knows."""
        digest = _sha256(path)

        consulted: list[str] = []
        skipped: list[str] = []
        failed: list[str] = []
        records: list[dict[str, Any]] = []
        network_used = False

        for source in self._sources:
            if source.network and not source.enabled:
                # Skipped rather than failed: this is the configured state, not
                # a malfunction, and it must be visible in the report so that
                # "nothing was known" is never confused with "nobody was asked".
                skipped.append(source.name)
                continue

            try:
                record = source.lookup(digest)
            except NetworkDisabledError:
                skipped.append(source.name)
                continue
            except Exception as exc:
                logger.warning(
                    "reputation source failed",
                    extra={"source": source.name, "error": type(exc).__name__},
                )
                failed.append(f"{source.name}: {type(exc).__name__}")
                continue

            consulted.append(source.name)
            network_used = network_used or source.network
            if record is not None:
                records.append(record.as_dict())

        features: dict[str, Any] = {
            "sha256": digest,
            "allowlisted": any(entry["source"] == AllowlistSource.name for entry in records),
            "sources_consulted": consulted,
            "sources_skipped": skipped,
            "sources_failed": failed,
            "network_used": network_used,
            "record_count": len(records),
            "records": records,
        }
        return Findings(features)


def _sha256(path: Path) -> str:
    """The digest this analyzer looked up, computed rather than assumed.

    The sample's digest is already known to the caller, but the analyzer
    protocol hands over a path and nothing else, and recomputing it here means
    the reported digest is provably the digest of the bytes that were examined.
    """
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()
