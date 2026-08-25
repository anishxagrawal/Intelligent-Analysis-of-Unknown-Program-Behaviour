"""Assembling the three v10 artifacts from a report's features.

One place computes the feature vector, the triage signal and the detonation
profile, so the worker that stores them and the API that recomputes them for an
older report never derive them two subtly different ways. The three depend on each
other in one direction - the vector projects the features, the signal reads the
vector, the profile reads both the vector and the file type - and gathering that
order here keeps it out of the call sites.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.filetypes.base import FileType
from app.triage.features import build_feature_vector
from app.triage.profile import build_profile
from app.triage.signal import compute_signal


@dataclass(frozen=True, slots=True)
class Artifacts:
    """The three derived documents plus the denormalised priority."""

    feature_vector: dict[str, Any]
    triage_signal: dict[str, Any]
    detonation_profile: dict[str, Any]
    triage_priority: int


def compute_artifacts(
    *,
    sha256: str,
    analyzer_version: str,
    file_type: FileType,
    features: Mapping[str, Any],
) -> Artifacts:
    """Derive all three artifacts from a report's parts, in dependency order."""
    vector = build_feature_vector(
        sha256=sha256,
        analyzer_version=analyzer_version,
        file_type=file_type,
        features=features,
    )
    signal = compute_signal(vector)
    profile = build_profile(
        file_type=file_type,
        vector=vector,
        preferred_export=preferred_export(features),
    )
    return Artifacts(
        feature_vector=vector.model_dump(mode="json"),
        triage_signal=signal.as_features(),
        detonation_profile=profile.as_features(),
        triage_priority=int(signal.priority),
    )


def preferred_export(features: Mapping[str, Any]) -> str | None:
    """The first named export a PE offers, for a DLL's host-process command.

    A name taken from the file, so data: it is passed to the profile builder as a
    suggestion and never used as a path. ``None`` when there is no named export,
    and the profile then recommends the default entry rather than inventing one.
    """
    symbols = features.get("pe_symbols")
    if not isinstance(symbols, Mapping):
        return None
    for export in symbols.get("exports", []):
        name = export.get("name") if isinstance(export, Mapping) else None
        if name:
            return str(name)
    return None
