"""The static feature vector: one stable, versioned shape for everything found.

This is the second most important interface in the project, after Stage 5's event
schema, and for the same reason: Stage 6 concatenates this vector with dynamic
features and learns over the result, so its field names and their meanings are a
contract that outlives any single analyzer. A report's ``features`` document is
free-form and grows with every analyzer; this is the deliberately narrow,
explicitly named projection of it that downstream code is allowed to depend on.

Three properties make it a contract rather than a convenience:

**It is versioned from the first commit.** ``FEATURE_VECTOR_VERSION`` changes
whenever a field's meaning changes, so a stored or transmitted vector always
carries the schema it was built under. A model trained on version 1 can refuse a
version 2 vector rather than silently mixing two meanings of the same column.

**It is total.** Every field is always present, at a defined default, whatever the
file type. A PE and a plain text file produce the same shape; the text file simply
has zero sections and no signature. A vector that changed columns by file type
would not be a vector.

**It is descriptive.** Every field is a measurement or a flag drawn from what the
analyzers observed. There is no verdict, no classification, and - the field that
looks closest to one - no score. The triage *signal* in :mod:`app.triage.signal`
reads this vector to order work; it does not live here, because a feature is an
input and a priority is a decision, and collapsing the two is how a description
becomes a judgement.

The projection reads the analyzers this codebase actually ships - ``packing_signals``,
``rule_matches``, ``code_signing`` and the structure analyzers - and is defensive
throughout: a report is legitimately partial, so a missing analyzer defaults its
fields rather than raising.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, Field

from app.domain.models import StaticReport
from app.filetypes.base import FileType

#: The schema version of the vector. Bump it whenever a field is added, removed,
#: or changes meaning - never silently, because a consumer keys its columns to it.
FEATURE_VECTOR_VERSION = "1"

#: Packing signal names (from :mod:`app.triage.analyzers.packing`) that map onto a
#: vector flag. Kept here, next to the flags they set, so a rename in the analyzer
#: is a one-line change with an obvious home.
_ENTRY_POINT_SIGNALS = frozenset(
    {"entry_point_outside_sections", "entry_point_outside_first_section"}
)
_SPARSE_IMPORT_SIGNALS = frozenset({"import_poverty", "no_import_directory"})
_WRITABLE_EXEC_SIGNAL = "writable_executable_section"
_HIGH_ENTROPY_SIGNAL = "high_entropy_sections"


class StaticFeatureVector(BaseModel):
    """A fixed, versioned projection of a triage report into named features.

    Frozen so a built vector cannot be mutated into disagreeing with the report it
    came from. Validated by construction, which is what AC-40 asks for: a vector
    that does not fit this schema cannot exist.
    """

    model_config = {"frozen": True}

    feature_vector_version: str = Field(
        default=FEATURE_VECTOR_VERSION,
        description="Schema version this vector was built under.",
    )
    sha256: str
    analyzer_version: str = Field(description="Analyzer build whose report this summarises.")
    file_type: FileType

    # -- Whole-file --------------------------------------------------------
    size_bytes: int = 0
    whole_file_entropy: float = 0.0
    max_window_entropy: float = 0.0
    mean_window_entropy: float = 0.0

    # -- Structure ---------------------------------------------------------
    section_count: int = 0
    max_section_entropy: float = 0.0
    mean_section_entropy: float = 0.0
    imported_symbol_count: int = 0
    exports_present: bool = False
    is_dll: bool = False
    entry_point_outside_sections: bool = False

    # -- Packing -----------------------------------------------------------
    packing_indicator_count: int = 0
    high_entropy_section_count: int = 0
    writable_executable_section_present: bool = False
    sparse_import_table: bool = False

    # -- Content -----------------------------------------------------------
    string_count: int = 0
    indicator_count: int = 0
    url_indicator_count: int = 0
    macros_present: bool = False

    # -- Rules -------------------------------------------------------------
    rule_match_count: int = 0
    rule_tags: tuple[str, ...] = ()

    # -- Signature and reputation -----------------------------------------
    signature_present: bool = False
    signature_chain_verified: bool = False
    allowlisted: bool = False

    @classmethod
    def from_report(cls, report: StaticReport, *, file_type: FileType) -> StaticFeatureVector:
        """Project a stored report into the vector.

        ``file_type`` is passed in because a report is keyed by content and does
        not carry it - the sample does. The reader is defensive throughout: a
        missing analyzer means its features default, never raise, because a report
        is legitimately partial and a vector must still be produced.
        """
        return build_feature_vector(
            sha256=report.sample_sha256,
            analyzer_version=report.analyzer_version,
            file_type=file_type,
            features=report.features,
        )


def build_feature_vector(
    *,
    sha256: str,
    analyzer_version: str,
    file_type: FileType,
    features: Mapping[str, Any],
) -> StaticFeatureVector:
    """Build a vector from raw parts, so the projection is testable without a report."""
    byte_profile = _section(features, "byte_profile")
    chunk_entropy = _section(features, "chunk_entropy")
    structure = _first(features, "pe_structure", "elf_structure", "macho_structure")
    symbols = _section(features, "pe_symbols")
    packing = _section(features, "packing_signals")
    strings = _section(features, "strings")
    indicators = _section(features, "indicators")
    document = _first(features, "ole_structure", "ooxml_document")
    rules = _section(features, "rule_matches")
    signing = _section(features, "code_signing")
    reputation = _section(features, "reputation")

    contributing = _contributing_signals(packing)
    section_entropies = _section_entropies(structure)

    return StaticFeatureVector(
        sha256=sha256,
        analyzer_version=analyzer_version,
        file_type=file_type,
        size_bytes=int(byte_profile.get("size_bytes", 0)),
        whole_file_entropy=float(byte_profile.get("shannon_entropy", 0.0)),
        max_window_entropy=float(chunk_entropy.get("max_entropy", 0.0)),
        mean_window_entropy=float(chunk_entropy.get("mean_entropy", 0.0)),
        section_count=int(structure.get("section_count", 0)),
        max_section_entropy=max(section_entropies, default=0.0),
        mean_section_entropy=(
            sum(section_entropies) / len(section_entropies) if section_entropies else 0.0
        ),
        imported_symbol_count=int(symbols.get("import_count", structure.get("import_count", 0))),
        exports_present=(
            int(symbols.get("export_count", structure.get("export_count", 0))) > 0
        ),
        is_dll=bool(structure.get("is_dll") or False),
        entry_point_outside_sections=bool(contributing & _ENTRY_POINT_SIGNALS),
        packing_indicator_count=int(packing.get("signal_count", 0)),
        high_entropy_section_count=_high_entropy_section_count(packing),
        writable_executable_section_present=_WRITABLE_EXEC_SIGNAL in contributing,
        sparse_import_table=bool(contributing & _SPARSE_IMPORT_SIGNALS),
        string_count=int(strings.get("string_count", 0)),
        indicator_count=int(indicators.get("indicator_count", 0)),
        url_indicator_count=int(_counts_by_kind(indicators).get("url", 0)),
        macros_present=bool(document.get("macros_present") or False),
        rule_match_count=int(rules.get("match_count", 0)),
        rule_tags=_rule_tags(rules),
        signature_present=bool(signing.get("signature_present") or False),
        signature_chain_verified=bool(signing.get("chain_verified") or False),
        allowlisted=bool(reputation.get("allowlisted") or False),
    )


def _section(features: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    """One analyzer's features, or an empty mapping if it did not run."""
    value = features.get(name)
    return value if isinstance(value, Mapping) else {}


def _first(features: Mapping[str, Any], *names: str) -> Mapping[str, Any]:
    """The features of the first of ``names`` that is present and non-empty.

    Formats are mutually exclusive - a file is a PE or an ELF, not both - so the
    first structure or document analyzer that produced anything is the one that
    applied, and coalescing them gives the vector a single format-independent
    shape.
    """
    for name in names:
        section = _section(features, name)
        if section:
            return section
    return {}


def _contributing_signals(packing: Mapping[str, Any]) -> frozenset[str]:
    """The set of packing-signal names present, for flag lookups."""
    contributing = packing.get("contributing_signals")
    if isinstance(contributing, (list, tuple)):
        return frozenset(str(name) for name in contributing)
    return frozenset()


def _high_entropy_section_count(packing: Mapping[str, Any]) -> int:
    """How many sections the packing analyzer flagged as high-entropy."""
    signals = packing.get("signals")
    if not isinstance(signals, (list, tuple)):
        return 0
    for signal in signals:
        if isinstance(signal, Mapping) and signal.get("name") == _HIGH_ENTROPY_SIGNAL:
            evidence = signal.get("evidence")
            return len(evidence) if isinstance(evidence, (list, tuple)) else 0
    return 0


def _section_entropies(structure: Mapping[str, Any]) -> list[float]:
    """Per-section entropies from the normalised structure model, if any."""
    sections = structure.get("sections")
    if not isinstance(sections, (list, tuple)):
        return []
    return [
        float(section["entropy"])
        for section in sections
        if isinstance(section, Mapping) and isinstance(section.get("entropy"), (int, float))
    ]


def _rule_tags(rules: Mapping[str, Any]) -> tuple[str, ...]:
    """The names of the rules that matched, in order, as tags."""
    matches = rules.get("matches")
    if not isinstance(matches, (list, tuple)):
        return ()
    return tuple(
        str(match["rule"])
        for match in matches
        if isinstance(match, Mapping) and "rule" in match
    )


def _counts_by_kind(indicators: Mapping[str, Any]) -> Mapping[str, Any]:
    counts = indicators.get("counts_by_kind")
    return counts if isinstance(counts, Mapping) else {}
