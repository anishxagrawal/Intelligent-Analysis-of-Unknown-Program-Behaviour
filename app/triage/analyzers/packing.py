"""Packing signals: how a file was built, described rather than named.

Entropy, import poverty, unusual section names and entry-point placement are all
statements about construction. Installers, protected commercial software and
compressed game assets produce exactly the same shapes as malware packers,
because they are doing the same thing for different reasons.

Two refusals define this module, and both are the difference between a report an
analyst trusts and one they learn to skip.

**No packer is named.** "Packed with UPX 3.96" needs signatures that age badly,
and a wrong name is worse than none. This analyzer reports which signals are
present, with the numbers behind each, and stops there. A section called ``UPX0``
appears in the evidence as a section name, which is what it is.

**Nothing is judged.** ``packing_indication`` answers "how strongly does this
file's construction resemble the packed pattern", which is a scheduling question
for Stage 3 and an input to Stage 6. It is not a probability of harm, and it is
deliberately ordinal so it cannot be read as one.

Every threshold is a judgement call, so every one of them is a named constant
that can be changed, and the rule set carries a version that lands on the report
beside its output.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pefile

from app.filetypes.base import FileType
from app.triage.analyzers.pe import SECTION_FLAGS
from app.triage.base import Findings
from app.triage.structure import measure_range, sanitise_name

#: Version of the rules below. Bump it when a threshold or a signal changes
#: meaning: a stored indication is only explicable if the rules that produced it
#: can be identified.
PACKING_RULES_VERSION = "1"

#: Entropy at or above which a section is called high-entropy. Compressed and
#: encrypted data sit near eight; ordinary code sits between five and six and a
#: half. Seven and a quarter leaves room for resources that are merely dense.
HIGH_ENTROPY_THRESHOLD = 7.25

#: Fewer imports than this counts as import poverty. A packed file typically
#: imports ``LoadLibrary`` and ``GetProcAddress`` and resolves the rest itself;
#: an ordinary program of any size imports dozens.
DEFAULT_MIN_IMPORTS = 6

#: An overlay larger than this fraction of the file is worth reporting. Signed
#: installers carry small overlays as a matter of course.
DEFAULT_MAX_OVERLAY_FRACTION = 0.25

#: How many times larger a section may claim to be in memory than on disk before
#: it is reported. Room reserved for something written at run time.
DEFAULT_MAX_VIRTUAL_RATIO = 4.0

#: Section names produced by ordinary toolchains. Anything else is reported as
#: non-standard - which is a fact about the name, not about a product.
STANDARD_SECTION_NAMES = frozenset(
    {
        ".text",
        ".data",
        ".rdata",
        ".bss",
        ".idata",
        ".edata",
        ".pdata",
        ".xdata",
        ".rsrc",
        ".reloc",
        ".tls",
        ".debug",
        ".didat",
        ".sxdata",
        ".gfids",
        ".00cfg",
        ".CRT",
        ".textbss",
    }
)

#: How many signals are needed for each indication. Ordinal by design: a number
#: between zero and one would be read as a likelihood of harm, which is a claim
#: static analysis cannot support.
INDICATION_THRESHOLDS = ((4, "high"), (2, "medium"), (1, "low"))

_IMAGE_FILE_DLL = 0x2000
_CHARACTERISTIC_CODE = 0x00000020
_CHARACTERISTIC_EXECUTE = 0x20000000
_CHARACTERISTIC_WRITE = 0x80000000


class PackingSignalsAnalyzer:
    """Named construction signals, the evidence for each, and an ordinal summary."""

    name = "packing_signals"
    applies_to: frozenset[FileType] | None = frozenset({FileType.PE})

    def __init__(
        self,
        *,
        high_entropy_threshold: float = HIGH_ENTROPY_THRESHOLD,
        min_imports: int = DEFAULT_MIN_IMPORTS,
        max_overlay_fraction: float = DEFAULT_MAX_OVERLAY_FRACTION,
        max_virtual_ratio: float = DEFAULT_MAX_VIRTUAL_RATIO,
    ) -> None:
        self._high_entropy = high_entropy_threshold
        self._min_imports = min_imports
        self._max_overlay_fraction = max_overlay_fraction
        self._max_virtual_ratio = max_virtual_ratio

    def analyze(self, path: Path) -> Findings:
        """Parse the image and report which signals its construction shows."""
        image = pefile.PE(str(path), fast_load=True)
        try:
            image.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            return self._describe(image, path)
        finally:
            image.close()

    def _describe(self, image: pefile.PE, path: Path) -> Findings:
        sections = _sections(image, path)
        signals: list[dict[str, Any]] = []

        signals.extend(self._entropy_signals(sections))
        signals.extend(self._import_signals(image))
        signals.extend(self._section_signals(sections))
        signals.extend(self._entry_point_signals(image, sections))
        signals.extend(self._overlay_signals(image, path))

        contributing = [signal["name"] for signal in signals]
        features: dict[str, Any] = {
            "format": "pe",
            "rules_version": PACKING_RULES_VERSION,
            "signal_count": len(signals),
            "signals": signals,
            "contributing_signals": contributing,
            "packing_indication": _indication(len(signals)),
            "thresholds": {
                "high_entropy": self._high_entropy,
                "min_imports": self._min_imports,
                "max_overlay_fraction": self._max_overlay_fraction,
                "max_virtual_ratio": self._max_virtual_ratio,
            },
        }
        return Findings(features)

    def _entropy_signals(self, sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Sections whose contents look compressed or encrypted."""
        dense = [section for section in sections if section["entropy"] >= self._high_entropy]
        if not dense:
            return []

        signals = [
            _signal(
                "high_entropy_sections",
                f"{len(dense)} section(s) at or above entropy {self._high_entropy}",
                [
                    {"name": section["name"], "entropy": section["entropy"]}
                    for section in dense
                ],
            )
        ]

        executable = [section for section in dense if section["executable"]]
        if executable:
            # Compressed resources are unremarkable; compressed *code* is the
            # case worth separating, because code is what runs.
            signals.append(
                _signal(
                    "high_entropy_executable_section",
                    "an executable section carries compressed or encrypted content",
                    [
                        {"name": section["name"], "entropy": section["entropy"]}
                        for section in executable
                    ],
                )
            )
        return signals

    def _import_signals(self, image: pefile.PE) -> list[dict[str, Any]]:
        """How much the file asks the loader for, which packing reduces to almost nothing."""
        entries = getattr(image, "DIRECTORY_ENTRY_IMPORT", None)
        if not entries:
            return [
                _signal(
                    "no_import_directory",
                    "the file declares no imports at all",
                    [],
                )
            ]

        count = sum(len(entry.imports) for entry in entries)
        if count >= self._min_imports:
            return []

        return [
            _signal(
                "import_poverty",
                f"{count} imported symbol(s), below the threshold of {self._min_imports}",
                [{"import_count": count, "threshold": self._min_imports}],
            )
        ]

    def _section_signals(self, sections: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Names, permissions, and memory-versus-disk sizes."""
        signals: list[dict[str, Any]] = []

        unusual = [
            section for section in sections if section["name"] not in STANDARD_SECTION_NAMES
        ]
        if unusual:
            signals.append(
                _signal(
                    "nonstandard_section_names",
                    "section names not produced by common toolchains",
                    [{"name": section["name"]} for section in unusual],
                )
            )

        writable_code = [
            section for section in sections if section["executable"] and section["writable"]
        ]
        if writable_code:
            signals.append(
                _signal(
                    "writable_executable_section",
                    "a section is both writable and executable",
                    [{"name": section["name"]} for section in writable_code],
                )
            )

        inflated = [
            section
            for section in sections
            if section["declared_size"] > 0
            and section["virtual_size"] / max(section["declared_size"], 1)
            > self._max_virtual_ratio
        ]
        if inflated:
            signals.append(
                _signal(
                    "virtual_size_far_exceeds_raw",
                    "a section reserves far more memory than it occupies on disk",
                    [
                        {
                            "name": section["name"],
                            "virtual_size": section["virtual_size"],
                            "raw_size": section["declared_size"],
                        }
                        for section in inflated
                    ],
                )
            )

        return signals

    def _entry_point_signals(
        self, image: pefile.PE, sections: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Where execution begins, relative to where code is supposed to live."""
        if not sections:
            return []

        entry = int(image.OPTIONAL_HEADER.AddressOfEntryPoint)
        containing = [
            section
            for section in sections
            if section["virtual_address"]
            <= entry
            < section["virtual_address"] + max(section["virtual_size"], 1)
        ]

        if not containing:
            return [
                _signal(
                    "entry_point_outside_sections",
                    f"entry point {entry:#x} falls outside every declared section",
                    [{"entry_point": entry}],
                )
            ]

        if containing[0]["name"] != sections[0]["name"]:
            return [
                _signal(
                    "entry_point_outside_first_section",
                    f"execution begins in {containing[0]['name']!r} rather than the "
                    f"first section",
                    [{"entry_point": entry, "section": containing[0]["name"]}],
                )
            ]

        return []

    def _overlay_signals(self, image: pefile.PE, path: Path) -> list[dict[str, Any]]:
        """Data appended past the end of the image."""
        start = image.get_overlay_data_start_offset()
        if start is None:
            return []

        file_size = path.stat().st_size
        size = file_size - start
        if size <= 0 or file_size <= 0:
            return []

        fraction = size / file_size
        if fraction <= self._max_overlay_fraction:
            return []

        return [
            _signal(
                "large_overlay",
                f"{fraction:.0%} of the file lies past the end of the last section",
                [{"overlay_bytes": size, "file_bytes": file_size}],
            )
        ]


def _sections(image: pefile.PE, path: Path) -> list[dict[str, Any]]:
    """Section facts this analyzer needs, measured against the file."""
    described: list[dict[str, Any]] = []

    for section in image.sections:
        characteristics = int(section.Characteristics)
        declared = max(int(section.SizeOfRawData), 0)
        measured = measure_range(
            path, offset=max(int(section.PointerToRawData), 0), declared_size=declared
        )
        described.append(
            {
                "name": sanitise_name(section.Name),
                "entropy": measured.entropy,
                "declared_size": declared,
                "actual_size": measured.actual_size,
                "virtual_size": int(section.Misc_VirtualSize),
                "virtual_address": int(section.VirtualAddress),
                "executable": bool(
                    characteristics & (_CHARACTERISTIC_EXECUTE | _CHARACTERISTIC_CODE)
                ),
                "writable": bool(characteristics & _CHARACTERISTIC_WRITE),
                "flags": [
                    name for bit, name in SECTION_FLAGS.items() if characteristics & bit
                ],
            }
        )

    return described


def _signal(name: str, detail: str, evidence: list[dict[str, Any]]) -> dict[str, Any]:
    """One named signal, with the numbers that produced it.

    ``evidence`` is what makes this checkable: a reader can open the file and
    confirm every value, which is not true of a signal that only asserts itself.
    """
    return {"name": name, "detail": detail, "evidence": evidence}


def _indication(count: int) -> str:
    """Turn a count of signals into an ordinal indication.

    Ordinal rather than numeric, deliberately. A value between zero and one gets
    read as a probability that the file is harmful, and no static measurement
    supports that claim - every commercial installer would score highly.
    """
    for threshold, label in INDICATION_THRESHOLDS:
        if count >= threshold:
            return label
    return "none"
