"""Office Open XML documents: what a file can do before anybody reads it.

An OOXML file is a ZIP of XML parts, and almost all of it is layout. Four
things are worth pulling out, because each one lets a document reach outside
itself the moment it opens:

* a VBA project, which is code
* an external relationship, which is a fetch
* an attached remote template, which is a fetch that then supplies more code
* a DDE field, which is a command handed to another application

None of those is malicious by itself. Corporate templates carry external
relationships by the dozen. This analyzer produces the list and the part each
item came from, and forms no opinion.

Two safety properties are inherited rather than reinvented. The ZIP limits from
phase 8.4 apply unchanged, because this *is* a ZIP: entry counts, expansion
ratios and total decompressed bytes. And every part is read under a byte cap
before it is parsed, so a part that declares more than the cap is recorded as
capped rather than read.

XML is parsed with the standard library's ElementTree, on bounded input, and a
part that declares a DTD is refused before it reaches the parser. That refusal
is the entity-expansion defence: ElementTree *does* expand internal entities, so
relying on the parser to decline a nested-entity document would be relying on a
limit inside libexpat that this project does not control. No legitimate OOXML
part carries a DTD, so refusing every part that does costs nothing and removes
the entire class of attack.

A refused or unparseable part is recorded as unreadable rather than skipped: a
document containing XML this system will not read is a fact about the document.
"""

from __future__ import annotations

import re
import zipfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from app.filetypes.base import FileType
from app.triage.analyzers.archive import (
    DEFAULT_MAX_EXPANSION_RATIO,
    DEFAULT_MAX_UNCOMPRESSED_BYTES,
)
from app.triage.analyzers.indicators import URL, defang
from app.triage.base import Findings
from app.triage.structure import sanitise_name

DEFAULT_MAX_PARTS = 512

#: How much of one part is read before parsing. Generous for a relationships
#: part, which is what most of the reading here is for.
DEFAULT_MAX_PART_BYTES = 4 << 20

#: How many relationships and fields are listed.
DEFAULT_MAX_ITEMS = 256

_RELATIONSHIP_TAG = "{http://schemas.openxmlformats.org/package/2006/relationships}Relationship"

#: The relationship type that fetches a template at open time. A template can
#: carry macros, so it is listed separately from other external references -
#: separately, not judged.
_ATTACHED_TEMPLATE = "attachedTemplate"

#: Field instructions that hand text to another application.
_DDE_PATTERN = re.compile(r"\bDDE(?:AUTO)?\b[^<]{0,300}")

#: A document type declaration. Legitimate OOXML parts have none, and every
#: entity-expansion attack needs one.
_DOCTYPE = b"<!DOCTYPE"

_DOCUMENT_KINDS = {"word": "word", "xl": "excel", "ppt": "powerpoint"}

_VBA_PART_NAMES = ("vbaproject.bin",)


class OoxmlDocumentAnalyzer:
    """Parts, macros, external references and fields of an Office document."""

    name = "ooxml_document"
    applies_to: frozenset[FileType] | None = frozenset({FileType.OOXML})

    def __init__(
        self,
        *,
        max_parts: int = DEFAULT_MAX_PARTS,
        max_part_bytes: int = DEFAULT_MAX_PART_BYTES,
        max_items: int = DEFAULT_MAX_ITEMS,
        max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
        max_expansion_ratio: float = DEFAULT_MAX_EXPANSION_RATIO,
    ) -> None:
        self._max_parts = max_parts
        self._max_part_bytes = max_part_bytes
        self._max_items = max_items
        self._max_uncompressed_bytes = max_uncompressed_bytes
        self._max_expansion_ratio = max_expansion_ratio

    def analyze(self, path: Path) -> Findings:
        """Describe the document, or raise so the harness records why not."""
        with zipfile.ZipFile(path) as package:
            return self._describe(package)

    def _describe(self, package: zipfile.ZipFile) -> Findings:
        infos = package.infolist()
        caps_hit: list[str] = []

        names = [sanitise_name(info.filename) for info in infos]
        listed = names
        if len(names) > self._max_parts:
            caps_hit.append("max_parts")
            listed = names[: self._max_parts]

        refused, refusal_caps = self._refuse(infos)
        caps_hit.extend(refusal_caps)

        relationships: list[dict[str, Any]] = []
        templates: list[dict[str, Any]] = []
        fields: list[dict[str, Any]] = []
        unreadable: list[str] = []

        if not refused:
            for info in infos[: self._max_parts]:
                name = sanitise_name(info.filename)
                payload, capped = self._read(package, info)
                if capped:
                    caps_hit.append("max_part_bytes")
                if payload is None:
                    continue

                if name.endswith(".rels"):
                    found = _relationships(payload, name)
                    if found is None:
                        unreadable.append(name)
                    else:
                        relationships.extend(found)
                elif name.endswith(".xml"):
                    fields.extend(_dde_fields(payload, name))

        templates = [entry for entry in relationships if _ATTACHED_TEMPLATE in entry["type"]]
        external = [entry for entry in relationships if entry["external"]]

        if len(external) > self._max_items or len(fields) > self._max_items:
            caps_hit.append("max_items")

        features: dict[str, Any] = {
            "format": "ooxml",
            "document_type": _document_type(names),
            "part_count": len(names),
            "parts": listed,
            "macros_present": any(_is_vba_part(name) for name in names),
            "vba_project_parts": [name for name in names if _is_vba_part(name)],
            "external_relationship_count": len(external),
            "external_relationships": external[: self._max_items],
            "remote_template_count": len([entry for entry in templates if entry["external"]]),
            "remote_templates": [entry for entry in templates if entry["external"]][
                : self._max_items
            ],
            "dde_field_count": len(fields),
            "dde_fields": fields[: self._max_items],
            "embedded_object_parts": [name for name in names if "embeddings/" in name.lower()],
            "unreadable_parts": unreadable,
            "refused": refused,
        }
        return Findings(features, caps_hit=tuple(sorted(set(caps_hit))))

    def _refuse(self, infos: list[zipfile.ZipInfo]) -> tuple[bool, list[str]]:
        """Apply the archive limits before any part is decompressed.

        The same refusal an archive gets, for the same reason, and computed from
        the central directory so that reaching it costs nothing.
        """
        caps_hit: list[str] = []
        uncompressed = sum(max(info.file_size, 0) for info in infos)
        compressed = sum(max(info.compress_size, 0) for info in infos)
        ratio = (uncompressed / compressed) if compressed else 0.0

        if uncompressed > self._max_uncompressed_bytes:
            caps_hit.append("max_uncompressed_bytes")
        if ratio > self._max_expansion_ratio:
            caps_hit.append("max_expansion_ratio")

        return bool(caps_hit), caps_hit

    def _read(
        self, package: zipfile.ZipFile, info: zipfile.ZipInfo
    ) -> tuple[bytes | None, bool]:
        """Read one part, up to the cap. One unreadable part is not a failure."""
        if info.is_dir():
            return None, False

        try:
            with package.open(info) as stream:
                payload = stream.read(self._max_part_bytes)
        except Exception:
            return None, False

        return payload, info.file_size > self._max_part_bytes


def _document_type(names: list[str]) -> str:
    """Word, Excel, PowerPoint - or unknown, which is a real answer."""
    for prefix, kind in _DOCUMENT_KINDS.items():
        if any(name.startswith(f"{prefix}/") for name in names):
            return kind
    return "unknown"


def _is_vba_part(name: str) -> bool:
    return name.rsplit("/", 1)[-1].lower() in _VBA_PART_NAMES


def _relationships(payload: bytes, part: str) -> list[dict[str, Any]] | None:
    """Relationships declared by one ``.rels`` part.

    ``None`` means the part could not be parsed, which is recorded rather than
    ignored: a document containing XML this system will not read is a fact about
    the document.
    """
    if _DOCTYPE in payload:
        # Refused before parsing rather than after: entity expansion happens
        # during the parse, so declining afterwards would be too late.
        return None

    try:
        root = ElementTree.fromstring(payload)
    except ElementTree.ParseError:
        return None

    found: list[dict[str, Any]] = []
    for element in root.iter(_RELATIONSHIP_TAG):
        target = sanitise_name(element.get("Target", ""))
        external = element.get("TargetMode", "") == "External"
        found.append(
            {
                "part": part,
                "type": sanitise_name(element.get("Type", "")),
                "target": target,
                # Defanged with the same function the indicator analyzer uses,
                # so one rule governs how a URL is rendered anywhere in a report.
                "defanged": defang(URL, target) if external else target,
                "external": external,
            }
        )
    return found


def _dde_fields(payload: bytes, part: str) -> list[dict[str, Any]]:
    """Field instructions that hand a command to another application.

    Matched as text rather than by walking the XML, because the instruction is
    routinely split across several elements to evade exactly that walk. The text
    is bounded, escaped and stored; nothing runs it.
    """
    text = payload.decode("utf-8", "replace")
    return [
        {"part": part, "text": sanitise_name(match.group().strip())}
        for match in _DDE_PATTERN.finditer(text)
    ]
