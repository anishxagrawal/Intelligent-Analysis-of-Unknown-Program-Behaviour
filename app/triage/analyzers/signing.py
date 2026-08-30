"""Authenticode: who claims to have built this file, and what was not checked.

A code signature answers one question - which certificate was used to sign this
- and it is routinely mistaken for an answer to a different one. Signing
certificates get stolen, resold, and issued to whoever completes the form.
Signed malware is ordinary, not remarkable.

This analyzer therefore reports two kinds of fact with equal prominence:

**What is in the file.** A certificate table, the PKCS#7 structure inside it,
the signer's subject and issuer, the serial number, the validity window, and
whether that window has passed.

**What was not verified.** The certificate chain is not validated: that needs a
trust store, revocation data and countersignature handling, none of which this
version has. The signed digest is not compared against the file either, which
needs the Authenticode hash - the PE hashed with its checksum and certificate
table excluded. Both are reported as ``false`` with the reason beside them,
because a missing field reads as an oversight while an explicit "not checked"
reads as what it is.

There is deliberately no field anywhere in this output that says trusted, safe
or legitimate. Whatever a later stage decides to do with a signature, it will
have to decide it from these facts rather than from a word chosen here.
"""

from __future__ import annotations

import struct
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pefile
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs7

from app.filetypes.base import FileType
from app.triage.base import Findings
from app.triage.structure import sanitise_name

#: Data directory holding the certificate table. Unlike every other directory,
#: its address is a file offset rather than an RVA, because the bytes it points
#: at are never mapped into memory.
SECURITY_DIRECTORY_INDEX = 4

#: WIN_CERTIFICATE header: length, revision, certificate type.
_WIN_CERTIFICATE_HEADER = "<IHH"
_WIN_CERTIFICATE_HEADER_SIZE = 8

CERTIFICATE_TYPES = {
    0x0001: "x509",
    0x0002: "pkcs_signed_data",
    0x0003: "reserved",
    0x0004: "pkcs1_module_sign",
}

DEFAULT_MAX_CERTIFICATES = 16

CHAIN_NOTE = (
    "not verified: chain validation needs a trust store, revocation data and "
    "countersignature handling, none of which this version has"
)

DIGEST_NOTE = (
    "not verified: comparing the signed digest needs the Authenticode hash, which "
    "is the image hashed with its checksum and certificate table excluded"
)


class CodeSigningAnalyzer:
    """The certificate table of a PE, described without being believed."""

    name = "code_signing"
    applies_to: frozenset[FileType] | None = frozenset({FileType.PE})

    def __init__(self, *, max_certificates: int = DEFAULT_MAX_CERTIFICATES) -> None:
        self._max_certificates = max_certificates

    def analyze(self, path: Path) -> Findings:
        """Read the certificate table, if the file has one."""
        image = pefile.PE(str(path), fast_load=True)
        try:
            entry = self._directory(image)
        finally:
            image.close()

        if entry is None or entry[1] == 0:
            return Findings(_unsigned())

        offset, size = entry
        return self._describe(path, offset, size)

    def _directory(self, image: pefile.PE) -> tuple[int, int] | None:
        directories = getattr(image.OPTIONAL_HEADER, "DATA_DIRECTORY", [])
        if len(directories) <= SECURITY_DIRECTORY_INDEX:
            return None

        directory = directories[SECURITY_DIRECTORY_INDEX]
        return int(directory.VirtualAddress), int(directory.Size)

    def _describe(self, path: Path, offset: int, size: int) -> Findings:
        notes: list[str] = []
        caps_hit: list[str] = []
        file_size = path.stat().st_size

        if offset <= 0 or offset >= file_size:
            notes.append(
                f"the certificate table is declared at offset {offset:#x}, which is "
                f"outside a file of {file_size} bytes"
            )
            return Findings(_signed_shell(offset, size, notes))

        available = min(size, file_size - offset)
        if available < size:
            notes.append(
                f"the certificate table declares {size} bytes and the file holds "
                f"{available} from that offset"
            )

        with path.open("rb") as handle:
            handle.seek(offset)
            table = handle.read(available)

        blob, header_notes = _payload(table)
        notes.extend(header_notes)

        certificates: list[dict[str, Any]] = []
        if blob:
            parsed, parse_notes = _certificates(blob)
            notes.extend(parse_notes)

            if len(parsed) > self._max_certificates:
                caps_hit.append("max_certificates")
                certificates = parsed[: self._max_certificates]
            else:
                certificates = parsed

            total = len(parsed)
        else:
            total = 0

        features = _signed_shell(offset, size, notes)
        features.update(
            {
                "certificate_type": _certificate_type(table),
                "certificate_count": total,
                "certificates_listed": len(certificates),
                "certificates": certificates,
            }
        )
        return Findings(features, caps_hit=tuple(caps_hit))


def _unsigned() -> dict[str, Any]:
    """What an unsigned file looks like: a fact, not a failure.

    Most software is unsigned, and describing that as invalid or missing would
    turn the ordinary case into a finding.
    """
    return {
        "format": "pe",
        "signature_present": False,
        "certificate_table": None,
        "certificate_type": None,
        "certificate_count": 0,
        "certificates_listed": 0,
        "certificates": [],
        "chain_verified": False,
        "chain_verification_note": CHAIN_NOTE,
        "digest_verified": False,
        "digest_verification_note": DIGEST_NOTE,
        "notes": [],
    }


def _signed_shell(offset: int, size: int, notes: list[str]) -> dict[str, Any]:
    """The common shape for a file that declares a certificate table."""
    return {
        "format": "pe",
        "signature_present": True,
        "certificate_table": {"offset": offset, "size_bytes": size},
        "certificate_type": None,
        "certificate_count": 0,
        "certificates_listed": 0,
        "certificates": [],
        "chain_verified": False,
        "chain_verification_note": CHAIN_NOTE,
        "digest_verified": False,
        "digest_verification_note": DIGEST_NOTE,
        "notes": notes,
    }


def _certificate_type(table: bytes) -> str | None:
    if len(table) < _WIN_CERTIFICATE_HEADER_SIZE:
        return None
    _, _, kind = struct.unpack_from(_WIN_CERTIFICATE_HEADER, table)
    return CERTIFICATE_TYPES.get(kind, hex(kind))


def _payload(table: bytes) -> tuple[bytes, list[str]]:
    """Strip the WIN_CERTIFICATE header and return the structure inside it."""
    if len(table) < _WIN_CERTIFICATE_HEADER_SIZE:
        return b"", ["the certificate table is too short to contain a WIN_CERTIFICATE header"]

    length, _, _ = struct.unpack_from(_WIN_CERTIFICATE_HEADER, table)
    if length > len(table):
        return (
            table[_WIN_CERTIFICATE_HEADER_SIZE:],
            [
                f"the WIN_CERTIFICATE header declares {length} bytes and the table "
                f"holds {len(table)}"
            ],
        )

    return table[_WIN_CERTIFICATE_HEADER_SIZE:length], []


def _certificates(blob: bytes) -> tuple[list[dict[str, Any]], list[str]]:
    """Describe the certificates inside a PKCS#7 structure.

    A failure to parse is recorded rather than raised: a file can carry a
    certificate table full of anything at all, and "there is a signature here
    that we could not read" is a finding about the file.
    """
    try:
        parsed = pkcs7.load_der_pkcs7_certificates(blob)
    except Exception as exc:
        return [], [f"the certificate table is not readable PKCS#7: {type(exc).__name__}"]

    now = datetime.now(UTC)
    return [_certificate(certificate, now) for certificate in parsed], []


def _certificate(certificate: x509.Certificate, now: datetime) -> dict[str, Any]:
    """One certificate, as text.

    Subject and issuer are chosen by whoever obtained the certificate, so they
    are sanitised like any other name taken from a sample. The dates are the
    one thing here that can be checked without a trust store, so expiry is
    computed and everything else is left as a statement of what the file says.
    """
    not_before = _aware(certificate.not_valid_before_utc)
    not_after = _aware(certificate.not_valid_after_utc)

    return {
        "subject": sanitise_name(certificate.subject.rfc4514_string()),
        "issuer": sanitise_name(certificate.issuer.rfc4514_string()),
        "serial_number": f"{certificate.serial_number:x}",
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "expired": not_after < now,
        "not_yet_valid": not_before > now,
        "signature_algorithm": sanitise_name(certificate.signature_algorithm_oid._name),
        "self_issued": certificate.subject == certificate.issuer,
    }


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)
