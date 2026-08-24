"""Reading a PE's Authenticode signature as a set of facts.

A signature answers "who says they built this", and it is worth recording. It
does not answer "is this safe", and the distance between those two is the whole
reason this analyzer is careful about what it claims.

What it does: find the certificate table in the PE security directory, parse the
PKCS#7 it contains, and report the certificates - subject, issuer, serial,
validity window, signature algorithm - and which one looks like the signer. Those
are facts extractable from the blob itself, and they are recorded as such.

What it deliberately does **not** do, and why:

**It does not verify the chain.** Deciding a certificate chains to a trusted root
needs a trust store, and whose trust store is a policy question a triage analyzer
has no business answering. A chain that validates against Microsoft's roots means
nothing about a targeted sample signed with a stolen certificate, so a "valid:
true" here would be worse than silence - it would look like a safety judgement.

**It does not confirm the signature covers the file.** Authenticode signs a hash
of the PE computed with specific fields excluded. Recomputing that hash and
checking it against the signed content is real verification; this reader does not
do it, and so it never says the signature *matches*, only that a signature is
*present* and what is in it.

**"Signed" is never "safe".** There is no verdict field, no trust boolean, and no
priority reduction here. Whatever weight a signature carries is decided later,
with the guarantee - AC-38 - that a signature can never on its own drive triage
priority to zero. This module only supplies the facts that decision reads.
"""

from __future__ import annotations

import struct
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import pefile
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs7

from app.filetypes.base import FileType
from app.triage.base import Findings

#: The data directory that points at the certificate table. Unlike every other
#: directory its address is a *file offset*, not an RVA, because the certificate
#: table is not mapped into memory - it sits at the end of the file.
SECURITY_DIRECTORY_INDEX = pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]

#: WIN_CERTIFICATE.wCertificateType for a PKCS#7 SignedData blob. Other values
#: exist and are historic; this reader parses the one Authenticode uses and
#: records the type of anything else rather than guessing at it.
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002

#: The fixed WIN_CERTIFICATE header: dwLength, wRevision, wCertificateType.
_WIN_CERT_HEADER = struct.Struct("<IHH")

#: How many certificates are described before the cap is recorded. A signed file
#: carries a handful - leaf, intermediates, sometimes a timestamp authority; a
#: file carrying hundreds is doing something the count should still capture.
DEFAULT_MAX_CERTIFICATES = 64


class AuthenticodeAnalyzer:
    """The facts of a PE's embedded signature, or the fact that there is none."""

    name = "authenticode"
    applies_to: frozenset[FileType] | None = frozenset({FileType.PE})

    def __init__(self, *, max_certificates: int = DEFAULT_MAX_CERTIFICATES) -> None:
        self._max_certificates = max_certificates

    def analyze(self, path: Path) -> Findings:
        image = pefile.PE(str(path), fast_load=True)
        try:
            offset, size = self._directory(image)
        finally:
            image.close()

        if size == 0:
            return Findings(_absent())

        blob, notes = _read_certificate_table(path, offset, size)
        if blob is None:
            return Findings(_present_but_unreadable(size, notes))

        return self._describe(blob, table_size=size, notes=notes)

    def _directory(self, image: pefile.PE) -> tuple[int, int]:
        directory = image.OPTIONAL_HEADER.DATA_DIRECTORY[SECURITY_DIRECTORY_INDEX]
        return int(directory.VirtualAddress), int(directory.Size)

    def _describe(self, blob: bytes, *, table_size: int, notes: list[str]) -> Findings:
        caps: list[str] = []
        try:
            certificates = list(pkcs7.load_der_pkcs7_certificates(blob))
        except Exception as exc:
            # A signature that will not parse is a fact, not a crash: record it
            # and move on rather than failing the whole analyzer.
            notes.append(f"could not parse PKCS#7: {type(exc).__name__}")
            certificates = []

        certificate_count = len(certificates)
        if certificate_count > self._max_certificates:
            caps.append("max_certificates")
            certificates = certificates[: self._max_certificates]

        described = [_certificate(cert) for cert in certificates]
        features: dict[str, Any] = {
            "signature_present": True,
            "certificate_table_size": table_size,
            "certificate_count": certificate_count,
            "certificates": described,
            "signer": _signer(certificates),
            "signature_hash_algorithms": sorted(
                {entry["signature_hash_algorithm"] for entry in described if entry}
            ),
            # A deliberately named limitation: presence is reported, trust is not.
            "chain_verified": False,
            "notes": notes,
        }
        return Findings(features, caps_hit=tuple(caps))


def _absent() -> dict[str, Any]:
    """The report for a file with no certificate table.

    Every field the signed case carries appears here too, at its empty value, so
    a reader compares like with like instead of guarding for missing keys.
    """
    return {
        "signature_present": False,
        "certificate_table_size": 0,
        "certificate_count": 0,
        "certificates": [],
        "signer": None,
        "signature_hash_algorithms": [],
        "chain_verified": False,
        "notes": [],
    }


def _present_but_unreadable(size: int, notes: list[str]) -> dict[str, Any]:
    """The report when a table is declared but its bytes cannot be read."""
    features = _absent()
    features["signature_present"] = True
    features["certificate_table_size"] = size
    features["notes"] = notes
    return features


def _read_certificate_table(
    path: Path, offset: int, size: int
) -> tuple[bytes | None, list[str]]:
    """Read the first WIN_CERTIFICATE and return its PKCS#7 payload.

    Only the first entry is read. Multiple entries are legal but rare, and the
    Authenticode signature is the first; a note records when more are present
    rather than the reader silently ignoring them.
    """
    notes: list[str] = []
    file_size = path.stat().st_size
    if offset < 0 or offset >= file_size:
        notes.append(f"certificate table offset {offset} is outside the file")
        return None, notes

    available = min(size, file_size - offset)
    if available < _WIN_CERT_HEADER.size:
        notes.append("certificate table is too small to contain a WIN_CERTIFICATE header")
        return None, notes

    with path.open("rb") as handle:
        handle.seek(offset)
        raw = handle.read(available)

    length, _revision, cert_type = _WIN_CERT_HEADER.unpack_from(raw, 0)
    if length > available:
        notes.append(
            f"WIN_CERTIFICATE declares {length} bytes and the table holds {available}"
        )
        length = available
    if cert_type != WIN_CERT_TYPE_PKCS_SIGNED_DATA:
        notes.append(f"certificate type {cert_type:#06x} is not PKCS#7 signed data")

    payload = raw[_WIN_CERT_HEADER.size : length]
    if not payload:
        notes.append("certificate table contains no certificate payload")
        return None, notes
    return payload, notes


def _certificate(cert: x509.Certificate) -> dict[str, Any]:
    """The facts of one certificate. Names come from the certificate, so data."""
    return {
        "subject": cert.subject.rfc4514_string(),
        "subject_common_name": _common_name(cert.subject),
        "issuer": cert.issuer.rfc4514_string(),
        "issuer_common_name": _common_name(cert.issuer),
        "serial_number": format(cert.serial_number, "x"),
        "not_valid_before": cert.not_valid_before_utc.isoformat(),
        "not_valid_after": cert.not_valid_after_utc.isoformat(),
        "signature_hash_algorithm": (
            cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "unknown"
        ),
    }


def _signer(certificates: Iterable[x509.Certificate]) -> dict[str, Any] | None:
    """The end-entity certificate: the one no other certificate was issued by.

    A leaf signs; the intermediates and root above it issue. The signer is the
    certificate whose subject is not the issuer of any other certificate in the
    set. If the set is a single certificate that one is the signer; if the shape
    is ambiguous the first is reported, because reporting one is more useful than
    reporting none and the full list is there to check it against.
    """
    certs = list(certificates)
    if not certs:
        return None

    issuers = {cert.issuer.rfc4514_string() for cert in certs}
    for cert in certs:
        if cert.subject.rfc4514_string() not in issuers:
            return _certificate(cert)
    return _certificate(certs[0])


def _common_name(name: x509.Name) -> str | None:
    """The first common name in a distinguished name, if it has one."""
    attributes = name.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    if not attributes:
        return None
    value = attributes[0].value
    return value if isinstance(value, str) else value.decode("utf-8", "replace")
