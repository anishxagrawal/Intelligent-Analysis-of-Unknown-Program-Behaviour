"""v9 phase 3 - reading a PE's Authenticode signature as facts.

The tests build a real signed fixture rather than asserting one into place: a
self-signed certificate and a PKCS#7 blob made with ``cryptography``, wrapped in
a WIN_CERTIFICATE by the corpus builder. That proves the analyzer parses the same
structure a signed PE carries.

The boundary matters as much as the parsing. A signed fixture here is a *signed*
file, not a *trusted* one - the certificate is self-signed and chains to nothing.
So the tests assert the analyzer reports the signer's name and never claims the
signature is verified or the file is safe.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509.oid import NameOID

from app.filetypes.base import FileType
from app.triage.analyzers.authenticode import AuthenticodeAnalyzer
from app.triage.base import Findings
from tests.corpus import PeBuilder, minimal_pe

pytestmark = pytest.mark.unit


def _self_signed(common_name: str) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime(2024, 1, 1, tzinfo=dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(0x0DEADBEEF)
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _pkcs7_der(common_name: str = "Contoso Test Signer") -> bytes:
    cert, key = _self_signed(common_name)
    return (
        pkcs7.PKCS7SignatureBuilder()
        .set_data(b"authenticode-fixture")
        .add_signer(cert, key, hashes.SHA256())
        .sign(Encoding.DER, [pkcs7.PKCS7Options.DetachedSignature])
    )


@pytest.fixture(scope="module")
def signed_pe() -> bytes:
    return PeBuilder().with_signature(_pkcs7_der()).build()


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes) -> dict[str, object]:
    output = AuthenticodeAnalyzer().analyze(_write(tmp_path, data))
    assert isinstance(output, Findings)
    return dict(output.features)


class TestIdentity:
    def test_it_claims_pe_files_only(self) -> None:
        assert AuthenticodeAnalyzer().name == "authenticode"
        assert AuthenticodeAnalyzer().applies_to == frozenset({FileType.PE})


class TestUnsigned:
    def test_an_unsigned_pe_reports_no_signature(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_pe())

        assert features["signature_present"] is False
        assert features["certificate_count"] == 0
        assert features["signer"] is None
        assert features["chain_verified"] is False


class TestSigned:
    def test_a_signature_is_detected(self, tmp_path: Path, signed_pe: bytes) -> None:
        features = _analyse(tmp_path, signed_pe)

        assert features["signature_present"] is True
        assert features["certificate_count"] >= 1
        assert features["certificate_table_size"] > 0

    def test_the_signer_common_name_is_recovered(
        self, tmp_path: Path, signed_pe: bytes
    ) -> None:
        features = _analyse(tmp_path, signed_pe)

        signer = features["signer"]
        assert isinstance(signer, dict)
        assert signer["subject_common_name"] == "Contoso Test Signer"
        assert signer["signature_hash_algorithm"] == "sha256"

    def test_a_certificate_carries_its_validity_window(
        self, tmp_path: Path, signed_pe: bytes
    ) -> None:
        features = _analyse(tmp_path, signed_pe)

        cert = features["certificates"][0]
        assert cert["not_valid_before"].startswith("2024-01-01")
        assert cert["not_valid_after"].startswith("2024-12-31")


class TestBoundary:
    """Signed is not safe: the analyzer records facts and claims no trust."""

    def test_it_never_claims_the_chain_is_verified(
        self, tmp_path: Path, signed_pe: bytes
    ) -> None:
        features = _analyse(tmp_path, signed_pe)

        # The one boolean here is explicitly the *un*verified fact, so nothing
        # downstream can read presence as trust.
        assert features["chain_verified"] is False

    def test_no_verdict_vocabulary_in_the_features(
        self, tmp_path: Path, signed_pe: bytes
    ) -> None:
        text = repr(_analyse(tmp_path, signed_pe)).lower()

        for word in ("malicious", "benign", "clean", "infected", "verdict", "score"):
            assert word not in text


class TestMalformed:
    def test_a_truncated_certificate_table_is_recorded_not_raised(
        self, tmp_path: Path
    ) -> None:
        """A declared table pointing past the file end is a fact, not a crash."""
        signed = PeBuilder().with_signature(_pkcs7_der()).build()
        # Chop the certificate table off but leave the directory pointing at it.
        truncated = signed[: len(signed) - 32]

        features = _analyse(tmp_path, truncated)

        assert features["signature_present"] is True
        assert features["notes"]
