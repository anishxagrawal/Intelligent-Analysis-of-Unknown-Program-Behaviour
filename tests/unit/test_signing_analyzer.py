"""Phase 9.3 - code signing, reported as facts, including the facts about what was not checked.

A signature answers "who claims to have built this", and nothing else. It does
not say the file is safe: signing certificates get stolen, bought, and issued to
whoever fills the form in. Malware has shipped signed for as long as signing has
existed.

So this analyzer reports what is in the file - a certificate table, a PKCS#7
blob, a signer name, validity dates - and is equally explicit about the two
things it does *not* do: it does not validate the certificate chain, and it does
not verify that the signed digest matches the file. Both need machinery this
version does not have, and a report that implied otherwise would be worse than
one that says so.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.filetypes.base import FileType
from app.triage.analyzers.signing import CodeSigningAnalyzer
from app.triage.base import Findings
from tests.corpus import PeBuilder, minimal_pe, signed_pe

pytestmark = pytest.mark.unit


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> Findings:
    output = CodeSigningAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    assert isinstance(output, Findings)
    return output


class TestIdentity:
    def test_it_claims_pe_files(self) -> None:
        assert CodeSigningAnalyzer().applies_to == frozenset({FileType.PE})
        assert CodeSigningAnalyzer().name == "code_signing"


class TestUnsigned:
    def test_an_unsigned_file_says_so(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, minimal_pe()).features

        assert features["signature_present"] is False
        assert features["certificates"] == []

    def test_an_unsigned_file_is_not_described_as_failing_anything(
        self, tmp_path: Path
    ) -> None:
        """Most software is unsigned. That is a fact, not a fault."""
        features = _analyse(tmp_path, minimal_pe()).features

        assert "invalid" not in repr(features).lower()


class TestSigned:
    def test_a_signed_file_reports_its_certificate_table(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, signed_pe()).features

        assert features["signature_present"] is True
        assert features["certificate_table"]["size_bytes"] > 0

    def test_the_signer_certificate_is_described(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, signed_pe(common_name="Example Signing")).features

        certificate = features["certificates"][0]
        assert "Example Signing" in certificate["subject"]
        assert certificate["issuer"]
        assert certificate["serial_number"]

    def test_validity_dates_are_reported(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, signed_pe()).features

        certificate = features["certificates"][0]
        assert certificate["not_before"].startswith("20")
        assert certificate["not_after"].startswith("20")

    def test_an_expired_certificate_is_reported_as_expired(self, tmp_path: Path) -> None:
        """A date comparison is something this version *can* do honestly."""
        features = _analyse(tmp_path, signed_pe(expired=True)).features

        assert features["certificates"][0]["expired"] is True

    def test_a_certificate_name_from_the_file_is_sanitised(self, tmp_path: Path) -> None:
        """A subject line is attacker-chosen text like any other."""
        features = _analyse(tmp_path, signed_pe(common_name="Odd\x01Name")).features

        assert "\\x01" in features["certificates"][0]["subject"]


class TestWhatIsNotChecked:
    def test_the_chain_is_reported_as_unverified(self, tmp_path: Path) -> None:
        """The most important field in this analyzer's output."""
        features = _analyse(tmp_path, signed_pe()).features

        assert features["chain_verified"] is False
        assert "trust store" in features["chain_verification_note"]

    def test_the_signed_digest_is_reported_as_unverified(self, tmp_path: Path) -> None:
        features = _analyse(tmp_path, signed_pe()).features

        assert features["digest_verified"] is False
        assert features["digest_verification_note"]

    def test_nothing_in_the_output_calls_a_signature_trustworthy(
        self, tmp_path: Path
    ) -> None:
        """AC-38. A signature says who claims to have built the file, and no more.

        Signing certificates are stolen and mis-issued routinely, so a report
        that let "signed" read as "safe" would be teaching its readers something
        false.
        """
        text = repr(_analyse(tmp_path, signed_pe()).features).lower()

        for word in ("trusted", "safe", "legitimate", "verified publisher", "clean"):
            assert word not in text


class TestMalformed:
    def test_a_certificate_table_pointing_outside_the_file_is_recorded(
        self, tmp_path: Path
    ) -> None:
        data = signed_pe(lie_about_certificate_offset=0x7FFF0000)

        features = _analyse(tmp_path, data).features

        assert features["signature_present"] is True
        assert features["certificates"] == []
        assert features["notes"]

    def test_a_certificate_table_that_is_not_pkcs7_is_recorded(
        self, tmp_path: Path
    ) -> None:
        data = signed_pe(replace_signature=b"\x00" * 256)

        features = _analyse(tmp_path, data).features

        assert features["certificates"] == []
        assert features["notes"]

    def test_a_file_that_is_not_a_pe_raises(self, tmp_path: Path) -> None:
        with pytest.raises(Exception, match=r"(?i)pe|format|dos|headers"):
            CodeSigningAnalyzer().analyze(_write(tmp_path, b"not an executable"))


class TestBoundary:
    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        features = _analyse(tmp_path, signed_pe()).features

        assert json.loads(json.dumps(features))["signature_present"] is True

    def test_no_certificate_bytes_are_copied_into_the_report(self, tmp_path: Path) -> None:
        """Descriptions of a certificate, not a copy of it."""
        features = _analyse(tmp_path, signed_pe()).features

        assert "BEGIN CERTIFICATE" not in repr(features)

    def test_too_many_certificates_hit_a_cap(self, tmp_path: Path) -> None:
        output = _analyse(tmp_path, signed_pe(certificate_count=6), max_certificates=2)

        assert output.caps_hit == ("max_certificates",)
        assert len(output.features["certificates"]) == 2
        assert output.features["certificate_count"] == 6

    def test_an_ordinary_pe_needs_no_cap(self, tmp_path: Path) -> None:
        assert _analyse(tmp_path, PeBuilder().build()).caps_hit == ()
