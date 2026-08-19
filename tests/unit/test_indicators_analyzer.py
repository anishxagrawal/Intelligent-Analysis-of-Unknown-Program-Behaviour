"""Phase 8.2 - candidate indicators, and the word "candidate" doing real work.

A URL in a string table is not a finding. It is a string that has the shape of a
URL, in a file that has not been run. Whether the sample ever contacts it is a
question only Stage 4 can answer, and whether contacting it matters is Stage 6's.
What this phase produces is a list of things worth looking for in the telemetry
later, each with the offset it came from.

That distinction is not pedantry. A pipeline that treats extracted strings as
observed network activity reports every sample carrying a documentation URL as
though it phoned home, and an analyst who learns that reports are wrong stops
reading them.

Three properties are tested throughout:

* every candidate carries the offset of the string it came from
* every candidate carries a defanged form, so nothing renders as a live link
* nothing is validated, resolved, or contacted - the network is never touched
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.triage.analyzers.indicators import IndicatorsAnalyzer
from app.triage.base import Findings

pytestmark = pytest.mark.unit


def _write(tmp_path: Path, data: bytes) -> Path:
    path = tmp_path / "sample.bin"
    path.write_bytes(data)
    return path


def _analyse(tmp_path: Path, data: bytes, **kwargs: object) -> Findings:
    output = IndicatorsAnalyzer(**kwargs).analyze(_write(tmp_path, data))  # type: ignore[arg-type]
    assert isinstance(output, Findings)
    return output


def _values(output: Findings, kind: str) -> list[str]:
    return [
        entry["value"] for entry in output.features["indicators"] if entry["kind"] == kind
    ]


class TestIdentity:
    def test_it_runs_on_every_file_type(self) -> None:
        assert IndicatorsAnalyzer().applies_to is None
        assert IndicatorsAnalyzer().name == "indicators"


class TestUrls:
    def test_http_and_https_urls_are_found(self, tmp_path: Path) -> None:
        data = b"GET http://example.com/path?a=1 and https://cdn.example.org/x\x00"

        values = _values(_analyse(tmp_path, data), "url")

        assert "http://example.com/path?a=1" in values
        assert "https://cdn.example.org/x" in values

    def test_a_url_carries_the_offset_of_the_string_it_came_from(
        self, tmp_path: Path
    ) -> None:
        data = b"\x00" * 40 + b"visit http://example.com/here now\x00"

        entry = next(
            entry
            for entry in _analyse(tmp_path, data).features["indicators"]
            if entry["kind"] == "url"
        )

        assert entry["offset"] == 40

    def test_trailing_punctuation_is_not_part_of_the_url(self, tmp_path: Path) -> None:
        data = b"see http://example.com/page. Then stop.\x00"

        assert _values(_analyse(tmp_path, data), "url") == ["http://example.com/page"]


class TestAddresses:
    def test_ipv4_addresses_are_found(self, tmp_path: Path) -> None:
        data = b"connect 203.0.113.7 then 198.51.100.23\x00"

        values = _values(_analyse(tmp_path, data), "ipv4")

        assert values == ["203.0.113.7", "198.51.100.23"]

    def test_something_that_is_not_an_address_is_not_reported_as_one(
        self, tmp_path: Path
    ) -> None:
        """Each octet has to be a real octet, or every version string is an address."""
        data = b"version 999.888.777.666 of the product\x00"

        assert _values(_analyse(tmp_path, data), "ipv4") == []

    def test_a_version_number_that_is_also_a_valid_address_is_still_a_candidate(
        self, tmp_path: Path
    ) -> None:
        """And this is exactly why the field is called "candidate".

        1.2.3.4 is a valid address and a plausible version string. Static
        analysis cannot tell which was meant, so it records the shape and says
        where it found it.
        """
        data = b"product version 1.2.3.4 released\x00"

        assert _values(_analyse(tmp_path, data), "ipv4") == ["1.2.3.4"]

    def test_ipv6_addresses_are_found(self, tmp_path: Path) -> None:
        data = b"host 2001:0db8:85a3:0000:0000:8a2e:0370:7334 end\x00"

        assert _values(_analyse(tmp_path, data), "ipv6") == [
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334"
        ]


class TestHostsAndAddresses:
    def test_bare_domains_are_found(self, tmp_path: Path) -> None:
        data = b"resolve updates.example.com before starting\x00"

        assert _values(_analyse(tmp_path, data), "domain") == ["updates.example.com"]

    def test_a_domain_inside_a_url_is_not_reported_twice(self, tmp_path: Path) -> None:
        """The URL is the finding; its host is part of it, not a second one."""
        data = b"fetch https://updates.example.com/patch\x00"

        output = _analyse(tmp_path, data)

        assert _values(output, "url") == ["https://updates.example.com/patch"]
        assert _values(output, "domain") == []

    def test_a_filename_is_not_mistaken_for_a_domain(self, tmp_path: Path) -> None:
        """``kernel32.dll`` has the shape of a hostname and is not one."""
        data = b"loading kernel32.dll and ntdll.dll\x00"

        assert _values(_analyse(tmp_path, data), "domain") == []

    def test_email_addresses_are_found(self, tmp_path: Path) -> None:
        data = b"contact support@example.com for help\x00"

        assert _values(_analyse(tmp_path, data), "email") == ["support@example.com"]


class TestPaths:
    def test_registry_keys_are_found(self, tmp_path: Path) -> None:
        data = (
            b"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
        )

        values = _values(_analyse(tmp_path, data), "registry_key")

        assert values == [
            "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"
        ]

    def test_windows_paths_are_found(self, tmp_path: Path) -> None:
        data = b"drop to C:\\Users\\Public\\payload.dat now\x00"

        assert _values(_analyse(tmp_path, data), "windows_path") == [
            "C:\\Users\\Public\\payload.dat"
        ]

    def test_unix_paths_are_found(self, tmp_path: Path) -> None:
        data = b"writing /var/tmp/staging/output.log today\x00"

        assert _values(_analyse(tmp_path, data), "unix_path") == [
            "/var/tmp/staging/output.log"
        ]

    def test_a_path_is_never_opened(self, tmp_path: Path) -> None:
        """The one property that matters most here.

        A path extracted from a sample is text. If anything in this pipeline
        ever passed one to the filesystem, a sample could choose what this
        system reads.
        """
        secret = tmp_path / "secret.txt"
        secret.write_text("must not be read")
        data = f"open {secret}\x00".encode()

        output = _analyse(tmp_path, data)

        rendered = repr(output.features)
        assert "must not be read" not in rendered


class TestDefanging:
    def test_every_network_indicator_carries_a_defanged_form(
        self, tmp_path: Path
    ) -> None:
        data = b"http://example.com/x and 203.0.113.7 and mail@example.com\x00"

        for entry in _analyse(tmp_path, data).features["indicators"]:
            if entry["kind"] in {"url", "ipv4", "ipv6", "domain", "email"}:
                assert entry["defanged"]
                assert "[.]" in entry["defanged"] or "[:]" in entry["defanged"]

    def test_a_defanged_url_is_not_a_link(self, tmp_path: Path) -> None:
        data = b"http://evil.example.com/payload\x00"

        entry = _analyse(tmp_path, data).features["indicators"][0]

        assert entry["defanged"] == "hxxp://evil[.]example[.]com/payload"
        assert entry["value"] == "http://evil.example.com/payload"

    def test_the_raw_value_is_kept_beside_it(self, tmp_path: Path) -> None:
        """Stage 6 has to match these against telemetry, and telemetry is not defanged."""
        data = b"203.0.113.7\x00"

        entry = _analyse(tmp_path, data).features["indicators"][0]

        assert entry["value"] == "203.0.113.7"
        assert entry["defanged"] == "203[.]0[.]113[.]7"


class TestCounts:
    def test_indicators_are_counted_by_kind(self, tmp_path: Path) -> None:
        data = b"http://a.example.com/1 http://b.example.com/2 203.0.113.7\x00"

        features = _analyse(tmp_path, data).features

        assert features["counts_by_kind"]["url"] == 2
        assert features["counts_by_kind"]["ipv4"] == 1

    def test_the_same_value_twice_is_two_candidates_at_two_offsets(
        self, tmp_path: Path
    ) -> None:
        """Where a thing appears is part of the evidence, so occurrences are kept."""
        data = b"203.0.113.7 first\x00\x00padding here\x00\x00203.0.113.7 again\x00"

        assert len(_values(_analyse(tmp_path, data), "ipv4")) == 2

    def test_too_many_indicators_hits_a_cap(self, tmp_path: Path) -> None:
        data = b" ".join(f"10.0.0.{index}".encode() for index in range(1, 40)) + b"\x00"

        output = _analyse(tmp_path, data, max_indicators=10)

        assert output.caps_hit == ("max_indicators",)
        assert len(output.features["indicators"]) == 10
        assert output.features["indicator_count"] == 39

    def test_a_file_with_no_text_reports_nothing_rather_than_failing(
        self, tmp_path: Path
    ) -> None:
        features = _analyse(tmp_path, b"\x00\x01\x02\x03" * 64).features

        assert features["indicators"] == []
        assert features["indicator_count"] == 0


class TestBoundary:
    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        data = b"http://example.com/x C:\\Windows\\notepad.exe\x00"

        assert json.loads(json.dumps(_analyse(tmp_path, data).features))["indicator_count"] >= 1

    def test_nothing_in_the_output_judges_the_file(self, tmp_path: Path) -> None:
        data = b"http://definitely-evil.example.com/ransomware.exe\x00"

        text = repr(_analyse(tmp_path, data).features).lower()

        for word in ("malicious", "benign", "suspicious", "verdict", "threat"):
            assert word not in text.replace("definitely-evil", "")
