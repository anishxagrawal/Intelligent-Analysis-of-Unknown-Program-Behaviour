"""v9 phase 4 - reputation and the allowlist, offline by default.

The property that matters most here is a negative one: a network source is never
consulted unless network lookups are explicitly enabled. It is tested with a
source that records whether it was called and asserts it was not, because the
cost of getting this wrong is disclosing to an attacker that their targeted
sample was caught.

The rest is facts, not verdicts: an allowlist match reports its provenance, a
miss is distinguished from a source that was never asked, and nothing anywhere
turns "known good" into "clean".
"""

from __future__ import annotations

import pytest

from app.triage.reputation import (
    NOT_CONSULTED,
    AllowlistEntry,
    AllowlistSource,
    ReputationRecord,
    ReputationSource,
    default_sources,
    evaluate,
)

pytestmark = pytest.mark.unit

DIGEST = "a" * 64
OTHER = "b" * 64


class _RecordingNetworkSource:
    """A network source that remembers whether it was ever asked."""

    name = "recording_network"
    requires_network = True

    def __init__(self) -> None:
        self.called = False

    def lookup(self, sha256: str) -> ReputationRecord | None:
        self.called = True
        return ReputationRecord(
            source=self.name, present=True, provenance="a remote service"
        )


class TestAllowlistEntry:
    def test_it_requires_a_full_sha256(self) -> None:
        with pytest.raises(ValueError):
            AllowlistEntry(sha256="short", provenance="p")

    def test_it_requires_provenance(self) -> None:
        with pytest.raises(ValueError):
            AllowlistEntry(sha256=DIGEST, provenance="")


class TestAllowlistSource:
    def test_it_is_offline(self) -> None:
        assert AllowlistSource().requires_network is False

    def test_a_known_hash_is_found_with_its_provenance(self) -> None:
        source = AllowlistSource(
            [AllowlistEntry(DIGEST, provenance="vendor known-good set", reference="ref-1")]
        )
        record = source.lookup(DIGEST)

        assert record is not None
        assert record.present is True
        assert record.provenance == "vendor known-good set"
        assert record.reference == "ref-1"

    def test_an_unknown_hash_returns_none_not_a_false_record(self) -> None:
        source = AllowlistSource([AllowlistEntry(DIGEST, provenance="p")])

        # None, so "not found" stays distinct from "found and marked absent".
        assert source.lookup(OTHER) is None

    def test_lookup_is_case_insensitive(self) -> None:
        source = AllowlistSource([AllowlistEntry(DIGEST, provenance="p")])
        assert source.lookup(DIGEST.upper()) is not None


class TestEvaluate:
    def test_an_allowlist_match_is_reported_as_a_fact(self) -> None:
        sources = [AllowlistSource([AllowlistEntry(DIGEST, provenance="p")])]
        features = evaluate(sources, DIGEST, allow_network=False)

        assert features["allowlisted"] is True
        assert features["match_count"] == 1
        assert features["sources_consulted"] == ["allowlist"]
        assert features["records"][0]["provenance"] == "p"

    def test_a_miss_is_consulted_but_not_matched(self) -> None:
        sources = [AllowlistSource([AllowlistEntry(OTHER, provenance="p")])]
        features = evaluate(sources, DIGEST, allow_network=False)

        assert features["allowlisted"] is False
        assert features["match_count"] == 0
        assert features["sources_consulted"] == ["allowlist"]

    def test_a_network_source_is_not_consulted_when_disabled(self) -> None:
        network = _RecordingNetworkSource()
        features = evaluate([network], DIGEST, allow_network=False)

        assert network.called is False
        assert features["sources_skipped"] == ["recording_network"]
        assert features["sources_consulted"] == []
        assert features["network_enabled"] is False

    def test_a_network_source_is_consulted_when_enabled(self) -> None:
        network = _RecordingNetworkSource()
        features = evaluate([network], DIGEST, allow_network=True)

        assert network.called is True
        assert features["sources_consulted"] == ["recording_network"]
        assert features["match_count"] == 1

    def test_offline_sources_run_regardless_of_the_network_setting(self) -> None:
        sources = [AllowlistSource([AllowlistEntry(DIGEST, provenance="p")])]
        features = evaluate(sources, DIGEST, allow_network=False)

        assert features["sources_consulted"] == ["allowlist"]
        assert features["allowlisted"] is True

    def test_skips_are_logged_with_a_named_reason(self, caplog: pytest.LogCaptureFixture) -> None:
        network = _RecordingNetworkSource()
        with caplog.at_level("INFO"):
            evaluate([network], DIGEST, allow_network=False)

        assert any(NOT_CONSULTED in record.getMessage() or
                   getattr(record, "reason", None) == NOT_CONSULTED
                   for record in caplog.records)

    def test_no_verdict_vocabulary_in_the_features(self) -> None:
        sources = [AllowlistSource([AllowlistEntry(DIGEST, provenance="p")])]
        text = repr(evaluate(sources, DIGEST, allow_network=False)).lower()

        for word in ("malicious", "benign", "clean", "infected", "verdict", "score"):
            assert word not in text


class TestDefaultSources:
    def test_the_default_is_the_offline_allowlist_only(self) -> None:
        sources = default_sources()

        assert len(sources) == 1
        assert sources[0].requires_network is False
        assert isinstance(sources[0], ReputationSource)
