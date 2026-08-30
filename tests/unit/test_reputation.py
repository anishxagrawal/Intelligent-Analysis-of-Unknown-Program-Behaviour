"""Phase 9.5 - reputation lookups, and the one property that matters most.

Submitting a sample's hash to a third party discloses that this system holds the
sample. For a targeted attack that is the single most valuable thing the
attacker could learn: it tells them they were caught, which is the moment they
change infrastructure and burn the access.

So every source is offline by default and enabled one at a time, and the guard
is structural rather than procedural: a network source cannot perform a lookup
unless it was constructed as enabled, and the test that proves it uses a source
whose "network call" is a flag it sets on itself.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from app.triage.analyzers.reputation import ReputationAnalyzer
from app.triage.reputation.allowlist import Allowlist
from app.triage.reputation.base import (
    NetworkDisabledError,
    NetworkReputationSource,
    ReputationRecord,
)
from app.triage.reputation.local import AllowlistSource

pytestmark = pytest.mark.unit

PAYLOAD = b"a known good file"
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()


def _allowlist() -> Allowlist:
    return Allowlist.from_dict(
        {
            "version": "test-1",
            "entries": [
                {
                    "sha256": DIGEST,
                    "source": "test-corpus",
                    "added_at": "2026-02-01",
                    "note": "fixture",
                }
            ],
        }
    )


class ProbeNetworkSource(NetworkReputationSource):
    """A source that records whether it was allowed to reach out.

    Stands in for a real feed client. Nothing in this project ships one, because
    inventing a vendor API would be speculation; what is real is the gate in
    front of it.
    """

    name = "probe"

    def __init__(self, *, enabled: bool = False) -> None:
        super().__init__(enabled=enabled)
        self.attempts = 0

    def fetch(self, sha256: str) -> ReputationRecord | None:
        self.attempts += 1
        return ReputationRecord(
            source=self.name,
            known=True,
            note="the remote service had a record",
            provenance="probe",
        )


class TestLocalSource:
    def test_an_allowlisted_digest_is_found(self) -> None:
        source = AllowlistSource(_allowlist())

        record = source.lookup(DIGEST)

        assert record is not None
        assert record.known is True
        assert record.provenance == "test-corpus"

    def test_an_unlisted_digest_returns_nothing(self) -> None:
        source = AllowlistSource(_allowlist())

        assert source.lookup("f" * 64) is None

    def test_a_local_source_is_not_a_network_source(self) -> None:
        assert AllowlistSource(_allowlist()).network is False


class TestNetworkGate:
    def test_a_disabled_source_refuses_to_look_anything_up(self) -> None:
        """AC-39, in its smallest form."""
        source = ProbeNetworkSource()

        with pytest.raises(NetworkDisabledError, match="probe"):
            source.lookup(DIGEST)

        assert source.attempts == 0

    def test_an_enabled_source_performs_the_lookup(self) -> None:
        source = ProbeNetworkSource(enabled=True)

        record = source.lookup(DIGEST)

        assert record is not None
        assert source.attempts == 1

    def test_a_network_source_declares_itself_as_one(self) -> None:
        assert ProbeNetworkSource().network is True

    def test_enabling_is_per_source(self) -> None:
        """One feed being acceptable says nothing about another."""
        enabled = ProbeNetworkSource(enabled=True)
        disabled = ProbeNetworkSource()

        enabled.lookup(DIGEST)

        assert disabled.enabled is False


class TestAnalyzer:
    @pytest.fixture
    def sample(self, tmp_path: Path) -> Path:
        path = tmp_path / "sample.bin"
        path.write_bytes(PAYLOAD)
        return path

    def test_it_runs_on_every_file_type(self) -> None:
        assert ReputationAnalyzer().applies_to is None
        assert ReputationAnalyzer().name == "reputation"

    def test_it_reports_an_allowlisted_sample(self, sample: Path) -> None:
        analyzer = ReputationAnalyzer(sources=[AllowlistSource(_allowlist())])

        features = analyzer.analyze(sample).features

        assert features["allowlisted"] is True
        assert features["records"][0]["source"] == "allowlist"
        assert features["records"][0]["provenance"] == "test-corpus"

    def test_it_reports_the_digest_it_looked_up(self, sample: Path) -> None:
        """So a reader can check the lookup rather than trusting it."""
        analyzer = ReputationAnalyzer(sources=[AllowlistSource(_allowlist())])

        assert analyzer.analyze(sample).features["sha256"] == DIGEST

    def test_a_sample_nobody_has_heard_of_is_not_an_error(self, tmp_path: Path) -> None:
        path = tmp_path / "other.bin"
        path.write_bytes(b"never seen before")
        analyzer = ReputationAnalyzer(sources=[AllowlistSource(_allowlist())])

        features = analyzer.analyze(path).features

        assert features["allowlisted"] is False
        assert features["records"] == []

    def test_with_no_sources_it_says_so_rather_than_reporting_nothing(
        self, sample: Path
    ) -> None:
        """"Nobody was asked" and "nobody had a record" are different answers."""
        features = ReputationAnalyzer(sources=[]).analyze(sample).features

        assert features["sources_consulted"] == []
        assert features["records"] == []

    def test_a_disabled_network_source_is_skipped_and_recorded(self, sample: Path) -> None:
        """The default deployment: the source exists, is off, and says so."""
        analyzer = ReputationAnalyzer(sources=[ProbeNetworkSource()])

        features = analyzer.analyze(sample).features

        assert features["sources_skipped"] == ["probe"]
        assert features["network_used"] is False
        assert features["records"] == []

    def test_no_lookup_is_attempted_by_a_disabled_source(self, sample: Path) -> None:
        probe = ProbeNetworkSource()

        ReputationAnalyzer(sources=[probe]).analyze(sample)

        assert probe.attempts == 0

    def test_an_enabled_network_source_is_used_and_recorded_as_used(
        self, sample: Path
    ) -> None:
        probe = ProbeNetworkSource(enabled=True)

        features = ReputationAnalyzer(sources=[probe]).analyze(sample).features

        assert features["network_used"] is True
        assert probe.attempts == 1

    def test_a_source_that_fails_does_not_fail_the_analyzer(self, sample: Path) -> None:
        """A feed being down is an operational fact, not a fact about the sample."""

        class BrokenSource(AllowlistSource):
            name = "broken"

            def lookup(self, sha256: str) -> ReputationRecord | None:
                raise RuntimeError("service unavailable")

        analyzer = ReputationAnalyzer(sources=[BrokenSource(_allowlist())])

        features = analyzer.analyze(sample).features

        assert features["records"] == []
        assert "broken" in features["sources_failed"][0]


class TestBoundary:
    def test_features_are_json_serialisable(self, tmp_path: Path) -> None:
        import json

        path = tmp_path / "sample.bin"
        path.write_bytes(PAYLOAD)

        features = ReputationAnalyzer(sources=[AllowlistSource(_allowlist())]).analyze(
            path
        ).features

        assert json.loads(json.dumps(features))["allowlisted"] is True

    def test_being_allowlisted_is_not_expressed_as_a_verdict(self, tmp_path: Path) -> None:
        """AC-38's sibling: a record is a record, not a conclusion."""
        path = tmp_path / "sample.bin"
        path.write_bytes(PAYLOAD)

        features = ReputationAnalyzer(sources=[AllowlistSource(_allowlist())]).analyze(
            path
        ).features

        assert set(features) == {
            "sha256",
            "allowlisted",
            "sources_consulted",
            "sources_skipped",
            "sources_failed",
            "network_used",
            "record_count",
            "records",
        }
