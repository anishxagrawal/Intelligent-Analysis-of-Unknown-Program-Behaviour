"""Phase 6.2 - the analyzers that run on every sample whatever it turns out to be.

These read bytes and count them. Nothing here parses a format, so nothing here
can be confused by a malformed one; that is the point of doing this first.

Known values are asserted rather than properties: an entropy function that
returns something plausible for every input is indistinguishable from a broken
one.
"""

from __future__ import annotations

import math
from pathlib import Path

import pytest

from app.triage.analyzers.universal import (
    ByteProfileAnalyzer,
    ChunkEntropyAnalyzer,
    read_chunks,
    shannon_entropy,
)

pytestmark = pytest.mark.unit


def _write(tmp_path: Path, payload: bytes, name: str = "sample.bin") -> Path:
    path = tmp_path / name
    path.write_bytes(payload)
    return path


class TestShannonEntropy:
    def test_a_single_repeated_byte_has_no_entropy(self) -> None:
        counts = [0] * 256
        counts[0] = 1000
        assert shannon_entropy(counts) == 0.0

    def test_every_byte_equally_likely_is_the_maximum(self) -> None:
        assert shannon_entropy([1] * 256) == pytest.approx(8.0)

    def test_two_equally_likely_bytes_is_one_bit(self) -> None:
        counts = [0] * 256
        counts[0] = counts[255] = 50
        assert shannon_entropy(counts) == pytest.approx(1.0)

    def test_no_bytes_at_all_is_zero_rather_than_undefined(self) -> None:
        """An empty file has no entropy, and must not raise or return NaN."""
        value = shannon_entropy([0] * 256)
        assert value == 0.0
        assert not math.isnan(value)


class TestByteProfileAnalyzer:
    def test_it_reports_size_and_entropy(self, tmp_path: Path) -> None:
        path = _write(tmp_path, bytes(range(256)) * 4)

        features = ByteProfileAnalyzer().analyze(path)

        assert features["size_bytes"] == 1024
        assert features["shannon_entropy"] == pytest.approx(8.0)
        assert features["distinct_bytes"] == 256

    def test_uniform_content_has_zero_entropy(self, tmp_path: Path) -> None:
        features = ByteProfileAnalyzer().analyze(_write(tmp_path, b"\x00" * 4096))

        assert features["shannon_entropy"] == 0.0
        assert features["distinct_bytes"] == 1
        assert features["null_ratio"] == 1.0

    def test_text_is_almost_entirely_printable(self, tmp_path: Path) -> None:
        features = ByteProfileAnalyzer().analyze(_write(tmp_path, b"hello world\n"))

        assert features["printable_ratio"] == 1.0

    def test_an_empty_file_produces_a_result_rather_than_an_error(self, tmp_path: Path) -> None:
        """Stage 1 rejects empty uploads, so this can only arrive through a bug
        or a future caller - and an analyzer that raises on it turns that into a
        second failure that hides the first."""
        features = ByteProfileAnalyzer().analyze(_write(tmp_path, b""))

        assert features["size_bytes"] == 0
        assert features["shannon_entropy"] == 0.0
        assert features["printable_ratio"] == 0.0

    def test_the_histogram_names_the_most_common_bytes(self, tmp_path: Path) -> None:
        payload = b"\x41" * 100 + b"\x42" * 50 + b"\x43" * 10
        features = ByteProfileAnalyzer().analyze(_write(tmp_path, payload))

        assert features["most_common_bytes"][:2] == [[65, 100], [66, 50]]

    def test_the_chunk_size_does_not_change_the_answer(self, tmp_path: Path) -> None:
        """Streaming is an implementation detail and must stay one.

        A file may be 100 MB; reading it whole is not an option, so the result
        has to be identical however the reads happen to land.
        """
        payload = bytes(range(256)) * 17 + b"tail"
        path = _write(tmp_path, payload)

        whole = ByteProfileAnalyzer(chunk_size=1 << 20).analyze(path)
        dribbled = ByteProfileAnalyzer(chunk_size=7).analyze(path)

        assert whole == dribbled

    def test_it_does_not_read_the_whole_file_into_memory(self, tmp_path: Path) -> None:
        """Proved through the shared reader every universal analyzer uses.

        A 100 MB sample must not become 100 MB of worker memory, and the only
        way to keep that true is for there to be exactly one place that reads.
        """
        path = _write(tmp_path, b"\x00" * (1 << 20))

        chunks = list(read_chunks(path, 4096))

        assert max(len(chunk) for chunk in chunks) == 4096
        assert sum(len(chunk) for chunk in chunks) == 1 << 20


class TestChunkEntropyAnalyzer:
    def test_uniform_content_is_flat(self, tmp_path: Path) -> None:
        features = ChunkEntropyAnalyzer(window_size=256).analyze(_write(tmp_path, b"\x00" * 2048))

        assert features["window_count"] == 8
        assert features["max_entropy"] == 0.0
        assert features["mean_entropy"] == 0.0

    def test_a_high_entropy_region_inside_a_flat_file_is_visible(self, tmp_path: Path) -> None:
        """The signal packing detection needs in v9: local, not global, entropy.

        A small encrypted blob inside a large sparse file barely moves the
        whole-file number, and shows up immediately per window.
        """
        payload = b"\x00" * 1024 + bytes(range(256)) + b"\x00" * 1024
        features = ChunkEntropyAnalyzer(window_size=256).analyze(_write(tmp_path, payload))

        assert features["max_entropy"] == pytest.approx(8.0)
        assert features["min_entropy"] == 0.0
        assert features["high_entropy_window_ratio"] > 0

    def test_a_trailing_partial_window_is_still_measured(self, tmp_path: Path) -> None:
        features = ChunkEntropyAnalyzer(window_size=256).analyze(_write(tmp_path, b"\x00" * 300))

        assert features["window_count"] == 2

    def test_an_empty_file_reports_no_windows(self, tmp_path: Path) -> None:
        features = ChunkEntropyAnalyzer(window_size=256).analyze(_write(tmp_path, b""))

        assert features["window_count"] == 0
        assert features["max_entropy"] == 0.0


class TestAnalyzerIdentity:
    def test_every_universal_analyzer_has_a_stable_name(self) -> None:
        """Names are stored in reports and queried later, so they are an interface."""
        assert ByteProfileAnalyzer().name == "byte_profile"
        assert ChunkEntropyAnalyzer().name == "chunk_entropy"

    def test_a_missing_file_raises_rather_than_returning_empty_features(
        self, tmp_path: Path
    ) -> None:
        """The runner turns exceptions into recorded failures. Silently returning
        nothing would record success and no findings, which is a lie."""
        with pytest.raises(OSError):
            ByteProfileAnalyzer().analyze(tmp_path / "absent.bin")
