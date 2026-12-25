"""Validate benchmark isolation with a real SQLite WAL and offline packet processing."""

from pathlib import Path

import pytest

from netsentry.database import connect, initialize_database
from netsentry.storage import Observation, store_observations
from scripts.bench_live import benchmark_queue
from scripts.bench_replay import benchmark


def test_replay_uses_backup_and_keeps_original_unmodified(tmp_path: Path) -> None:
    """Include committed WAL data and leave source telemetry and derived tables intact."""
    path = tmp_path / "copy #1.db"
    initialize_database(path)
    with connect(path) as writer:
        store_observations(writer, "test", "offline", [
            Observation(100_000, "192.0.2.1", 41234, "192.0.2.2", 443, "TCP", 80, "outbound", 16)
        ])
        version = writer.execute("PRAGMA data_version").fetchone()[0]
        result = benchmark(path)
        assert result["flows"] == 1
        assert result["stages"]["features"]["counts"]["inserted"] == 1
        assert result["stages"]["detection"]["counts"]["vectors"] == 1
        assert result["verification"]["stale"] == 0
        assert result["checkpoint"]["busy"] == 0
        assert writer.execute("SELECT COUNT(*) FROM correlated_events").fetchone()[0] == 0
        assert writer.execute("PRAGMA data_version").fetchone()[0] == version
        assert benchmark(path)["verification"] == result["verification"]
    with pytest.raises(FileNotFoundError):
        benchmark(tmp_path / "absent.db")


def test_offline_packet_accounting() -> None:
    """Every valid packet reaches the database or the measured drop counter."""
    totals = benchmark_queue(260, 0, capacity=512)
    assert totals["stored_packets"] == 260
    assert totals["malformed_packets"] == totals["queue_drops"] == 0
    assert totals["peak_sampled"] <= 512
    with pytest.raises(ValueError):
        benchmark_queue(0, 10)


def test_unpaced_capture_burst_reconciles_every_packet(monkeypatch):
    """Replay the original failure with production settings and a real SQLite writer."""
    monkeypatch.delenv("NETSENTRY_CONFIG", raising=False)
    result = benchmark_queue(12_000, 0)
    assert result["stored_packets"] == result["received_packets"] == result["tracked_packets"] == 12_000
    assert result["queue_drops"] == result["malformed_packets"] == 0
    assert result["peak_sampled"] <= result["capacity"]
    assert result["drain_seconds"] >= 0
