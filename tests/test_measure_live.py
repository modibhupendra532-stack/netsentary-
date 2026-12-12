"""Synthetic copy-only validation for the live measurement script."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netsentry.correlate import correlate_events
from netsentry.database import connect, initialize_database
from netsentry.storage import Observation, store_observations
from scripts.measure_live import METRICS, measure_live


def test_measure_live_writes_aggregate_metrics_from_copy(tmp_path):
    database = tmp_path / "invented-measurement.db"
    initialize_database(database)
    with connect(database) as db:
        store_observations(db, "lab-host", "if0", [
            Observation(1_000_000 + index * 10_000, "10.0.0.2", 4200 + index % 20,
                       "10.0.0.1", 80 + index % 10, "TCP", 60,
                       "outbound", 2)
            for index in range(80)
        ])
    correlate_events(database, 5)
    with connect(database) as db:
        original_count = db.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]

    report_path = measure_live(database, tmp_path / "measurements", passes=1,
                               sequence_length=10)

    report = report_path.read_text(encoding="utf-8")
    assert all(metric in report for metric in METRICS)
    assert "Mean" in report and "P95" in report and "Max" in report
    assert (tmp_path / "measurements" / "measurement-copy.db").is_file()
    with connect(database) as db:
        assert db.execute("SELECT COUNT(*) FROM network_events").fetchone()[0] == original_count
