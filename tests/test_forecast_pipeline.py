"""End-to-end offline pipeline coverage with invented telemetry and generator fixtures."""

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netsentry.correlate import correlate_events
from netsentry.database import connect, initialize_database
from netsentry.features import build_feature_vectors
from netsentry.storage import Observation, store_observations
from scripts.run_forecast_pipeline import run_pipeline


def test_pipeline_copies_db_and_writes_complete_report(tmp_path):
    database = tmp_path / "invented-telemetry.db"
    initialize_database(database)
    metadata_dir = tmp_path / "metadata"
    ground_truth_dir = tmp_path / "ground-truth"
    metadata_dir.mkdir()
    ground_truth_dir.mkdir()
    observations = []
    base_ms = int(datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp() * 1000)

    for run_index in range(12):
        run_id = f"invented-run-{run_index:02d}"
        event_at = base_ms + run_index * 4 * 60 * 60 * 1000 + 1_800_000
        (metadata_dir / f"{run_id}.json").write_text(json.dumps({
            "created_at": datetime.fromtimestamp(event_at / 1000, timezone.utc).isoformat(),
            "duration_s": 1800,
        }), encoding="utf-8")
        scenario = "port-scan" if run_index % 2 else "dns-check"
        (ground_truth_dir / f"{run_id}.json").write_text(json.dumps({
            "scenario": scenario,
            "outcome": "success",
        }), encoding="utf-8")
        for step in range(270):
            observations.append(Observation(
                event_at - 1_800_000 + step * 10_000,
                "10.0.0.2", 4200 + step % 50, "10.0.0.1",
                10_000 + step if scenario == "port-scan" else 80 + step % 2,
                "TCP", 60, "outbound", 2,
            ))

    with connect(database) as db:
        store_observations(db, "lab-host", "if0", observations)
    correlate_events(database, 5)
    build_feature_vectors(database)
    with connect(database) as db:
        original_event_count = db.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]

    out = tmp_path / "pipeline-output"
    report_path = run_pipeline(database, metadata_dir, ground_truth_dir, "lab-host",
                               out, horizons=[60, 300, 600, 900])

    assert report_path.is_file()
    report = report_path.read_text(encoding="utf-8")
    for section in ("Runs per scenario", "Chronological train/test split",
                    "Window counts by risk and horizon", "Risks with insufficient data",
                    "Evaluation tables", "Data warnings", "Limitations"):
        assert section in report
    with (out / "evaluation.csv").open(newline="", encoding="utf-8") as csv_file:
        import csv

        rows = list(csv.DictReader(csv_file))
    for horizon in ("60", "300", "600", "900"):
        row = next(item for item in rows if item["risk"] == "port_scan"
                   and item["horizon_s"] == horizon and item["rule_state"] == "without")
        assert int(row["train_pos"]) > 0
        assert int(row["test_pos"]) > 0
        assert int(row["train_negative"]) > 0
        assert int(row["test_negative"]) > 0
    assert "900" in report and "port_scan" in report
    print("SYNTHETIC port_scan: horizon_s rule_state train(+/-/abstain) "
          "test(+/-/abstain) f1 baseline_negative baseline_training_rate "
          "baseline_positive baseline_time_since_last_event baseline_persistence status")
    for row in rows:
        if row["risk"] != "port_scan":
            continue
        print(
            f"SYNTHETIC {row['horizon_s']} {row['rule_state']} "
            f"{row['train_pos']}/{row['train_negative']}/{row['train_abstained']} "
            f"{row['test_pos']}/{row['test_negative']}/{row['test_abstained']} "
            f"{row['f1'] if row['f1'] is not None else '-'} "
            f"{row['f1_always_negative'] if row['f1_always_negative'] is not None else '-'} "
            f"{row['f1_training_rate'] if row['f1_training_rate'] is not None else '-'} "
            f"{row['f1_always_positive'] if row['f1_always_positive'] is not None else '-'} "
            f"{row['f1_time_since_last_event'] if row['f1_time_since_last_event'] is not None else '-'} "
            f"{row['f1_persistence'] if row['f1_persistence'] is not None else '-'} "
            f"{row['verdict']}")
    for horizon in ("60", "300", "600", "900"):
        unavailable = [row for row in rows if row["horizon_s"] == int(horizon)
                       and row["status"] != "evaluated"]
        if unavailable:
            print(f"SYNTHETIC {horizon}s insufficient data: {unavailable[0]['risk']} - "
                  f"{unavailable[0]['reason']}")
    assert (out / "telemetry-copy.db").is_file()
    assert (out / "evaluation.csv").is_file()
    assert (out / "evaluation.md").is_file()
    with connect(database) as db:
        assert db.execute("SELECT COUNT(*) FROM network_events").fetchone()[0] == original_event_count
    with connect(out / "telemetry-copy.db") as db:
        assert db.execute("SELECT COUNT(*) FROM network_events").fetchone()[0] == original_event_count


def test_pipeline_reports_when_fewer_than_two_sessions_exist(tmp_path):
    database = tmp_path / "invented-one-session.db"
    initialize_database(database)
    metadata_dir = tmp_path / "one-session-metadata"
    ground_truth_dir = tmp_path / "one-session-ground-truth"
    metadata_dir.mkdir()
    ground_truth_dir.mkdir()
    (metadata_dir / "invented-single-run.json").write_text(json.dumps({
        "created_at": "2026-02-01T00:00:00Z",
        "duration_s": 600,
    }), encoding="utf-8")
    (ground_truth_dir / "invented-single-run.json").write_text(json.dumps({
        "scenario": "port-scan",
        "outcome": "success",
    }), encoding="utf-8")

    report_path = run_pipeline(
        database, metadata_dir, ground_truth_dir, "lab-host",
        tmp_path / "one-session-output", horizons=[60],
    )

    report = report_path.read_text(encoding="utf-8")
    assert "At least 2 sessions are required" in report
    assert "Window counts are unavailable" in report
