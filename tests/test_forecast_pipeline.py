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
from netsentry.forecast import Recording
from netsentry.storage import Observation, store_observations
from scripts.run_forecast_pipeline import _copy_database, _schedule_check, run_pipeline


def test_copy_database_preserves_literal_uri_characters(tmp_path: Path) -> None:
    """A hash or percent escape in a lab filename must not redirect SQLite to another file."""
    source = tmp_path / "round#1%20.db"
    destination = tmp_path / "copy.db"
    initialize_database(source)
    with connect(source) as db:
        store_observations(db, "lab-host", "if0", [
            Observation(1_000, "10.0.0.2", 4200, "10.0.0.1", 80, "TCP", 60, "outbound", 2)
        ])

    _copy_database(source, destination)

    with connect(destination, read_only=True) as db:
        assert db.execute("SELECT SUM(packet_count) FROM network_events").fetchone()[0] == 1
    assert not (tmp_path / "round").exists()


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


def test_pipeline_schedule_check_warns_only_for_nearly_periodic_sessions(tmp_path):
    base_ms = int(datetime(2026, 3, 1, tzinfo=timezone.utc).timestamp() * 1000)

    def run_fixture(name, gaps, horizon=60, observation_offset_ms=0):
        root = tmp_path / name
        database = root / "invented-schedule.db"
        initialize_database(database)
        metadata_dir = root / "metadata"
        ground_truth_dir = root / "ground-truth"
        metadata_dir.mkdir(parents=True)
        ground_truth_dir.mkdir()
        observations = []
        run_index = 0
        session_first_events = []
        session_last_events = []
        first_event = base_ms
        for _session_index in range(2):
            event_at = first_event
            session_first_events.append(event_at)
            for gap_s in gaps:
                run_id = f"invented-{name}-{run_index:02d}"
                (metadata_dir / f"{run_id}.json").write_text(json.dumps({
                    "created_at": datetime.fromtimestamp(
                        event_at / 1000, timezone.utc).isoformat(),
                    "duration_s": 900,
                }), encoding="utf-8")
                (ground_truth_dir / f"{run_id}.json").write_text(json.dumps({
                    "scenario": "port-scan",
                    "outcome": "success",
                }), encoding="utf-8")
                run_index += 1
                event_at += gap_s * 1000
            session_last_events.append(event_at - gaps[-1] * 1000)
            first_event = session_last_events[-1] + 2_700_000
        for start, end in zip(session_first_events, session_last_events):
            for step, timestamp in enumerate(range(
                    start - 900_000 + observation_offset_ms, end + 900_001, 30_000)):
                observations.append(Observation(
                    timestamp, "10.0.0.2", 4200 + step % 5,
                    "10.0.0.1", 80 + step % 2, "TCP", 60, "outbound", 2,
                ))
        with connect(database) as db:
            store_observations(db, "lab-host", "if0", observations)
        return run_pipeline(
            database, metadata_dir, ground_truth_dir, "lab-host",
            root / "output", horizons=[horizon],
        ).read_text(encoding="utf-8")

    periodic_report = run_fixture("periodic", [720, 720, 720, 720])
    jittered_report = run_fixture("jittered", [300, 600, 1_200, 1_200])
    dense_periodic_report = run_fixture(
        "dense-periodic", [60] * 12, horizon=900, observation_offset_ms=15_000)

    warning = ("WARNING: events are nearly periodic; forecast results can reflect "
               "the schedule, not a pre-attack signal")
    assert "Schedule check" in periodic_report
    assert warning in periodic_report
    assert warning not in jittered_report
    assert "| lab-host | 1 | 4 | 720.000 | 720.000 | 720.000 | 0.000 |" in periodic_report
    assert "| lab-host | 1 | 4 | 300.000 | 600.000 | 1200.000 |" in jittered_report
    assert "Negative windows by horizon" in periodic_report
    assert "| lab-host | port_scan | 60 |" in periodic_report
    assert ("Not evaluable: zero negative windows because the horizon exceeds the median "
            "event spacing.") in dense_periodic_report


def test_schedule_warning_is_after_a_valid_table_and_printed_once():
    recordings = [
        Recording("host-a", 0, 10_000, {"port_scan": (1_000, 2_000, 3_000)}),
        Recording("host-b", 20_000, 30_000, {"port_scan": (21_000, 22_000, 23_000)}),
    ]

    report = _schedule_check(recordings)

    warning = "WARNING: events are nearly periodic; forecast results can reflect "
    table, warning_text = report.split("\n\n", 1)
    table_lines = table.splitlines()
    column_count = len(table_lines[0].split("|")) - 2
    assert len(table_lines) == 4
    assert all(line.startswith("|") and line.endswith("|") for line in table_lines)
    assert all(len(line.split("|")) - 2 == column_count for line in table_lines)
    assert warning in warning_text
    assert report.count("WARNING: events are nearly periodic") == 1
