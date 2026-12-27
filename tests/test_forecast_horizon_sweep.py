"""Offline horizon sweep tests use only deterministic synthetic telemetry."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netsentry.correlate import correlate_events
from netsentry.database import connect, initialize_database
from netsentry.features import build_feature_vectors
from netsentry.forecast import Recording
from netsentry.storage import Observation, store_observations
from training.run_evaluation import evaluate_horizons
from training.rule_state import persistence_predictions, rule_state_features
from training.train_models import train_models


def _horizon_database(tmp_path):
    database = tmp_path / "horizons.db"
    initialize_database(database)
    starts = [100_000 + index * 20_000_000 for index in range(24)]
    recordings = []
    observations = []
    for recording_index, start in enumerate(starts):
        event_at = start + 1_000_000
        positive = recording_index % 2 == 1
        for step in range(80):
            observations.append(Observation(
                start + step * 20_000, "10.0.0.2", 4200 + step,
                "10.0.0.1", 10_000 + step if positive else 80 + step % 2,
                "TCP", 60, "outbound", 2,
            ))
        recordings.append({
            "host_id": "lab-host",
            "start_ms": start,
            "end_ms": start + 2_000_000,
            "observed_risks": ["port_scan"],
            "events": ([{"at_ms": event_at, "risk": "port_scan"}] if positive else []),
        })
    with connect(database) as db:
        store_observations(db, "lab-host", "if0", observations)
    correlate_events(database, 5)
    build_feature_vectors(database)
    labels = tmp_path / "invented-recordings.json"
    labels.write_text(json.dumps({"recordings": recordings}), encoding="utf-8")
    return database, labels


def test_recording_target_accepts_explicit_horizon():
    recording = Recording("lab-host", 0, 1_000, {"port_scan": (500,)})
    assert recording.target("port_scan", 100, 300) == 0
    assert recording.target("port_scan", 250, 300) == 1
    assert recording.target("port_scan", 800, 300) is None


def test_horizon_sweep_writes_rows_and_horizon_specific_models(tmp_path, capsys):
    database, labels = _horizon_database(tmp_path)
    out = tmp_path / "evaluation"
    horizons = [60, 300, 600, 900]

    rows = evaluate_horizons(database, labels, out, horizons)
    printed = capsys.readouterr().out

    assert {row["horizon_s"] for row in rows} == set(horizons)
    assert all(f"| {horizon} |" in printed for horizon in horizons)
    assert "f1_persistence" in printed
    evaluated = [row for row in rows if row["status"] == "evaluated"]
    assert evaluated
    assert all(0 <= row["brier_model"] <= 1 for row in evaluated)
    assert all(0 <= row["brier_always_negative"] <= 1 for row in evaluated)
    assert all(0 <= row["brier_training_rate"] <= 1 for row in evaluated)
    assert all(0 <= row["brier_persistence"] <= 1 for row in evaluated)
    assert "Brier scores" in (out / "evaluation.md").read_text(encoding="utf-8")
    for horizon in horizons:
        assert (out / "models" / f"risk_lab-host_port_scan_h{horizon}.joblib").is_file()
        assert (out / "models" / f"risk_lab-host_port_scan_h{horizon}.json").is_file()
    assert (out / "evaluation.csv").is_file()
    assert (out / "evaluation.md").is_file()
    assert (out / "results.json").is_file()


def test_rule_state_and_persistence_ignore_alerts_at_or_after_prediction_time():
    alerts = {"port_scan": [2_000, 3_000]}

    at_alert = rule_state_features({}, 2_000, alerts, 1_000)
    after_alert = rule_state_features({}, 2_001, alerts, 1_000)

    assert at_alert["rule_alert_count_port_scan_previous_1_windows"] == 0
    assert at_alert["rule_alert_age_missing_port_scan"] == 1
    assert after_alert["rule_alert_age_ms_port_scan"] == 1
    assert rule_state_features({}, 8001, alerts, 1000)["rule_alert_age_missing_port_scan"] == 1
    assert at_alert["rule_alert_count_port_scan_previous_3_windows"] == 0
    assert persistence_predictions([2_000], alerts["port_scan"], 1_000) == [0]
    assert after_alert["rule_alert_count_port_scan_previous_1_windows"] == 1
    assert persistence_predictions([2_001], alerts["port_scan"], 1_000) == [1]


def test_rule_state_option_reports_both_ablation_rows(tmp_path, capsys):
    database, labels = _horizon_database(tmp_path)
    out = tmp_path / "rule-state-evaluation"

    rows = evaluate_horizons(database, labels, out, [60], with_rule_state=True)
    printed = capsys.readouterr().out

    assert {row["rule_state"] for row in rows} == {"with", "without"}
    assert "| with |" in printed
    assert "| without |" in printed
    assert (out / "models" / "risk_lab-host_port_scan_h60_rs.joblib").is_file()


def test_training_removes_stale_horizon_models_when_data_is_insufficient(tmp_path, monkeypatch):
    import training.train_models as train_module

    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"recordings": [{"host_id": "lab-host"}]}),
                      encoding="utf-8")
    model_dir = tmp_path / "models"
    model_dir.mkdir()
    stale_model = model_dir / "risk_lab-host_port_scan_h60.joblib"
    stale_metadata = model_dir / "risk_lab-host_port_scan_h60.json"
    stale_model.write_bytes(b"old model")
    stale_metadata.write_text("{}", encoding="utf-8")
    empty_dataset = {
        "port_scan": {"train": [], "test": []},
    }
    monkeypatch.setattr(train_module, "build_dataset", lambda *args, **kwargs: empty_dataset)

    report = train_models("unused.db", labels, model_dir,
                          horizon_seconds=60, host_id="lab-host")

    assert report["port_scan"] == "insufficient data"
    assert not stale_model.exists()
    assert not stale_metadata.exists()
