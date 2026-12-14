"""Build chronological per-risk datasets from feature anchors and recordings."""

import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from netsentry.database import connect
from netsentry.forecast import (POLICIES, _anchors,
                                chronological_recording_split, labelled_training_examples,
                                load_recordings)
from training.rule_state import rule_alert_times, rule_state_features


def build_dataset(database_path: str | Path, labels_path: str | Path,
                  sequence_length: int = 20, horizon_seconds: int = 600,
                  host_id: str | None = None,
                  with_rule_state: bool = False) -> dict[str, dict[str, list]]:
    """Build timestamped, chronological per-risk examples for an explicit label horizon."""
    if type(horizon_seconds) is not int or horizon_seconds <= 0:
        raise ValueError("horizon_seconds must be a positive integer")
    horizon_ms = horizon_seconds * 1000
    recordings = load_recordings(Path(labels_path))
    if host_id is not None:
        recordings = [recording for recording in recordings if recording.host == host_id]
        if not recordings:
            raise ValueError(f"No recordings found for host {host_id!r}")
    train_recordings, test_recordings, train_cutoff, test_start = chronological_recording_split(
        recordings, horizon_ms)
    with connect(database_path) as db:
        hosts = _anchors(db, sequence_length)

    alert_times = ({host: rule_alert_times(database_path, host)
                    for host in sorted({recording.host for recording in recordings})}
                   if with_rule_state else {})
    dataset = {risk: {
        "train": [], "test": [], "train_timestamps": [], "test_timestamps": [],
        "event_times": sorted(
            event_at
            for recording in recordings
            for event_at in recording.times.get(risk, ())
        ),
        "train_window_counts": {"positive": 0, "negative": 0, "abstained": 0},
        "test_window_counts": {"positive": 0, "negative": 0, "abstained": 0},
    } for risk in POLICIES}
    for host, rows in hosts.items():
        if host_id is not None and host != host_id:
            continue
        host_train = [rec for rec in train_recordings if rec.host == host]
        host_test = [rec for rec in test_recordings if rec.host == host]
        train_rows = ([row for row in rows
                       if row.at <= train_cutoff
                       and row.at >= min(rec.start for rec in host_train)
                       and row.at + horizon_ms <= train_cutoff]
                      if host_train else [])
        test_rows = [row for row in rows
                     if row.at >= test_start
                     and any(row.at >= rec.start and row.at + horizon_ms <= rec.end
                             for rec in host_test)]
        for risk in POLICIES:
            examples = labelled_training_examples(
                train_rows, train_recordings, risk, host, horizon_ms)
            train_counts = dataset[risk]["train_window_counts"]
            train_counts["positive"] += sum(label for _, label in examples)
            train_counts["negative"] += len(examples) - sum(label for _, label in examples)
            train_counts["abstained"] += len(train_rows) - len(examples)
            dataset[risk]["train"].extend((
                rule_state_features(row.inputs, row.at, alert_times[host], horizon_ms)
                if with_rule_state else row.inputs,
                label,
            ) for row, label in examples)
            dataset[risk]["train_timestamps"].extend(row.at for row, _ in examples)
            examples = labelled_training_examples(
                test_rows, test_recordings, risk, host, horizon_ms)
            test_counts = dataset[risk]["test_window_counts"]
            test_counts["positive"] += sum(label for _, label in examples)
            test_counts["negative"] += len(examples) - sum(label for _, label in examples)
            test_counts["abstained"] += len(test_rows) - len(examples)
            dataset[risk]["test"].extend((
                rule_state_features(row.inputs, row.at, alert_times[host], horizon_ms)
                if with_rule_state else row.inputs,
                label,
            ) for row, label in examples)
            dataset[risk]["test_timestamps"].extend(row.at for row, _ in examples)
    return dataset
