"""Build chronological per-risk datasets through the live forecasting anchors."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from netsentry.database import connect
from netsentry.forecast import (HORIZON_MS, POLICIES, _anchors,
                                chronological_recording_split,
                                labelled_training_examples, load_recordings)


def build_dataset(database_path: str | Path, labels_path: str | Path,
                  sequence_length: int = 20) -> dict[str, dict[str, list[tuple[dict, int]]]]:
    """Return train/test X/y pairs using forecast.py anchor and label code."""
    recordings = load_recordings(Path(labels_path))
    train_recordings, test_recordings, train_cutoff, test_start = chronological_recording_split(recordings)
    with connect(database_path) as db:
        hosts = _anchors(db, sequence_length)

    dataset = {risk: {"train": [], "test": []} for risk in POLICIES}
    chronology = {"train_cutoff": train_cutoff, "test_start": test_start,
                  "train_anchor_times": [], "test_anchor_times": []}
    for host, rows in hosts.items():
        host_train = [rec for rec in train_recordings if rec.host == host]
        host_test = [rec for rec in test_recordings if rec.host == host]
        train_rows = [
            row for row in rows
            if row.at >= min((rec.start for rec in host_train), default=test_start)
            and row.at <= train_cutoff
            and row.at + HORIZON_MS <= train_cutoff
        ] if host_train else []
        test_rows = [
            row for row in rows
            if row.at >= test_start
            and any(row.at >= rec.start and row.at + HORIZON_MS <= rec.end
                    for rec in host_test)
        ] if host_test else []
        chronology["train_anchor_times"].extend(row.at for row in train_rows)
        chronology["test_anchor_times"].extend(row.at for row in test_rows)
        for risk in POLICIES:
            train_examples = labelled_training_examples(train_rows, train_recordings, risk, host)
            test_examples = labelled_training_examples(test_rows, test_recordings, risk, host)
            dataset[risk]["train"].extend((row.inputs, label) for row, label in train_examples)
            dataset[risk]["test"].extend((row.inputs, label) for row, label in test_examples)

    dataset["_chronology"] = chronology
    return dataset
