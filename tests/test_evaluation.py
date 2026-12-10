"""Real-pipeline chronological evaluation proof."""

import json
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry.database import connect, initialize_database
from netsentry.storage import Observation, store_observations
from netsentry.correlate import correlate_events
from netsentry.features import build_feature_vectors
from netsentry.forecast import chronological_recording_split
from training.build_dataset import build_dataset
from training.train_models import train_models
from training.evaluate_models import evaluate_models


def make_evaluation_db(tmp_path, shuffle_control=False):
    db = tmp_path / "evaluation.db"
    initialize_database(db)
    starts = (1_000_000, 3_000_000, 5_500_000, 8_000_000)
    offsets = [1_000_000, 1_100_000, 1_200_000, 1_300_000]
    events = [start + offset for start, offset in zip(starts, offsets)]
    if shuffle_control:
        rng = random.Random(1729)
        shuffled_offsets = offsets[:]
        rng.shuffle(shuffled_offsets)
        events = [start + offset for start, offset in zip(starts, shuffled_offsets)]

    recordings = []
    for index, start in enumerate(starts):
        event = events[index]
        items = []
        # Negative precursor: one or two stable ports.
        for step in range(30):
            stamp = start + step * 10_000
            port = 80 if step % 2 == 0 else 81
            items.append(Observation(stamp, "10.0.0.2", 4300 + step, "10.0.0.1",
                                     port, "TCP", 60, "outbound", 2))
        # Positive precursor: rapidly rising distinct destination ports.
        for step in range(30):
            stamp = event - 300_000 + step * 10_000
            items.append(Observation(stamp, "10.0.0.2", 4200, "10.0.0.1",
                                     1000 + step, "TCP", 60, "outbound", 2))
        with connect(db) as connection:
            store_observations(connection, "a", "if0", items)
        recordings.append({
            "host_id": "a",
            "start_ms": start,
            "end_ms": start + 1_700_000,
            "observed_risks": ["port_scan"],
            "events": [{"at_ms": event, "risk": "port_scan"}],
        })

    labels = tmp_path / ("control.json" if shuffle_control else "separable.json")
    labels.write_text(json.dumps({"recordings": recordings}), encoding="utf-8")
    correlate_events(db, 5)
    build_feature_vectors(db)
    return db, labels


@pytest.mark.parametrize("shuffle_control", [False, True])
def test_real_pipeline_evaluation_separable_and_control(tmp_path, shuffle_control):
    db, labels = make_evaluation_db(tmp_path, shuffle_control)
    dataset = build_dataset(db, labels)

    chronology = dataset["_chronology"]
    assert chronology["test_anchor_times"]
    assert all(at >= chronology["train_cutoff"] for at in chronology["test_anchor_times"])

    train_recordings = chronological_recording_split(__import__("netsentry.forecast", fromlist=["load_recordings"])
                                                       .load_recordings(labels))[0]
    test_recordings = chronological_recording_split(__import__("netsentry.forecast", fromlist=["load_recordings"])
                                                     .load_recordings(labels))[1]
    for train_rec in train_recordings:
        assert train_rec.end + 600_000 <= min(rec.start for rec in test_recordings)

    model_dir = tmp_path / ("control-models" if shuffle_control else "separable-models")
    train_models(db, labels, model_dir)
    reports = evaluate_models(dataset, model_dir)
    report = reports["port_scan"]

    if not shuffle_control:
        assert report["status"] == "evaluated"
        assert len(set(y for _, y in dataset["port_scan"]["train"])) == 2
        assert len(set(y for _, y in dataset["port_scan"]["test"])) == 2
        assert report["f1"] >= 0.75
        assert report["f1"] > report["baseline_always_negative"]["f1"]
        assert report["f1"] > report["baseline_training_positive_rate"]["f1"]
    else:
        better_baseline = max(
            report.get("baseline_always_negative", {}).get("f1", 0),
            report.get("baseline_training_positive_rate", {}).get("f1", 0),
        )
        if report["status"] == "evaluated":
            assert report["f1"] - better_baseline <= 0.05
        else:
            assert report["status"] == "insufficient data"


def test_chronological_dataset_assertions_and_missing_class(tmp_path):
    db, labels = make_evaluation_db(tmp_path, True)
    dataset = build_dataset(db, labels)
    chronology = dataset["_chronology"]
    assert all(at >= chronology["train_cutoff"] for at in chronology["test_anchor_times"])
    assert chronology["test_start"] > chronology["train_cutoff"]
