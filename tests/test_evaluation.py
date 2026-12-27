"""Chronological offline forecast evaluation checks."""

import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netsentry.database import connect, initialize_database
from netsentry.storage import Observation, store_observations
from netsentry.correlate import correlate_events
from netsentry.features import build_feature_vectors
from netsentry.forecast import (MIN_EXAMPLES, POLICIES, Anchor, Recording, _anchors,
                                _distribution, chronological_recording_split, load_recordings)
from training.evaluate_models import evaluate_models
from training.evaluate_models import _brier_score


def test_chronological_split_accepts_disjoint_and_rejects_overlap():
    first = Recording("a", 0, 100, {})
    second = Recording("a", 1_000_000, 1_000_100, {})
    train, test, cutoff, start = chronological_recording_split([second, first])
    assert train == [first] and test == [second]
    assert cutoff == 100 and start == 1_000_000
    with pytest.raises(ValueError, match="overlap"):
        chronological_recording_split([
            Recording("a", 0, 250, {}),
            Recording("a", 200, 400, {}),
        ])


@pytest.mark.parametrize("second_start", [90, 100])
def test_interleaved_hosts_cannot_hide_overlapping_coverage(second_start: int) -> None:
    """Event times at both ends of an annotated recording belong to that recording."""
    recordings = [
        Recording("a", 0, 100, {}),
        Recording("b", 10, 80, {}),
        Recording("a", second_start, 200, {}),
        Recording("a", 1_000_000, 1_000_100, {}),
        Recording("b", 1_000_010, 1_000_080, {}),
        Recording("a", 1_000_200, 1_000_300, {}),
    ]
    with pytest.raises(ValueError, match="Recording intervals overlap"):
        chronological_recording_split(recordings)
    recordings[2] = Recording("a", 101, 200, {})
    train, test, cutoff, start = chronological_recording_split(recordings)
    assert train == recordings[:3] and test == recordings[3:]
    assert cutoff == 200 and start == 1_000_000


def train_and_evaluate(tmp_path, separable):
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.feature_extraction import DictVectorizer

    rng = random.Random(42)
    train = []
    test = []
    for index in range(40):
        signal = index % 2
        label = signal if separable else rng.randint(0, 1)
        train.append(({"signal": signal}, label))
    for index in range(40):
        signal = index % 2
        label = signal if separable else rng.randint(0, 1)
        test.append(({"signal": signal}, label))

    encoder = DictVectorizer()
    X = encoder.fit_transform([features for features, _ in train])
    model = RandomForestClassifier(n_estimators=96, min_samples_leaf=2,
                                   random_state=42, n_jobs=1)
    model.fit(X, [label for _, label in train])
    model_dir = tmp_path / "models"
    model_dir.mkdir(parents=True)
    from netsentry import integrity
    integrity.save_model((encoder, model), model_dir / "risk_port_scan.joblib")

    dataset = {"port_scan": {"train": train, "test": test}}
    return evaluate_models(dataset, model_dir)["port_scan"], test


def test_separable_evaluation_and_control(tmp_path):
    separable, _ = train_and_evaluate(tmp_path / "separable", True)
    assert separable["status"] == "evaluated"
    assert separable["precision"] >= 0.8
    assert separable["recall"] >= 0.8
    separable_baseline_f1 = max(
        separable["baseline_always_negative"]["f1"],
        separable["baseline_training_positive_rate"]["f1"],
        separable["baseline_always_positive"]["f1"],
        separable["baseline_time_since_last_event"]["f1"],
    )
    assert separable["f1"] >= separable_baseline_f1 + 0.20
    assert separable["beats_all_baselines"]

    control_dir = tmp_path / "control"
    control_dir.mkdir()
    control, test = train_and_evaluate(control_dir, False)
    assert control["status"] == "evaluated"
    test_positive_rate = sum(label for _, label in test) / len(test)
    assert 0.2 <= test_positive_rate <= 0.8
    assert control["precision"] <= test_positive_rate + 0.15
    control_baseline_f1 = max(
        control["baseline_always_negative"]["f1"],
        control["baseline_training_positive_rate"]["f1"],
        control["baseline_always_positive"]["f1"],
        control["baseline_time_since_last_event"]["f1"],
    )
    assert control_baseline_f1 > 0
    assert control["f1"] <= control_baseline_f1 + 0.10


def test_evaluation_insufficient_data(tmp_path):
    dataset = {"port_scan": {"train": [({"signal": 0}, 0)] * 10
                             + [({"signal": 1}, 1)] * 5,
                             "test": [({"signal": 1}, 1)]}}
    report = evaluate_models(dataset, tmp_path)
    assert report["port_scan"]["status"] == "insufficient data"


def test_brier_score_matches_hand_computed_example():
    assert _brier_score([1, 0], [.8, .4]) == pytest.approx(.1)


def test_evaluation_missing_test_class_is_insufficient(tmp_path):
    dataset = {"port_scan": {
        "train": [({"signal": index % 2}, index % 2) for index in range(40)],
        "test": [({"signal": 1}, 1)] * 10,
    }}
    report = evaluate_models(dataset, tmp_path)
    assert report["port_scan"]["status"] == "insufficient data"


def test_brute_force_head_abstains_without_events_or_enough_positive_examples():
    assert POLICIES["brute_force"].probability == .70
    assert (POLICIES["brute_force"].minimum, POLICIES["brute_force"].impact,
            POLICIES["brute_force"].families) == (3, 75, 5)

    anchor = Anchor(100, 100, 0, 0, "event", {"signal": 1})
    no_events = {"brute_force": {
        "train": [({"signal": 0}, 0)] * 20,
        "test": [({"signal": 0}, 0)] * 4,
    }}
    assert evaluate_models(no_events)["brute_force"]["status"] == "insufficient data"

    examples = [
        (Anchor(index, index, 0, 0, "event", {"signal": index % 2}),
         int(index < MIN_EXAMPLES - 1))
        for index in range(MIN_EXAMPLES * 2)
    ]
    assert sum(label for _, label in examples) == MIN_EXAMPLES - 1
    assert _distribution(examples, anchor, "risk_brute_force") == {}


def test_run_evaluation_end_to_end_on_synthetic_database(tmp_path):
    db = tmp_path / "evaluation.db"
    initialize_database(db)
    with connect(db) as connection:
        store_observations(connection, "a", "if0", [
            Observation(100_000 + index * 20_000, "10.0.0.2", 4200,
                        "10.0.0.1", 1000 + index % 20, "TCP", 60,
                        "outbound", 2)
            for index in range(80)
        ])
    correlate_events(db, 5)
    build_feature_vectors(db)
    labels = tmp_path / "labels.json"
    labels.write_text(json.dumps({"recordings": [
        {"host_id": "a", "start_ms": 0, "end_ms": 800_000,
         "observed_risks": ["port_scan"], "events": [{"at_ms": 500_000, "risk": "port_scan"}]},
        {"host_id": "a", "start_ms": 1_600_000, "end_ms": 2_300_000,
         "observed_risks": ["port_scan"], "events": [{"at_ms": 1_900_000, "risk": "port_scan"}]},
    ]}), encoding="utf-8")
    out = tmp_path / "out"
    completed = subprocess.run(
        [sys.executable, "run_evaluation.py", "--db", str(db),
         "--labels", str(labels), "--out", str(out)],
        check=False, capture_output=True, text=True,
        cwd=str(Path(__file__).resolve().parents[1]),
    )
    assert completed.returncode == 0, completed.stderr
    assert "| Risk | Status |" in completed.stdout
    assert (out / "results.json").is_file()
    assert (out / "evaluation.md").is_file()
    result_reports = json.loads((out / "results.json").read_text(encoding="utf-8"))
    assert set(result_reports) == {
        "port_scan", "c2_beaconing", "dns_tunneling", "data_exfiltration",
        "lateral_movement", "credential_stuffing", "privilege_escalation", "brute_force",
    }
    assert "Elapsed-at-least F1" in (out / "evaluation.md").read_text(encoding="utf-8")


def make_real_pipeline_evaluation_db(tmp_path, control=False):
    db = tmp_path / ("control.db" if control else "separable.db")
    initialize_database(db)
    timing_rng = random.Random(271828)
    starts = [100_000]
    for _ in range(23):
        starts.append(starts[-1] + timing_rng.randint(3_200_000, 15_000_000))
    rng = random.Random(314159)
    labels_by_recording = [index % 2 for index in range(len(starts))]
    if control:
        rng.shuffle(labels_by_recording)
    if control:
        assert 3 <= sum(labels_by_recording[:12]) <= 9
        assert 3 <= sum(labels_by_recording[12:]) <= 9
    items = []
    recordings = []
    for index, start in enumerate(starts):
        event = start + 1_000_000
        # Negative precursor: low, stable destination-port diversity.
        for step in range(30):
            stamp = start + step * 20_000
            items.append(Observation(stamp, "10.0.0.2", 4200 + step,
                                     "10.0.0.1", 80 + step % 2, "TCP",
                                     60, "outbound", 2))
        # Learnable precursor: rising SYN-only destination-port diversity.
        positive = True if control else index % 2 == 1
        for minute in range(10):
            for step in range(30):
                stamp = event - 600_000 + minute * 60_000 + step * 1_000
                ports = 10_000 + minute * 100 + step if positive else 80 + step % 2
                items.append(Observation(stamp, "10.0.0.2", 4200 + step,
                                         "10.0.0.1", ports, "TCP", 60,
                                         "outbound", 2))
        recordings.append({
            "host_id": "a",
            "start_ms": start,
            "end_ms": start + 2_500_000,
            "observed_risks": ["port_scan"],
            "events": ([{"at_ms": event, "risk": "port_scan"}]
                       if labels_by_recording[index] == 1 else []),
        })
    with connect(db) as connection:
        store_observations(connection, "a", "if0", items)
    correlate_events(db, 5)
    build_feature_vectors(db)
    labels = tmp_path / ("control-recordings.json" if control else "separable-recordings.json")
    labels.write_text(json.dumps({"recordings": recordings}), encoding="utf-8")
    return db, labels


@pytest.mark.parametrize("control", [False, True])
def test_real_pipeline_separable_and_control(tmp_path, control):
    from training.build_dataset import build_dataset
    from training.train_models import train_models

    db, labels = make_real_pipeline_evaluation_db(tmp_path, control)
    dataset = build_dataset(db, labels)
    port = dataset["port_scan"]
    train_recordings, test_recordings, cutoff, test_start = chronological_recording_split(
        load_recordings(labels))
    assert len(port["train"]) >= 16
    assert len(set(y for _, y in port["train"])) == 2
    assert len(set(y for _, y in port["test"])) == 2
    assert len(port["train_timestamps"]) == len(port["train"])
    assert len(port["test_timestamps"]) == len(port["test"])
    assert max(port["train_timestamps"]) + 600_000 <= cutoff
    assert min(port["test_timestamps"]) >= test_start > cutoff
    with connect(db) as connection:
        anchors = _anchors(connection, 20)["a"]
    test_anchors = [row.at for row in anchors if row.at >= test_start]
    assert test_anchors
    assert all(at >= cutoff for at in test_anchors)
    for train_rec in train_recordings:
        assert train_rec.end + 600_000 <= test_start

    model_dir = tmp_path / ("control-models" if control else "separable-models")
    train_models(db, labels, model_dir)
    report = evaluate_models(dataset, model_dir, host="a")["port_scan"]
    if not control:
        assert report["status"] == "evaluated"
        assert report["precision"] >= 0.8
        assert report["recall"] >= 0.8
        better = max(report["baseline_always_negative"]["f1"],
                     report["baseline_training_positive_rate"]["f1"],
                     report["baseline_always_positive"]["f1"],
                     report["baseline_time_since_last_event"]["f1"])
        assert report["f1"] >= better + 0.20
        assert report["beats_all_baselines"]
    else:
        assert report["status"] == "evaluated"
        test_positive_rate = sum(y for _, y in port["test"]) / len(port["test"])
        assert 0.2 <= test_positive_rate <= 0.8
        assert report["precision"] <= test_positive_rate + 0.15
        better = max(report["baseline_always_negative"]["f1"],
                     report["baseline_training_positive_rate"]["f1"],
                     report["baseline_always_positive"]["f1"],
                     report["baseline_time_since_last_event"]["f1"])
        assert better > 0
        assert report["f1"] <= better + 0.10
