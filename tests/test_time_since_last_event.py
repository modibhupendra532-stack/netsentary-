"""Causal periodicity-baseline checks on deterministic invented schedules."""

import random
import sys
from bisect import bisect_right
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer
from sklearn.metrics import f1_score

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from training.evaluate_models import evaluate_models
from training.time_since_last_event import (elapsed_since_last_event,
                                            elapsed_at_least_predictions,
                                            fit_age_threshold,
                                            fit_age_interval,
                                            interval_predictions)


def _labels_before_horizon(timestamps, event_times, horizon_ms):
    ordered_events = sorted(event_times)
    labels = []
    for timestamp in timestamps:
        index = bisect_right(ordered_events, timestamp)
        labels.append(int(index < len(ordered_events)
                          and ordered_events[index] <= timestamp + horizon_ms))
    return labels


def _periodic_dataset():
    event_times = list(range(10_000, 110_000, 10_000))
    train_timestamps = [cycle * 10_000 + offset
                        for cycle in range(5) for offset in range(1_000, 10_000, 1_000)]
    test_timestamps = [cycle * 10_000 + offset
                       for cycle in range(5, 9) for offset in range(1_000, 10_000, 1_000)]
    train_labels = _labels_before_horizon(train_timestamps, event_times, 2_000)
    test_labels = _labels_before_horizon(test_timestamps, event_times, 2_000)

    def rows(timestamps, labels):
        ages = elapsed_since_last_event(timestamps, event_times)
        return [({"age_ms": age if age is not None else -1}, label)
                for age, label in zip(ages, labels)]

    return {
        "port_scan": {
            "train": rows(train_timestamps, train_labels),
            "test": rows(test_timestamps, test_labels),
            "train_timestamps": train_timestamps,
            "test_timestamps": test_timestamps,
            "event_times": event_times,
        }
    }


def test_events_at_timestamp_are_not_used_as_previous_event():
    assert elapsed_since_last_event([100, 101], [100]) == [None, 1]


def test_periodicity_baseline_matches_schedule_and_blocks_false_win(tmp_path):
    dataset = _periodic_dataset()
    split = dataset["port_scan"]
    encoder = DictVectorizer()
    X_train = encoder.fit_transform([features for features, _ in split["train"]])
    model = RandomForestClassifier(n_estimators=96, min_samples_leaf=2,
                                   random_state=42, n_jobs=1)
    model.fit(X_train, [label for _, label in split["train"]])
    model_dir = tmp_path / "periodic-model"
    model_dir.mkdir()
    from netsentry import integrity
    integrity.save_model((encoder, model), model_dir / "risk_port_scan.joblib")

    report = evaluate_models(dataset, model_dir)["port_scan"]

    assert report["status"] == "evaluated"
    assert report["baseline_time_since_last_event"]["f1"] >= 0.95
    assert (report["baseline_elapsed_at_least"]["f1"]
            > report["baseline_always_positive"]["f1"])
    assert report["f1"] <= report["baseline_time_since_last_event"]["f1"]
    assert not report["beats_all_baselines"]

    changed_test_labels = [
        (features, 1 - label) for features, label in split["test"]
    ]
    changed_dataset = {"port_scan": {**split, "test": changed_test_labels}}
    changed_report = evaluate_models(changed_dataset, model_dir)["port_scan"]
    assert (changed_report["baseline_elapsed_at_least"]["threshold_ms"]
            == report["baseline_elapsed_at_least"]["threshold_ms"])


def test_elapsed_at_least_uses_training_f1_and_breaks_ties_toward_smaller_threshold():
    elapsed = [10, 20, 20, 30]
    labels = [1, 0, 0, 1]
    threshold = fit_age_threshold(elapsed, labels)

    assert threshold == 10
    assert elapsed_at_least_predictions([None, 9, 10, 40], threshold) == [0, 0, 1, 1]


def test_random_gap_schedule_periodicity_baseline_is_near_chance():
    schedule_rng = random.Random(42017)
    label_rng = random.Random(9031)
    event_times = []
    event_at = 5_000
    while event_at < 1_100_000:
        event_at += schedule_rng.randint(3_000, 17_000)
        event_times.append(event_at)
    timestamps = list(range(1_000, 1_001_000, 1_000))
    labels = [label_rng.randint(0, 1) for _ in timestamps]
    train_elapsed = elapsed_since_last_event(timestamps[:500], event_times)
    test_elapsed = elapsed_since_last_event(timestamps[500:], event_times)
    interval = fit_age_interval(train_elapsed, labels[:500])
    predictions = interval_predictions(test_elapsed, interval)
    baseline_f1 = f1_score(labels[500:], predictions, zero_division=0)
    positive_rate = sum(labels[500:]) / len(labels[500:])
    chance_f1 = 2 * positive_rate / (1 + positive_rate)

    assert abs(baseline_f1 - chance_f1) <= 0.15
