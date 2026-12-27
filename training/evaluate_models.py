"""Evaluate chronological forecast test sets and saved or supplied models."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import integrity
from sklearn.metrics import (brier_score_loss, confusion_matrix, f1_score,
                             precision_score, recall_score)

from netsentry.forecast import MIN_EXAMPLES
from training.time_since_last_event import (elapsed_since_last_event,
                                            elapsed_at_least_predictions,
                                            fit_age_threshold,
                                            fit_age_interval,
                                            interval_predictions)


def _brier_score(labels: list[int], probabilities: list[float]) -> float:
    """Return mean squared probability error for binary outcomes."""
    if len(labels) != len(probabilities):
        raise ValueError("labels and probabilities must have matching lengths")
    if not labels:
        raise ValueError("Brier score requires at least one label")
    return float(brier_score_loss(labels, probabilities, pos_label=1))


def evaluate_models(dataset, model_dir=None, host: str | None = None,
                    horizon_seconds: int | None = None,
                    with_rule_state: bool = False,
                    include_predictions: bool = False) -> dict:
    """Report per-risk model and baseline metrics or insufficient-data status."""
    results = {}
    model_dir = Path(model_dir) if model_dir is not None else None
    for risk, split in dataset.items():
        train = split["train"]
        test = split["test"]
        y_train = [label for _, label in train]
        y_test = [label for _, label in test]
        if risk == "brute_force" and sum(label == 1 for label in y_train) < MIN_EXAMPLES:
            results[risk] = {"status": "insufficient data", "support": len(test)}
            continue
        if len(train) < 16 or len(set(y_train)) < 2:
            results[risk] = {"status": "insufficient data",
                             "support": len(test)}
            continue
        if not test:
            results[risk] = {"status": "insufficient data",
                             "support": 0}
            continue
        if len(set(y_test)) < 2:
            results[risk] = {"status": "insufficient data",
                             "support": len(test)}
            continue

        model = None
        feature_importances = None
        horizon_suffix = f"_h{horizon_seconds}" if horizon_seconds is not None else ""
        rule_state_suffix = "_rs" if with_rule_state else ""
        if model_dir is not None:
            candidates = []
            if host is not None:
                safe_host = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in host)[:80]
                candidates.append(model_dir / f"risk_{safe_host}_{risk}{horizon_suffix}{rule_state_suffix}.joblib")
            if host is None or horizon_seconds is None:
                candidates.append(model_dir / f"risk_{risk}{horizon_suffix}{rule_state_suffix}.joblib")
            path = next((candidate for candidate in candidates if candidate.exists()), candidates[-1])
            if path.exists():
                try:
                    metadata_path = path.with_suffix(".json")
                    if horizon_seconds is not None and not metadata_path.exists():
                        model = None
                    elif host is not None and metadata_path.exists():
                        import json
                        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
                        if (metadata.get("host") != host
                                or (horizon_seconds is not None
                                    and metadata.get("horizon_seconds") != horizon_seconds)
                                or metadata.get("with_rule_state", False) != with_rule_state):
                            model = None
                        else:
                            encoder, model = integrity.load_model(path)
                    else:
                        encoder, model = integrity.load_model(path)
                except Exception:
                    model = None
        if model is None:
            results[risk] = {"status": "insufficient data",
                             "support": len(test)}
            continue

        X_test = [features for features, _ in test]
        X_train = [features for features, _ in train]
        X_test_encoded = encoder.transform(X_test)
        y_pred = model.predict(X_test_encoded)
        y_pred = [int(value) for value in y_pred]
        class_labels = list(model.classes_)
        positive_index = class_labels.index(1)
        test_probabilities = [
            float(row[positive_index]) for row in model.predict_proba(X_test_encoded)
        ]
        cm = confusion_matrix(y_test, y_pred, labels=[0, 1]).tolist()
        tn = cm[0][0]
        fp = cm[0][1]
        fn = cm[1][0]
        tp = cm[1][1]
        precision = precision_score(y_test, y_pred, zero_division=0)
        recall = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)
        false_positive_rate = fp / (fp + tn) if fp + tn else 0.0
        support = len(y_test)

        negative = [0 for _ in y_test]
        positive_rate = sum(y_train) / len(y_train)
        positive = [int(positive_rate >= 0.5) for _ in y_test]
        always_positive = [1 for _ in y_test]
        baseline_negative = {
            "precision": precision_score(y_test, negative, zero_division=0),
            "recall": recall_score(y_test, negative, zero_division=0),
            "f1": f1_score(y_test, negative, zero_division=0),
            "brier_score": _brier_score(y_test, [0.0] * support),
        }
        training_rate_probabilities = [positive_rate for _ in y_test]
        baseline_positive = {
            "precision": precision_score(y_test, positive, zero_division=0),
            "recall": recall_score(y_test, positive, zero_division=0),
            "f1": f1_score(y_test, positive, zero_division=0),
            "brier_score": _brier_score(y_test, training_rate_probabilities),
        }
        baseline_always_positive = {
            "precision": precision_score(y_test, always_positive, zero_division=0),
            "recall": recall_score(y_test, always_positive, zero_division=0),
            "f1": f1_score(y_test, always_positive, zero_division=0),
        }
        train_timestamps = split.get("train_timestamps", list(range(len(train))))
        test_timestamps = split.get("test_timestamps", list(range(len(test))))
        if len(train_timestamps) != len(train) or len(test_timestamps) != len(test):
            raise ValueError(f"{risk}: timestamps must align with train and test examples")
        event_times = split.get("event_times", [])
        train_ages = elapsed_since_last_event(train_timestamps, event_times)
        test_ages = elapsed_since_last_event(test_timestamps, event_times)
        age_interval = fit_age_interval(train_ages, y_train)
        train_age_predictions = interval_predictions(train_ages, age_interval)
        test_age_predictions = interval_predictions(test_ages, age_interval)
        baseline_time_since_last_event = {
            "train_f1": f1_score(y_train, train_age_predictions, zero_division=0),
            "f1": f1_score(y_test, test_age_predictions, zero_division=0),
            "interval_s": ({"lo": age_interval[0], "hi": age_interval[1]}
                           if age_interval is not None else None),
        }
        age_threshold = fit_age_threshold(train_ages, y_train)
        train_threshold_predictions = elapsed_at_least_predictions(train_ages, age_threshold)
        test_threshold_predictions = elapsed_at_least_predictions(test_ages, age_threshold)
        baseline_elapsed_at_least = {
            "train_f1": f1_score(y_train, train_threshold_predictions, zero_division=0),
            "f1": f1_score(y_test, test_threshold_predictions, zero_division=0),
            "threshold_ms": age_threshold,
        }
        importances = getattr(model, "feature_importances_", None)
        feature_importances = ([
            {"feature": name, "importance": float(value)}
            for name, value in sorted(
                zip(encoder.get_feature_names_out(), importances),
                key=lambda item: -item[1],
            )[:20]
        ] if importances is not None else [])
        results[risk] = {
            "status": "evaluated",
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "brier_score": _brier_score(y_test, test_probabilities),
            "false_positive_rate": false_positive_rate,
            "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
            "support": support,
            "feature_importances": feature_importances,
            "baseline_always_negative": baseline_negative,
            "baseline_training_positive_rate": baseline_positive,
            "baseline_always_positive": baseline_always_positive,
            "baseline_time_since_last_event": baseline_time_since_last_event,
            "baseline_elapsed_at_least": baseline_elapsed_at_least,
            "positive_training_rate": positive_rate,
        }
        if include_predictions:
            results[risk]["train_probabilities"] = [
                float(row[positive_index]) for row in model.predict_proba(encoder.transform(X_train))
            ]
            results[risk]["test_probabilities"] = test_probabilities
        model_f1 = f1
        results[risk]["beats_always_negative"] = model_f1 > baseline_negative["f1"]
        results[risk]["beats_training_positive_rate"] = model_f1 > baseline_positive["f1"]
        results[risk]["beats_always_positive"] = model_f1 > baseline_always_positive["f1"]
        results[risk]["beats_time_since_last_event"] = (
            model_f1 > baseline_time_since_last_event["f1"])
        results[risk]["beats_elapsed_at_least"] = (
            model_f1 > baseline_elapsed_at_least["f1"])
        results[risk]["beats_all_baselines"] = all(
            model_f1 > baseline["f1"]
            for baseline in (baseline_negative, baseline_positive, baseline_always_positive,
                             baseline_time_since_last_event, baseline_elapsed_at_least)
        )
    return results
