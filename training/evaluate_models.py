"""Evaluate chronological forecast test sets with baselines."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import joblib
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from netsentry.forecast import POLICIES


def evaluate_models(dataset, model_dir=None) -> dict:
    model_dir = Path(model_dir) if model_dir is not None else None
    results = {}
    for risk in POLICIES:
        split = dataset[risk]
        train, test = split["train"], split["test"]
        y_train = [label for _, label in train]
        y_test = [label for _, label in test]
        if len(train) < 16 or len(set(y_train)) < 2 or not test or len(set(y_test)) < 2:
            results[risk] = {"status": "insufficient data", "support": len(test)}
            continue
        path = model_dir / f"risk_{risk}.joblib" if model_dir is not None else None
        if path is None or not path.exists():
            results[risk] = {"status": "insufficient data", "support": len(test)}
            continue
        try:
            encoder, model = joblib.load(path)
        except Exception:
            results[risk] = {"status": "insufficient data", "support": len(test)}
            continue
        y_pred = [int(v) for v in model.predict(
            encoder.transform([features for features, _ in test]))]
        cm = confusion_matrix(y_test, y_pred, labels=[0, 1]).tolist()
        tn, fp, fn, tp = cm[0][0], cm[0][1], cm[1][0], cm[1][1]
        model_precision = precision_score(y_test, y_pred, zero_division=0)
        model_recall = recall_score(y_test, y_pred, zero_division=0)
        model_f1 = f1_score(y_test, y_pred, zero_division=0)
        negative = [0] * len(y_test)
        positive_rate = sum(y_train) / len(y_train)
        positive = [int(positive_rate >= 0.5)] * len(y_test)
        negative_f1 = f1_score(y_test, negative, zero_division=0)
        positive_f1 = f1_score(y_test, positive, zero_division=0)
        importances = getattr(model, "feature_importances_", None)
        feature_importances = []
        if importances is not None:
            feature_importances = [
                {"feature": name, "importance": float(value)}
                for name, value in sorted(
                    zip(encoder.get_feature_names_out(), importances),
                    key=lambda item: -item[1],
                )[:20]
            ]
        baseline_negative = {
            "precision": precision_score(y_test, negative, zero_division=0),
            "recall": recall_score(y_test, negative, zero_division=0),
            "f1": negative_f1,
        }
        baseline_positive = {
            "precision": precision_score(y_test, positive, zero_division=0),
            "recall": recall_score(y_test, positive, zero_division=0),
            "f1": positive_f1,
        }
        results[risk] = {
            "status": "evaluated",
            "precision": model_precision,
            "recall": model_recall,
            "f1": model_f1,
            "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
            "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
            "support": len(y_test),
            "feature_importances": feature_importances,
            "baseline_always_negative": baseline_negative,
            "baseline_training_positive_rate": baseline_positive,
            "beats_always_negative": model_f1 > negative_f1,
            "beats_training_positive_rate": model_f1 > positive_f1,
        }
    return results
