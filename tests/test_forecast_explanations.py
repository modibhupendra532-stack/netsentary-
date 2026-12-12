"""Forecast explanation scores are additive and leave model probabilities intact."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer

from netsentry.forecast import (Anchor, _distribution, _top_features)


def test_top_three_features_order_by_importance_times_median_deviation():
    encoder = DictVectorizer()
    encoder.fit([
        {"alpha": 0.0, "beta": 0.0, "gamma": 0.0, "delta": 0.0},
        {"alpha": 0.0, "beta": 0.0, "gamma": 0.0, "delta": 0.0},
    ])
    anchor = Anchor(1, 1000, 0, 0, "event", {
        "alpha": 1.0, "beta": 1.0, "gamma": 1.0, "delta": 1.0,
    })
    metadata = {"explainability": [
        {"feature": "alpha", "importance": .8, "training_median": 0},
        {"feature": "beta", "importance": .3, "training_median": 0},
        {"feature": "gamma", "importance": .4, "training_median": 0},
        {"feature": "delta", "importance": .1, "training_median": 0},
    ]}

    top = _top_features(encoder, anchor, metadata)

    assert [feature["feature"] for feature in top] == ["alpha", "gamma", "beta"]
    assert [feature["contribution"] for feature in top] == [.8, .4, .3]


def test_saved_explanations_do_not_change_forecast_probabilities(tmp_path):
    examples = [
        (Anchor(index, index, 0, 0, "event", {
            "signal": float(index % 2), "magnitude": float(index),
            "auxiliary": float(index % 3),
        }), index % 2)
        for index in range(40)
    ]
    current = Anchor(100, 100, 0, 0, "event", {
        "signal": 1.0, "magnitude": 41.0, "auxiliary": 2.0,
    })
    encoder = DictVectorizer()
    matrix = encoder.fit_transform([row.inputs for row, _ in examples])
    reference = RandomForestClassifier(n_estimators=96, min_samples_leaf=2,
                                       random_state=42, n_jobs=1)
    reference.fit(matrix, [label for _, label in examples])
    expected = {
        label.item(): float(probability)
        for label, probability in zip(reference.classes_,
                                      reference.predict_proba(encoder.transform([current.inputs]))[0])
    }

    explanations = []
    fitted = _distribution(examples, current, "risk_port_scan", tmp_path,
                           host="lab-host", explanation_out=explanations)
    loaded_explanations = []
    loaded = _distribution([], current, "risk_port_scan", tmp_path,
                           host="lab-host", load_only=True,
                           explanation_out=loaded_explanations)

    assert fitted == expected
    assert loaded == expected
    assert explanations == loaded_explanations
    assert len(explanations[0]) == 3
    assert all(feature["contribution"] >= 0 for feature in explanations[0])
