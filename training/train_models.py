"""Train per-risk RandomForests from chronological forecast datasets."""

import hashlib
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import joblib
from sklearn import __version__ as sklearn_version
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer

from netsentry.features import SCHEMA_VERSION
from netsentry.forecast import MODEL_VERSION, POLICIES


def train_models(database_path, labels_path, model_dir, sequence_length=20):
    from .build_dataset import build_dataset
    dataset = build_dataset(database_path, labels_path, sequence_length)
    model_dir = Path(model_dir)
    model_dir.mkdir(parents=True, exist_ok=True)
    labels_sha = hashlib.sha256(Path(labels_path).read_bytes()).hexdigest()
    trained = {}
    for risk in POLICIES:
        split = dataset[risk]
        y = [label for _, label in split["train"]]
        if len(split["train"]) < 16 or len(set(y)) < 2:
            trained[risk] = "insufficient data"
            continue
        encoder = DictVectorizer()
        X = encoder.fit_transform([features for features, _ in split["train"]])
        model = RandomForestClassifier(n_estimators=96, min_samples_leaf=2,
                                       random_state=42, n_jobs=1)
        model.fit(X, y)
        fitted = (encoder, model)
        joblib_path = model_dir / f"risk_{risk}.joblib"
        joblib.dump(fitted, joblib_path)
        counts = {str(label): y.count(label) for label in set(y)}
        metadata = {
            "trained_at": time.time_ns() // 1_000_000,
            "number_of_examples": len(y),
            "class_counts": counts,
            "labels_sha256": labels_sha,
            "joblib_sha256": hashlib.sha256(joblib_path.read_bytes()).hexdigest(),
            "sklearn_version": sklearn_version,
            "schema_version": SCHEMA_VERSION,
            "model_version": MODEL_VERSION,
            "host": "offline",
        }
        (model_dir / f"risk_{risk}.json").write_text(
            json.dumps(metadata, sort_keys=True), encoding="utf-8")
        trained[risk] = "trained"
    return trained
