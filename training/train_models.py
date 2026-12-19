"""Chronologically train saved RandomForest forecast models."""

import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import joblib
from sklearn import __version__ as sklearn_version
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction import DictVectorizer

from netsentry.features import SCHEMA_VERSION
from netsentry.forecast import MIN_EXAMPLES, MODEL_VERSION
from .build_dataset import build_dataset


def train_models(database_path, labels_path, model_dir, sequence_length=20, *,
                 horizon_seconds: int | None = None,
                 host_id: str | None = None,
                 with_rule_state: bool = False) -> dict:
    """Fit every risk with enough chronological examples and save model pairs."""
    effective_horizon = 600 if horizon_seconds is None else horizon_seconds
    dataset = build_dataset(database_path, labels_path, sequence_length,
                            effective_horizon, host_id, with_rule_state)
    labels = Path(labels_path)
    labels_sha = hashlib.sha256(labels.read_bytes()).hexdigest()
    model_dir = Path(model_dir)
    model_dir.mkdir(parents=True, exist_ok=True)
    trained = {}
    host = host_id or "offline"
    try:
        labels_raw = json.loads(labels.read_text(encoding="utf-8-sig"))
        hosts = sorted({item["host_id"] for item in labels_raw.get("recordings", [])})
        if host_id is None and len(hosts) == 1:
            host = hosts[0]
    except Exception:
        host = "offline"
    for risk, split in dataset.items():
        examples = split["train"]
        labels_values = [label for _, label in examples]
        safe_host = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in host)[:80]
        horizon_suffix = f"_h{effective_horizon}" if horizon_seconds is not None else ""
        rule_state_suffix = "_rs" if with_rule_state else ""
        joblib_path = model_dir / f"risk_{safe_host}_{risk}{horizon_suffix}{rule_state_suffix}.joblib"
        metadata_path = model_dir / f"risk_{safe_host}_{risk}{horizon_suffix}{rule_state_suffix}.json"
        if (len(examples) < MIN_EXAMPLES or len(set(labels_values)) < 2
                or (risk == "brute_force"
                    and sum(label == 1 for label in labels_values) < MIN_EXAMPLES)):
            joblib_path.unlink(missing_ok=True)
            metadata_path.unlink(missing_ok=True)
            trained[risk] = "insufficient data"
            continue
        encoder = DictVectorizer()
        inputs = encoder.fit_transform([features for features, _ in examples])
        model = RandomForestClassifier(n_estimators=96, min_samples_leaf=2,
                                       random_state=42, n_jobs=1)
        model.fit(inputs, labels_values)
        joblib.dump((encoder, model), joblib_path)
        counts = {str(label): labels_values.count(label) for label in set(labels_values)}
        metadata = {
            "trained_at": time.time_ns() // 1_000_000,
            "number_of_examples": len(examples),
            "class_counts": counts,
            "labels_sha256": labels_sha,
            "labels_sha": labels_sha,
            "joblib_sha256": hashlib.sha256(joblib_path.read_bytes()).hexdigest(),
            "sklearn_version": sklearn_version,
            "schema_version": SCHEMA_VERSION,
            "model_version": MODEL_VERSION,
            "host": host,
            "horizon_seconds": effective_horizon,
            "with_rule_state": with_rule_state,
        }
        metadata_path.write_text(json.dumps(metadata, sort_keys=True), encoding="utf-8")
        trained[risk] = "trained"
    return trained
