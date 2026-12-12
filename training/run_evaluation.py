"""Chronologically evaluate per-host forecasts across explicit horizons."""

import argparse
import csv
import json
import sys
from bisect import bisect_left
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from netsentry.database import connect
from netsentry.forecast import POLICIES, load_recordings
from training.build_dataset import build_dataset
from training.evaluate_models import evaluate_models
from training.train_models import train_models


DEFAULT_HORIZONS = "60,300,600,900"
RULE_DETECTORS = frozenset(POLICIES)
TABLE_FIELDS = (
    "host", "risk", "horizon_s", "train_pos", "test_pos", "precision", "recall", "f1",
    "f1_always_negative", "f1_training_rate", "f1_always_positive", "f1_persistence",
    "verdict",
)


def parse_horizons(value: str) -> list[int]:
    """Parse a comma-separated list of distinct positive horizon seconds."""
    try:
        horizons = [int(item.strip()) for item in value.split(",")]
    except ValueError as exc:
        raise argparse.ArgumentTypeError("horizons must be comma-separated positive seconds") from exc
    if not horizons or any(value <= 0 for value in horizons) or len(set(horizons)) != len(horizons):
        raise argparse.ArgumentTypeError("horizons must be distinct positive seconds")
    return horizons


def rule_alert_times(database_path: Path | str, host_id: str) -> dict[str, list[int]]:
    """Return detector-owned alert event times, never wall-clock insert timestamps."""
    with connect(database_path) as db:
        rows = db.execute("""
            SELECT json_extract(a.evidence_json,'$[0].detector') AS risk,
                   CAST(json_extract(a.evidence_json,'$[0].window_end_ms') AS INTEGER) AS at_ms
            FROM alerts AS a
            JOIN feature_vectors AS f ON f.id=a.feature_vector_id
            JOIN correlated_events AS c ON c.id=f.correlated_event_id
            JOIN network_events AS n ON n.id=c.network_event_id
            WHERE n.host_id=?
              AND json_extract(a.evidence_json,'$[0].source')='netsentry.detect.v1'
              AND json_extract(a.evidence_json,'$[0].state')='active'
            ORDER BY at_ms
        """, (host_id,))
        result = {risk: [] for risk in RULE_DETECTORS}
        for row in rows:
            if row["risk"] in result and row["at_ms"] is not None:
                result[row["risk"]].append(int(row["at_ms"]))
    return result


def persistence_predictions(timestamps: list[int], alert_times: list[int],
                            horizon_ms: int) -> list[int]:
    """Predict an alert only when one for the same risk occurred in [t-horizon, t)."""
    ordered = sorted(alert_times)
    return [
        int(bisect_left(ordered, timestamp) > bisect_left(ordered, timestamp - horizon_ms))
        for timestamp in timestamps
    ]


def _insufficient_reason(split: dict) -> str:
    train = split["train"]
    test = split["test"]
    train_labels = {label for _, label in train}
    test_labels = {label for _, label in test}
    if len(train) < 16:
        return "fewer than 16 training examples"
    if len(train_labels) < 2:
        return "training split has fewer than two label classes"
    if not test:
        return "empty test split"
    if len(test_labels) < 2:
        return "test split has fewer than two label classes"
    return "a compatible horizon-specific model was not available"


def evaluate_horizons(database_path: Path | str, labels_path: Path | str,
                      out_dir: Path | str, horizons: list[int]) -> list[dict]:
    """Train and evaluate risk models independently by host and horizon."""
    recordings = load_recordings(Path(labels_path))
    hosts = sorted({recording.host for recording in recordings})
    if not hosts:
        raise ValueError("The annotations contain no recordings")
    out_dir = Path(out_dir)
    model_dir = out_dir / "models"
    model_dir.mkdir(parents=True, exist_ok=True)
    alert_times = {host: rule_alert_times(database_path, host) for host in hosts}
    rows = []

    for horizon_seconds in horizons:
        if type(horizon_seconds) is not int or horizon_seconds <= 0:
            raise ValueError("Every horizon must be a positive integer number of seconds")
        for host in hosts:
            dataset = build_dataset(database_path, labels_path, horizon_seconds=horizon_seconds,
                                    host_id=host)
            train_models(database_path, labels_path, model_dir, horizon_seconds=horizon_seconds,
                         host_id=host)
            reports = evaluate_models(dataset, model_dir, host=host,
                                       horizon_seconds=horizon_seconds)
            for risk in POLICIES:
                split = dataset[risk]
                report = reports[risk]
                train_positive = sum(label for _, label in split["train"])
                test_positive = sum(label for _, label in split["test"])
                row = {
                    "host": host,
                    "risk": risk,
                    "horizon_s": horizon_seconds,
                    "train_pos": train_positive,
                    "test_pos": test_positive,
                    "precision": None,
                    "recall": None,
                    "f1": None,
                    "f1_always_negative": None,
                    "f1_training_rate": None,
                    "f1_always_positive": None,
                    "f1_persistence": None,
                    "verdict": "insufficient data",
                    "status": report["status"],
                    "support": len(split["test"]),
                    "reason": _insufficient_reason(split),
                }
                if report["status"] == "evaluated":
                    y_test = [label for _, label in split["test"]]
                    persistence = persistence_predictions(
                        split["test_timestamps"], alert_times[host][risk], horizon_seconds * 1000)
                    from sklearn.metrics import f1_score

                    persistence_f1 = f1_score(y_test, persistence, zero_division=0)
                    row.update({
                        "precision": report["precision"],
                        "recall": report["recall"],
                        "f1": report["f1"],
                        "f1_always_negative": report["baseline_always_negative"]["f1"],
                        "f1_training_rate": report["baseline_training_positive_rate"]["f1"],
                        "f1_always_positive": report["baseline_always_positive"]["f1"],
                        "f1_persistence": persistence_f1,
                        "reason": None,
                    })
                    baseline_f1s = (
                        row["f1_always_negative"], row["f1_training_rate"],
                        row["f1_always_positive"], persistence_f1,
                    )
                    row["verdict"] = ("beats all baselines" if row["f1"] > max(baseline_f1s)
                                      else "does not beat all baselines")
                rows.append(row)

    (out_dir / "results.json").write_text(
        json.dumps(rows, indent=2, sort_keys=True), encoding="utf-8")
    fields = list(TABLE_FIELDS)
    with (out_dir / "evaluation.csv").open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    table = markdown_table(rows)
    (out_dir / "evaluation.md").write_text(table + "\n", encoding="utf-8")
    print(table)
    return rows


def markdown_table(rows: list[dict]) -> str:
    """Render the stable public evaluation columns as a Markdown table."""
    headers = list(TABLE_FIELDS)
    lines = ["| " + " | ".join(headers) + " |",
             "| " + " | ".join("---" for _ in headers) + " |"]
    for row in rows:
        cells = []
        for key in headers:
            value = row.get(key)
            if value is None:
                cells.append("-")
            elif isinstance(value, float):
                cells.append(f"{value:.3f}")
            else:
                cells.append(str(value))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--labels", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--horizons", default=DEFAULT_HORIZONS, type=parse_horizons,
                        help=f"comma-separated horizons in seconds (default: {DEFAULT_HORIZONS})")
    args = parser.parse_args()
    evaluate_horizons(args.db, args.labels, args.out, args.horizons)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
