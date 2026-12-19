"""Chronologically evaluate per-host forecasts across explicit horizons."""

import argparse
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from netsentry.forecast import (POLICIES, chronological_recording_split,
                               load_recordings)
from training.build_dataset import build_dataset
from training.evaluate_models import _brier_score, evaluate_models
from training.lead_time import choose_threshold, recording_lead_time_metrics
from training.rule_state import persistence_predictions, rule_alert_times
from training.train_models import train_models


DEFAULT_HORIZONS = "60,300,600,900"
TABLE_FIELDS = (
    "host", "risk", "horizon_s", "rule_state", "train_pos", "test_pos",
    "train_negative", "train_abstained", "test_negative", "test_abstained",
    "precision", "recall", "f1",
    "f1_always_negative", "f1_training_rate", "f1_always_positive",
    "f1_time_since_last_event", "f1_elapsed_at_least", "f1_persistence",
    "brier_model", "brier_always_negative", "brier_training_rate", "brier_persistence",
    "threshold", "n_events", "n_early", "n_late", "n_missed",
    "median_lead_time_early_s", "false_warnings_per_hour",
    "n_continuous_warned", "n_continuous_missed", "median_continuous_lead_time_s",
    "false_warning_minutes_per_hour", "verdict", "warning",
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
                      out_dir: Path | str, horizons: list[int],
                      with_rule_state: bool = False,
                      recall_target: float | None = None,
                      cooldown_s: int = 120) -> list[dict]:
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
    rule_state_modes = (False, True) if with_rule_state else (False,)
    if recall_target is not None and not 0 <= recall_target <= 1:
        raise ValueError("recall_target must be between 0 and 1")
    if type(cooldown_s) is not int or cooldown_s < 0:
        raise ValueError("cooldown_s must be a non-negative integer")

    for horizon_seconds in horizons:
        if type(horizon_seconds) is not int or horizon_seconds <= 0:
            raise ValueError("Every horizon must be a positive integer number of seconds")
        for host in hosts:
            host_recordings = [recording for recording in recordings if recording.host == host]
            _, test_recordings, _, _ = chronological_recording_split(
                host_recordings, horizon_seconds * 1000)
            for use_rule_state in rule_state_modes:
                dataset = build_dataset(
                    database_path, labels_path, horizon_seconds=horizon_seconds,
                    host_id=host, with_rule_state=use_rule_state)
                train_models(
                    database_path, labels_path, model_dir, horizon_seconds=horizon_seconds,
                    host_id=host, with_rule_state=use_rule_state)
                reports = evaluate_models(
                    dataset, model_dir, host=host, horizon_seconds=horizon_seconds,
                    with_rule_state=use_rule_state, include_predictions=True)
                for risk in POLICIES:
                    split = dataset[risk]
                    report = reports[risk]
                    train_positive = sum(label for _, label in split["train"])
                    test_positive = sum(label for _, label in split["test"])
                    train_negative = split["train_window_counts"]["negative"]
                    test_negative = split["test_window_counts"]["negative"]
                    warnings = []
                    if train_positive < 16:
                        warnings.append("training positives < 16")
                    if train_positive == 0 or train_negative == 0:
                        warnings.append("training class missing")
                    if test_positive == 0 or test_negative == 0:
                        warnings.append("test class missing")
                    row = {
                        "host": host,
                        "risk": risk,
                        "horizon_s": horizon_seconds,
                        "rule_state": "with" if use_rule_state else "without",
                        "train_pos": train_positive,
                        "test_pos": test_positive,
                        "train_negative": train_negative,
                        "train_abstained": split["train_window_counts"]["abstained"],
                        "test_negative": test_negative,
                        "test_abstained": split["test_window_counts"]["abstained"],
                        "precision": None,
                        "recall": None,
                        "f1": None,
                        "f1_always_negative": None,
                        "f1_training_rate": None,
                        "f1_always_positive": None,
                        "f1_time_since_last_event": None,
                        "f1_elapsed_at_least": None,
                        "f1_persistence": None,
                        "brier_model": None,
                        "brier_always_negative": None,
                        "brier_training_rate": None,
                        "brier_persistence": None,
                        "threshold": None,
                        "n_events": None,
                        "n_early": None,
                        "n_late": None,
                        "n_missed": None,
                        "median_lead_time_early_s": None,
                        "false_warnings_per_hour": None,
                        "n_continuous_warned": None,
                        "n_continuous_missed": None,
                        "median_continuous_lead_time_s": None,
                        "false_warning_minutes_per_hour": None,
                        "verdict": "insufficient data",
                        "status": report["status"],
                        "support": len(split["test"]),
                        "reason": _insufficient_reason(split),
                        "warning": "; ".join(warnings) if warnings else None,
                    }
                    if report["status"] == "evaluated":
                        y_test = [label for _, label in split["test"]]
                        persistence = persistence_predictions(
                            split["test_timestamps"], alert_times[host][risk],
                            horizon_seconds * 1000)
                        from sklearn.metrics import f1_score

                        persistence_f1 = f1_score(y_test, persistence, zero_division=0)
                        persistence_brier = _brier_score(y_test, [float(value) for value in persistence])
                        train_probabilities = report["train_probabilities"]
                        threshold = choose_threshold(
                            [label for _, label in split["train"]], train_probabilities,
                            recall_target)
                        lead_metrics = (
                            recording_lead_time_metrics(
                                test_recordings, risk, split["test_timestamps"],
                                report["test_probabilities"], alert_times[host][risk], threshold,
                                horizon_ms=horizon_seconds * 1000, cooldown_s=cooldown_s)
                            if threshold is not None else {}
                        )
                        row.update({
                            "precision": report["precision"],
                            "recall": report["recall"],
                            "f1": report["f1"],
                            "f1_always_negative": report["baseline_always_negative"]["f1"],
                            "f1_training_rate": report["baseline_training_positive_rate"]["f1"],
                            "f1_always_positive": report["baseline_always_positive"]["f1"],
                            "f1_time_since_last_event": (
                                report["baseline_time_since_last_event"]["f1"]),
                            "f1_elapsed_at_least": (
                                report["baseline_elapsed_at_least"]["f1"]),
                            "f1_persistence": persistence_f1,
                            "brier_model": report["brier_score"],
                            "brier_always_negative": (
                                report["baseline_always_negative"]["brier_score"]),
                            "brier_training_rate": (
                                report["baseline_training_positive_rate"]["brier_score"]),
                            "brier_persistence": persistence_brier,
                            "threshold": threshold,
                            "reason": None,
                        })
                        row.update(lead_metrics)
                        baseline_f1s = (
                            row["f1_always_negative"], row["f1_training_rate"],
                            row["f1_always_positive"], row["f1_time_since_last_event"],
                            row["f1_elapsed_at_least"], persistence_f1,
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
    report_text = "Brier scores are mean squared probability errors; lower is better.\n\n" + table
    (out_dir / "evaluation.md").write_text(report_text + "\n", encoding="utf-8")
    print(report_text)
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
    parser.add_argument("--with-rule-state", action="store_true",
                        help="also report the ablation with causal rule-alert features")
    parser.add_argument("--recall-target", type=float,
                        help="choose the highest-precision training threshold meeting this recall (0-1)")
    parser.add_argument("--cooldown-s", type=int, default=120,
                        help="rule-alert cooldown used for event attribution and false-warning exposure")
    args = parser.parse_args()
    evaluate_horizons(args.db, args.labels, args.out, args.horizons, args.with_rule_state,
                      args.recall_target, args.cooldown_s)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
