"""Chronological offline forecast evaluation entry point."""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[0] / "src"))

from training.build_dataset import build_dataset
from training.evaluate_models import evaluate_models
from training.train_models import train_models


def markdown_table(results: dict) -> str:
    lines = [
        "| Risk | Status | Precision | Recall | F1 | False positive rate | "
        "Always-negative F1 | Training-rate F1 | Always-positive F1 | "
        "Elapsed-at-least F1 | Support |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for risk, report in results.items():
        if report["status"] != "evaluated":
            lines.append(f"| {risk} | insufficient data | - | - | - | - | - | - | - | "
                         f"- | {report['support']} |")
        else:
            lines.append(
                f"| {risk} | evaluated | {report['precision']:.3f} | {report['recall']:.3f} "
                f"| {report['f1']:.3f} | {report['false_positive_rate']:.3f} "
                f"| {report['baseline_always_negative']['f1']:.3f} "
                f"| {report['baseline_training_positive_rate']['f1']:.3f} "
                f"| {report['baseline_always_positive']['f1']:.3f} "
                f"| {report['baseline_elapsed_at_least']['f1']:.3f} | {report['support']} |"
            )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--labels", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    dataset = build_dataset(args.db, args.labels)
    model_dir = args.out / "models"
    train_models(args.db, args.labels, model_dir)
    results = evaluate_models(dataset, model_dir)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "results.json").write_text(json.dumps(results, indent=2, sort_keys=True),
                                           encoding="utf-8")
    table = markdown_table(results)
    (args.out / "evaluation.md").write_text(table + "\n", encoding="utf-8")
    print(table)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
