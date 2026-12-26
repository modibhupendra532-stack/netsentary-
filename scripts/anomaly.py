"""Operate reviewed local anomaly models independently from forecasting and prevention."""

import argparse
import json
import logging
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import anomaly, learning
from netsentry.settings import load_settings


def benchmark(path: Path, version: str) -> dict:
    """Evaluate a separate three-count public-data forest, without opening the live ledger."""
    from netsentry import datasets
    from netsentry.database import connect

    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        manifest, rows = datasets._read_version(db, version)
    if manifest["source"] != "cicids2017" or not manifest["split_ready"]:
        raise ValueError("Expected a split CIC-IDS2017 version")
    train, calibration, test, attacks = [], [], [], []
    for _, _, split, flows, packets, size, targets in rows:
        counts = (flows, packets, size)
        normal = json.loads(targets)["benign"] == 1
        if split == "train" and normal:
            train.append(counts)
        elif split == "validation" and normal:
            calibration.append(counts)
        elif split == "test":
            (test if normal else attacks).append(counts)
    width = len(datasets.FEATURES)
    forest = anomaly._fit(train, calibration, test, width=width)
    if not forest or not attacks or not test:
        raise ValueError("Insufficient labelled coverage")
    detected = sum(anomaly._score(forest, anomaly._values(row, width)) > forest["threshold"] for row in attacks)
    return dict(source=manifest["source"], version=version, features=datasets.FEATURES,
                train=len(train), calibration=len(calibration), threshold=forest["threshold"],
                benign=len(test), benign_flagged=forest["test_flagged"],
                attack_label=len(attacks), attack_label_flagged=detected)


def main(argv: list[str] | None = None) -> int:
    """Training stages a candidate. Activation and rollback require explicit commands."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("train", "versions", "status", "rollback", "disable"):
        commands.add_parser(name)
    commands.add_parser("activate").add_argument("version")
    commands.add_parser("benchmark").add_argument("version")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.config)
        path = learning.location(settings)
        if args.command == "benchmark":
            from netsentry import datasets
            result = benchmark(datasets.location(settings), args.version)
        elif args.command == "train":
            result = anomaly.train(path)
        elif args.command == "versions":
            result = anomaly.versions(path)
        elif args.command == "status":
            result = anomaly.report(path)
        else:
            result = anomaly.select(path, args.command, getattr(args, "version", None))
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0
    except (OSError, ValueError, ImportError, sqlite3.Error, OverflowError) as exc:
        logging.error("Anomaly command failed (%s). Check learning reviews, version and dependencies.",
                      type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
