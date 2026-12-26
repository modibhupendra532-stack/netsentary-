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


def benchmark(path: Path, version: str, source: Path | None = None) -> dict:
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
    result = dict(source=manifest["source"], version=version, features=datasets.FEATURES,
                train=len(train), calibration=len(calibration), threshold=forest["threshold"],
                benign=len(test), benign_flagged=forest["test_flagged"],
                attack_label=len(attacks), attack_label_flagged=detected)
    if source is not None:
        from netsentry import activity, dataset_sources
        contacts = {}
        truth = {}
        batch = dataset_sources._cic(source, contacts, truth)
        if batch.fingerprint != manifest["source_sha256"]:
            raise ValueError("Source does not match registered data")
        patterns = {at: group.features(include_services=True) for at, group in contacts.items()}
        def normal_patterns(part: str) -> list:
            return [patterns.get(row[0], (0,0,0,0,0)) for row in rows
                    if row[2] == part and json.loads(row[-1])["benign"]]
        limits = activity.fit(normal_patterns("train"), normal_patterns("validation"))
        revised = {"benign_flagged":0, "attack_label_flagged":0}
        history = activity.PairHistory()
        classes = {}
        pairs = {}
        direct = set()
        for at, session, split, flows, packets, size, targets in rows:
            if split != "test":
                continue
            values = anomaly._values((flows, packets, size), width)
            high = max((x-c)/s for x,c,s in zip(values, forest["center"], forest["scale"])) >= 2.5
            hit = high and anomaly._score(forest, values) > forest["threshold"]
            values_at = patterns.get(at, (0,0,0,0,0))
            if hit or activity.peak(limits, values_at[:3])[0] > 1:
                revised["benign_flagged" if json.loads(targets)["benign"] else "attack_label_flagged"] += 1
            classes[at] = bool(json.loads(targets)["benign"])
            if hit or activity.peak(limits, values_at)[0] > 1:
                direct.add(at)
            for pair, minute, anchor, relation in history.step(at, session, contacts.get(at, activity.Contacts()), limits):
                pairs.setdefault(minute, []).append((pair, relation))
        result["with_context"] = revised
        # Only now match predictions to held-out labels. A coincident flag on another
        # pair is not evidence for the labelled pair. Never backdate a real-time hit.
        matched = dict(direct=0, followup=0, prior=0, unlinked=0)
        for at, normal in classes.items():
            if not normal:
                relations = {rel for pair,rel in pairs.get(at, []) if pair in truth.get(at, set())}
                matched[next((k for k in matched if k in relations), "unlinked")] += 1
        result["pair_context"] = dict(limits=limits["repeated_breadth"],
            compact_services_limit=limits["compact_services"],
            remaining_direct_misses=sum(matched.values())-matched["direct"],
            benign_flagged=sum(classes[at] for at in direct),
            attack_label_flagged=sum(not classes[at] for at in direct),
            benign_linked_only=sum(classes[at] for at in pairs.keys()-direct),
            matched_label_minutes=matched)
    return result


def main(argv: list[str] | None = None) -> int:
    """Training stages a candidate. Activation and rollback require explicit commands."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("versions", "status", "rollback", "disable"):
        commands.add_parser(name)
    commands.add_parser("train").add_argument("--reference", help="Reuse an exact reviewed split")
    commands.add_parser("activate").add_argument("version")
    replay = commands.add_parser("benchmark")
    replay.add_argument("version")
    replay.add_argument("--source", type=Path, help="Matching normalized CIC metadata for contact patterns")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.config)
        path = learning.location(settings)
        if args.command == "benchmark":
            from netsentry import datasets
            result = benchmark(datasets.location(settings), args.version, args.source)
        elif args.command == "train":
            result = anomaly.train(path, reference=args.reference)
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
