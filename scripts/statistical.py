"""Inspect finalized statistical evidence or evaluate false alarms offline."""

import argparse
import json
import logging
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import learning, statistical
from netsentry.settings import load_settings


def benchmark(path: Path, version: str) -> dict:
    """Use the Part 8 CIC split and its dataset clock, with no endpoint training."""
    from netsentry import datasets
    from netsentry.database import connect

    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        report, rows = datasets._read_version(db, version)
    if report["source"] != "cicids2017" or not report["split_ready"]:
        raise ValueError("A split CIC-IDS2017 version is required")
    boundaries = tuple(min(r[0] for r in rows if r[2] == part) for part in ("validation", "test"))
    samples = []
    for at, group, part, flows, packets, size, labels in rows:
        if part in datasets.SPLITS:
            normal = json.loads(labels)["benign"] == 1
            samples.append(statistical.Sample(at, group, (flows, packets, size), normal, normal))
    result = statistical.calibrate(samples, datasets.FEATURES, boundaries=boundaries)
    output = dict(source="cicids2017", version=version, metrics=datasets.FEATURES, benign_only=result)
    if result["status"] == "evaluated":
        # Removing attack minutes breaks CUSUM runs. Also measure carry-over with the
        # original sequence intact, without changing the benign-only factor.
        for part, begin, end in (("validation", *boundaries), ("test", boundaries[1], None)):
            stream = [s for s in samples if s.minute < boundaries[0] or
                      (s.minute >= begin and (end is None or s.minute < end))]
            normal_at = {s.minute: s.normal for s in stream}
            counts = dict(benign=0, benign_flagged=0, attack_label=0, attack_label_flagged=0)
            for minute, metrics in statistical.replay(stream, datasets.FEATURES, start=begin,
                                                       freeze=True, factor=result["factor"]):
                key = "benign" if normal_at[minute] else "attack_label"
                counts[key] += 1
                counts[key+"_flagged"] += int(any(m["confidence"] for m in metrics.values()))
            output["mixed_"+part] = dict(**counts, target_met=counts["benign_flagged"]*60 <= counts["benign"])
    return output


def main(argv: list[str] | None = None) -> int:
    """Print only aggregate evidence. Never apply a calibration automatically."""
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for name in ("status", "calibrate"):
        command = modes.add_parser(name)
        command.add_argument("--scope", choices=statistical.SCOPES, default="network")
        command.add_argument("--subject")
        if name == "status":
            command.add_argument("--factor", choices=statistical.FACTORS, type=float, default=1.0)
    modes.add_parser("scan").add_argument("--factor", choices=statistical.FACTORS, type=float, default=1.0)
    modes.add_parser("benchmark").add_argument("version")
    args = parser.parse_args(argv)
    try:
        settings = load_settings()
        if args.mode == "benchmark":
            from netsentry import datasets
            result = benchmark(datasets.location(settings), args.version)
        elif args.mode == "scan":
            result = statistical.scan(learning.location(settings), args.factor)
        elif args.mode == "calibrate":
            if args.scope != "network" and not args.subject:
                parser.error("Select a subject from status first")
            result = statistical.calibration_report(learning.location(settings), args.scope, args.subject or "all")
        else:
            result = statistical.report(learning.location(settings), args.scope, args.subject, factor=args.factor)
        print(json.dumps(result, indent=2, allow_nan=False))
        return 0
    except (ValueError, sqlite3.Error, OSError, OverflowError) as exc:
        logging.error("Statistical check failed (%s). Check configuration, ledger and version.", type(exc).__name__)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
