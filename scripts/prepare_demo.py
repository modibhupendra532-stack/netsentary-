"""Prepare synthetic sessions, or validate a separately staged, sanitized replay export.

Run python scripts/prepare_demo.py for all synthetic sessions. With --source lab
use .demo/lab/metadata.sqlite and recordings.json, or with --source cicids2017
use .demo/cicids2017/flows.csv. No Live fallback or user-supplied paths.
"""

import argparse
import csv
import json
import logging
from pathlib import Path
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from netsentry.demo_rows import Flow, SCENARIOS, SEEDS, SOURCES, session

LOG = logging.getLogger(__name__)


def _check(path: Path, *, folder: bool = False) -> None:
    """Reject redirects (including Windows junctions), special files and hard links."""
    info = path.lstat()
    if (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not (stat.S_ISDIR(info.st_mode) if folder else
                    stat.S_ISREG(info.st_mode) and info.st_nlink == 1)):
        raise ValueError("Unsafe demo location")


def _folder(source: str, split: str | None = None) -> Path:
    """Visit fixed components in order, without following a link to another store."""
    if source not in SOURCES or (split is not None and split not in SEEDS):
        raise ValueError("Unknown demo folder")
    path = ROOT
    for part in (".demo", source, split):
        if part:
            path /= part
            try:
                _check(path, folder=True)
            except FileNotFoundError:
                if source != "synthetic":
                    raise
                path.mkdir()
                _check(path, folder=True)
    return path


def prepare(scenario: str, split: str, seed: int) -> int:
    """Publish a complete pair atomically. Reruns must agree with existing files."""
    rows, truth = session(scenario, split, seed)
    parent = _folder("synthetic", split)
    target = parent / f"{scenario}-{seed}"
    with TemporaryDirectory(dir=parent, prefix=".preparing-") as temp:
        stage = Path(temp)
        with (stage / "flows.csv").open("x", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(("source", *Flow._fields))
            writer.writerows((truth["source"], *row) for row in rows)
        with (stage / "truth.json").open("x", encoding="utf-8") as stream:
            json.dump(truth, stream, ensure_ascii=False, indent=2)
        try:
            _check(target, folder=True)
        except FileNotFoundError:
            stage.rename(target)
        else:
            for name in ("flows.csv", "truth.json"):
                _check(target / name)
                if (stage / name).read_bytes() != (target / name).read_bytes():
                    raise ValueError("Existing session differs")
    return len(rows)


def validate_replay(source: str) -> int:
    """Validate only explicit standalone exports through the existing read-only adapters."""
    if source not in ("lab", "cicids2017"):
        raise ValueError("Unknown replay source")
    folder = _folder(source)
    path = folder / ("metadata.sqlite" if source == "lab" else "flows.csv")
    _check(path)
    labels = None
    if source == "lab":
        labels = folder / "recordings.json"
        _check(labels)
        # A WAL database could create sidecars even when opened in read-only mode.
        with path.open("rb") as stream:
            if stream.read(20)[18:] != b"\x01\x01":
                raise ValueError("Expected standalone SQLite export")
        for suffix in ("-journal", "-shm", "-wal"):
            try:
                path.with_name(path.name + suffix).lstat()
            except FileNotFoundError:
                continue
            raise ValueError("Unexpected SQLite sidecar")
    from netsentry.dataset_sources import read
    from netsentry.forecast import ForecastError
    try:
        return len(read(source, path, labels=labels).rows)
    except ForecastError:
        raise ValueError("Invalid lab annotations") from None


def main(argv: list[str] | None = None) -> int:
    """Print only source-labelled aggregate counts. Do not echo input contents."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--source", choices=tuple(SOURCES), default="synthetic")
    parser.add_argument("--split", choices=tuple(SEEDS))
    parser.add_argument("--scenario", choices=SCENARIOS)
    parser.add_argument("--seed", type=int)
    args = parser.parse_args(argv)
    label = SOURCES[args.source]
    try:
        if args.source != "synthetic":
            if args.split or args.scenario or args.seed is not None:
                raise ValueError("Replay inputs have no synthetic parameters")
            print(f"{label} · validated minutes: {validate_replay(args.source)}")
        else:
            if args.seed is not None and (not args.split or args.seed not in SEEDS[args.split]):
                raise ValueError("Choose a matching split and seed")
            for split in ([args.split] if args.split else SEEDS):
                for scenario in ([args.scenario] if args.scenario else SCENARIOS):
                    seeds = [args.seed] if args.seed is not None else SEEDS[split]
                    count = sum(prepare(scenario, split, seed) for seed in seeds)
                    print(f"{label} · {scenario} · {split} · flows: {count}")
        return 0
    except (OSError, ValueError, csv.Error, sqlite3.Error, TypeError, KeyError, OverflowError) as exc:
        LOG.error("%s · preparation unavailable (%s)", label, type(exc).__name__)
        return 1


if __name__ == "__main__":
    if not sys.stdout.isatty():
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
