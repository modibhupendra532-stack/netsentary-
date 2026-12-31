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
import shutil
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
from time import sleep

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from netsentry.demo_rows import Flow, SCENARIOS, SEEDS, SOURCES, session

LOG = logging.getLogger(__name__)
# Source versions published in docs/PART22_EVALUATION.md. No Live registry lookup.
LAB = Path("C:/lab/reports/forecast-v2")
CIC = Path("C:/datasets/analysis_out/flows_normalized.csv")
VERSIONS = {"lab": "ab8706c8a46d4a4e0aaa1df2d22eea602c68e1f6ba01cbd0a16c46387572d53b",
            "cicids2017": "5d8d76e81ec481c6183ec7b6ab6a8ae45672bb0afb967530e07592fa888b5b86"}


def _check(path: Path, *, folder: bool = False) -> None:
    """Reject redirects (including Windows junctions), special files and hard links."""
    info = path.lstat()
    if (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not (stat.S_ISDIR(info.st_mode) if folder else
                    stat.S_ISREG(info.st_mode) and info.st_nlink == 1)):
        raise ValueError("Unsafe demo location")


def _folder(source: str, split: str | None = None, *, create: bool = False) -> Path:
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
                if source != "synthetic" and not create:
                    raise
                path.mkdir()
                _check(path, folder=True)
    return path


def _sanitize(copy: Path, annotations: Path, output: Path, keep: set[int]) -> int:
    """Project only approved recording windows from the disposable copy into a new file."""
    from netsentry.forecast import load_recordings
    records, aliases = [], {}
    destination = output / "metadata.sqlite"
    destination.touch(exist_ok=False)
    src = sqlite3.connect(copy.as_uri() + "?mode=ro&immutable=1", uri=True)
    dst = sqlite3.connect(destination)
    try:
        dst.execute("""CREATE TABLE network_events(id INTEGER PRIMARY KEY,host_id,interface,
            first_seen_ms,last_seen_ms,src_ip,dst_ip,src_port,dst_port,protocol,direction,
            packet_count,byte_count,tcp_flags,syn_count)""")
        for rec in load_recordings(annotations):
            if rec.start not in keep:
                continue
            events = [dict(at_ms=t, risk=k) for k, times in rec.times.items() for t in times]
            records.append(dict(host_id="demo", start_ms=rec.start, end_ms=rec.end,
                                observed_risks=list(rec.times), events=events))
            query = """SELECT first_seen_ms,last_seen_ms,src_ip,dst_ip,src_port,dst_port,
                protocol,direction,packet_count,byte_count,tcp_flags,syn_count FROM network_events
                WHERE first_seen_ms>=? AND last_seen_ms<=? ORDER BY last_seen_ms,id"""
            for first, last, a, b, sport, port, proto, direction, packets, size, flags, syn in src.execute(
                    query, (rec.start, rec.end)):
                if proto not in ("TCP", "UDP", "ICMP", "ICMPv6", "OTHER"):
                    proto = "OTHER"
                if direction not in ("inbound", "outbound", "local"):
                    direction = "unknown"
                if any(v is not None and type(v) is not int for v in (sport, port, flags, syn)):
                    raise ValueError("Invalid flow metadata")
                left = aliases.setdefault(a, f"p{len(aliases)}")
                right = aliases.setdefault(b, f"p{len(aliases)}")
                dst.execute("INSERT INTO network_events VALUES(NULL,'demo','demo',?,?,?,?,?,?,?,?,?,?,?,?)",
                            (first, last, left, right, sport, port, proto, direction, packets, size, flags, syn))
        dst.commit()
        count = dst.total_changes
    finally:
        src.close()
        dst.close()
    with (output / "recordings.json").open("x", encoding="utf-8") as stream:
        json.dump({"recordings": records}, stream)
    return count


def stage_replay(source: str) -> int:
    """Stage only the registered public file or the non-test subset of the pinned snapshot."""
    from netsentry import dataset_sources, datasets
    from netsentry.forecast import ForecastError
    if source not in VERSIONS:
        raise ValueError("Expected a replay source")
    folder = _folder(source, create=True)
    if any(folder.iterdir()):
        raise ValueError("Refusing to overwrite a staged source")
    original = LAB / "telemetry-copy.db" if source == "lab" else CIC
    for parent in reversed(original.parents):
        _check(parent, folder=True)
    _check(original)
    with TemporaryDirectory() as scratch, TemporaryDirectory(dir=folder) as work:
        out = Path(work)
        copy = Path(scratch) / "snapshot.sqlite" if source == "lab" else out / "flows.csv"
        labels = None
        if source == "lab":
            _check(LAB / "recordings.json")
            wal = LAB / "telemetry-copy.db-wal"
            if wal.exists():
                _check(wal)
                if wal.stat().st_size:
                    raise ValueError("Uncheckpointed snapshot")
            labels = Path(scratch) / "recordings.json"
            shutil.copyfile(LAB / "recordings.json", labels)
        before = original.stat()
        shutil.copyfile(original, copy)
        if original.stat().st_mtime_ns != before.st_mtime_ns or copy.stat().st_size != before.st_size:
            raise ValueError("Changing source")
        try:
            batch = dataset_sources.read(source, copy, labels=labels)
            info, samples = datasets.prepare(batch)
        except ForecastError:
            raise ValueError("Invalid recording coverage") from None
        if info["version"] != VERSIONS[source]:
            raise ValueError("Unregistered source")
        count = sum(row.flows for row in batch.rows)
        if labels:
            keep = {r[1] for r in samples if r[2] in ("train", "validation")}
            if len(keep) != 3 or info["groups"] != 4 or not info["split_ready"]:
                raise ValueError("Reserved partition unavailable")
            count = _sanitize(copy, labels, out, keep)
            dataset_sources.read("lab", out / "metadata.sqlite", labels=out / "recordings.json")
        for file in out.iterdir():
            file.rename(folder / file.name)
        return count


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
            # Windows indexers can hold a newly written file briefly.
            for attempt in range(6):
                try:
                    stage.rename(target)
                    break
                except PermissionError:
                    if attempt == 5:
                        raise
                    sleep(.05 * (attempt + 1))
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
    parser.add_argument("--stage", action="store_true", help="Stage the verified offline replay source")
    parser.add_argument("--evaluate", action="store_true", help="Prepare playback and score one offline source")
    parser.add_argument("--split", choices=tuple(SEEDS))
    parser.add_argument("--scenario", choices=SCENARIOS)
    parser.add_argument("--seed", type=int)
    args = parser.parse_args(argv)
    label = SOURCES[args.source]
    try:
        if args.evaluate:
            if args.stage or args.split or args.scenario or args.seed is not None:
                raise ValueError("Evaluation requires one entire source")
            sys.path.insert(0, str(ROOT))
            from netsentry import demo_run
            report = demo_run.evaluate(args.source)
            demo_run.export_evaluation(args.source, report)
            for row in demo_run.labelled(args.source, report):
                print(row["task"], row["metric"], row["value"])
            return 0
        if args.source != "synthetic":
            if args.split or args.scenario or args.seed is not None:
                raise ValueError("Replay inputs have no synthetic parameters")
            if args.stage:
                print(f"{label} · staged rows: {stage_replay(args.source)}")
            else:
                print(f"{label} · validated minutes: {validate_replay(args.source)}")
        else:
            if args.stage:
                raise ValueError("Staging is for replay only")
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
