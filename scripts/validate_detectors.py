"""Compare operator-labelled runs with read-only, active NetSentry detector notifications."""

import argparse
from bisect import bisect_left
from collections import Counter
import csv
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sqlite3
import sys
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from netsentry.database import connect
from netsentry.detect import POLICIES

SETS = ("development", "heldout")
SCENARIOS = ("port-scan", "c2-beacon", "dns-tunneling", "data-exfiltration",
             "lateral-movement", "brute-force")
FIELDS = {"scenario", "start", "end", "expected", "set"}
COLUMNS = ("Set", "Run", "Scenario", "Expected", "Seconds", "Result", "Expected fired",
           "Categories (counts)", "First alert (s)", "First expected (s)", "Other alerts",
           "Total alerts", "Quiet FA/h")


class Run(NamedTuple):
    start: int
    end: int
    split: str
    scenario: str
    expected: str


def stamp(value: str) -> int:
    """Parse an offset-aware ISO timestamp without rounding across a run boundary."""
    if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,3})?(?:Z|[+-]\d\d:[0-5]\d)", value):
        raise ValueError("Use ISO timestamps with offsets and millisecond precision")
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return (dt - datetime(1970, 1, 1, tzinfo=timezone.utc)) // timedelta(milliseconds=1)


def runs(path: Path) -> list[Run]:
    """Validate before querying and reject ambiguous attribution across either split."""
    with path.open(encoding="utf-8-sig", newline="") as f:
        if path.suffix.lower() == ".json":
            items = json.load(f)
        elif path.suffix.lower() == ".csv":
            reader = csv.DictReader(f, strict=True)
            if len(reader.fieldnames or []) != len(FIELDS):
                raise ValueError("Invalid header")
            items = list(reader)
        else:
            raise ValueError("Expected JSON or CSV")
    if not isinstance(items, list) or not items:
        raise ValueError("Missing runs")
    result = []
    for item in items:
        if (not isinstance(item, dict) or item.keys() != FIELDS
                or not all(isinstance(v, str) for v in item.values())
                or item["scenario"] not in SCENARIOS or item["expected"] not in POLICIES
                or item["set"] not in SETS):
            raise ValueError("Invalid run fields")
        run = Run(stamp(item["start"]), stamp(item["end"]), item["set"], item["scenario"], item["expected"])
        if run.start >= run.end:
            raise ValueError("Invalid run duration")
        result.append(run)
    result.sort()
    if any(a.end > b.start for a, b in zip(result, result[1:])):
        raise ValueError("Runs overlap")
    return result


def notifications(db: sqlite3.Connection, start: int, end: int) -> list[tuple[int, str]]:
    """Use initial notification time. No evidence payload or arbitrary text leaves SQLite."""
    rows = db.execute("""SELECT created_at_ms, json_extract(evidence_json,'$[0].detector')
        FROM alerts WHERE created_at_ms>=? AND created_at_ms<?
        AND json_extract(evidence_json,'$[0].source')='netsentry.detect.v1'
        AND json_extract(evidence_json,'$[0].state')='active' ORDER BY created_at_ms,id""",
        (start, end))
    result = []
    for at, kind in rows:
        if type(at) is not int or kind not in POLICIES:
            raise ValueError("Unsupported detector evidence")
        result.append((at, kind))
    return result


def counts(events: list[tuple[int, str]]) -> str:
    totals = Counter(kind for _, kind in events)
    return ", ".join(f"{k} ({totals[k]})" for k in sorted(totals)) or "none"


def table(db: sqlite3.Connection, all_runs: list[Run], split: str, start: int, end: int) -> list[tuple]:
    """Score one half-open block. All observed time outside its runs is declared quiet."""
    selected = [r for r in all_runs if r.start < end and start < r.end]
    if start >= end or not selected or any(
            r.split != split or r.start < start or r.end > end for r in selected):
        raise ValueError("Block must contain complete runs of one set")
    alerts = notifications(db, start, end)
    times = [t for t, _ in alerts]
    quiet, rows = [], []
    cursor = 0
    for i, run in enumerate(selected, 1):
        first, stop = bisect_left(times, run.start), bisect_left(times, run.end)
        quiet.extend(alerts[cursor:first])
        hits = alerts[first:stop]
        cursor = stop
        expected = [at for at, kind in hits if kind == run.expected]
        rows.append((split, f"{split[0].upper()}{i:03}", run.scenario, run.expected,
                     f"{(run.end-run.start)/1000:.3f}", "detected" if expected else "missed",
                     "yes" if expected else "no", counts(hits),
                     f"{(hits[0][0]-run.start)/1000:.3f}" if hits else "N/A",
                     f"{(expected[0]-run.start)/1000:.3f}" if expected else "N/A",
                     len(hits)-len(expected), len(hits), ""))
    quiet.extend(alerts[cursor:])
    ms = end - start - sum(r.end-r.start for r in selected)
    rows.append((split, "quiet", "", "", f"{ms/1000:.3f}", "", "", counts(quiet),
                 "", "", "", len(quiet), f"{len(quiet)*3_600_000/ms:.6f}" if ms else "N/A"))
    return rows


def main(argv: list[str] | None = None) -> int:
    """Write distinct reports for explicitly selected blocks, without echoing inputs."""
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for key in ("db", "runs", "out"):
        parser.add_argument("--"+key, type=Path, required=True)
    for split in SETS:
        parser.add_argument("--"+split, nargs=2, metavar=("START", "END"))
    args = parser.parse_args(argv)
    try:
        blocks = {s: tuple(map(stamp, getattr(args, s))) for s in SETS if getattr(args, s)}
        if not blocks or (len(blocks) == 2 and blocks["development"][1] > blocks["heldout"][0]):
            raise ValueError("Choose chronological, disjoint blocks")
        labels = runs(args.runs)
        with connect(args.db, read_only=True) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='learning_state'").fetchone():
                raise ValueError("Not a monitoring store")
            reports = {s: table(db, labels, s, *bounds) for s, bounds in blocks.items()}
        args.out.mkdir(parents=True, exist_ok=True)
        if any((args.out / f"{s}.{ext}").exists() for s in reports for ext in ("csv", "md")):
            raise FileExistsError
        for split, rows in reports.items():
            with (args.out / f"{split}.csv").open("x", encoding="utf-8", newline="") as stream:
                csv.writer(stream).writerows([COLUMNS, *rows])
            with (args.out / f"{split}.md").open("x", encoding="utf-8") as stream:
                stream.write(f"# Detector validation · {split}\n\n"
                             "Active detector notifications by creation time, end excluded. "
                             "The quiet row covers all gaps in this block. Coverage is operator-declared.\n\n")
                for row in (COLUMNS, ["---"]*len(COLUMNS), *rows):
                    stream.write("| " + " | ".join(map(str, row)) + " |\n")
            print(f"{split} · runs {len(rows)-1} · quiet seconds {rows[-1][4]} · quiet FA/h {rows[-1][-1]}")
        return 0
    except FileExistsError:
        print("Use a fresh output directory.", file=sys.stderr)
    except (ValueError, TypeError, OverflowError, csv.Error, OSError, sqlite3.Error):
        print("Validation failed. Check the run format, block boundaries and read-only database.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
