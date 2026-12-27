"""Local, versioned dataset registry with chronological, group-disjoint exports."""

import hashlib
import json
import logging
import re
import sqlite3
from collections import Counter
from pathlib import Path

from . import learning
from .database import connect, write_transaction
from .dataset_sources import Batch, Sample, MINUTE
from .forecast import HORIZON_MS, POLICIES
from .settings import Settings

LOG = logging.getLogger(__name__)
VERSION = 1
FEATURES = ("flows", "packets", "bytes")
SPLITS = ("train", "validation", "test")
TASKS = {"lab": "forecast", "sessions": "forecast", "learning": "reviewed_normal", "historical": "unlabelled",
         "cicids2017": "flow_activity"}
TARGETS = {"lab": set(POLICIES), "sessions": set(POLICIES) | {"escalation"}, "learning": {"normal"}, "historical": set(),
           "cicids2017": {"benign", "brute_force", "bot_activity", "port_scan"}}
SCHEMA = """
CREATE TABLE IF NOT EXISTS dataset_versions(
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, source TEXT NOT NULL, version TEXT NOT NULL UNIQUE,
    registered_ms INTEGER NOT NULL, report TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS dataset_samples(
    version TEXT NOT NULL REFERENCES dataset_versions(version), minute INTEGER NOT NULL,
    cohort INTEGER NOT NULL, partition TEXT NOT NULL, flows INTEGER NOT NULL, packets INTEGER NOT NULL,
    bytes INTEGER NOT NULL, targets TEXT NOT NULL, PRIMARY KEY(version,minute)) WITHOUT ROWID;
"""


def location(settings: Settings) -> Path:
    """Keep dataset writes outside the monitored and learning databases."""
    root = settings.database.path.resolve()
    path = root.parent / "datasets" / "registry.db"
    if path.resolve() in (root, learning.location(settings).resolve()) or path.is_symlink():
        raise ValueError("Unsafe dataset registry path")
    return path


def _split(rows: list[Sample]) -> dict[int, str]:
    """Assign whole ordered groups in roughly 60/20/20 proportions, purging boundary exposure."""
    groups = list(dict.fromkeys(r.group for r in rows))
    if len(groups) < 3:
        return {r.minute: "unsplit" for r in rows}
    first = min(len(groups)-2, max(1, round(len(groups)*0.6)))
    second = max(first+1, min(len(groups)-1, round(len(groups)*0.8)))
    assignment = {g: SPLITS[int(i>=first)+int(i>=second)] for i, g in enumerate(groups)}
    result = {}
    last = None
    seen = set()
    guard = 0
    previous_end = 0
    for sample in rows:
        if last != sample.group:
            if sample.group in seen:
                raise ValueError("Interleaved source groups cannot be split safely")
            if last is not None and assignment[last] != assignment[sample.group]:
                guard = previous_end + HORIZON_MS
            seen.add(sample.group)
            last = sample.group
        result[sample.minute] = ("purged" if (sample.earliest_ms or sample.minute) < guard
                                 else assignment[sample.group])
        previous_end = sample.minute + MINUTE
    if not set(SPLITS) <= set(result.values()):
        return {r.minute: "unsplit" for r in rows}
    return result


def _encode(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _quality(rows: list[Sample]) -> dict:
    """Count each covered risk independently, keeping missing targets distinct from zero."""
    positives = Counter()
    known = Counter()
    for sample in rows:
        known.update(sample.targets.keys())
        positives.update(sample.targets)
    labels = {}
    for key, n in known.items():
        pos = positives[key]
        neg = n - pos
        labels[key] = {"positive": pos, "negative": neg, "unknown": len(rows)-n,
                       "minority_fraction": min(pos, neg)/n, "single_class": not min(pos, neg)}
    return {"minutes": len(rows), "flows": sum(r.flows for r in rows),
            "first_ms": rows[0].minute, "end_ms": rows[-1].minute+MINUTE, "labels": labels,
            "unlabelled": sum(not r.targets for r in rows)}


def prepare(batch: Batch) -> tuple[dict, list[tuple]]:
    """Create a deterministic manifest and sanitized sample tuples, without side effects."""
    rows = batch.rows
    if not rows or batch.source not in TASKS:
        raise ValueError("Missing or unknown dataset")
    if not re.fullmatch("[0-9a-f]{64}", batch.fingerprint) or (
            TASKS[batch.source]=="forecast" and not re.fullmatch("[0-9a-f]{64}", batch.labels_hash or "")):
        raise ValueError("Missing provenance")
    previous = -1
    for row in rows:
        if row.minute <= previous or row.minute % MINUTE:
            raise ValueError("Samples must be strictly chronological UTC or dataset-clock minutes")
        previous = row.minute
        if any(type(x) is not int or not 0 <= x < 2**63 for x in
               (row.group, row.minute, row.flows, row.packets, row.bytes)) or not row.flows or not row.packets:
            raise ValueError("Missing or invalid feature counts")
        allowed = TARGETS[batch.source]
        if (not row.targets.keys() <= allowed or (TASKS[batch.source] != "forecast" and row.targets.keys() != allowed)
                or (TASKS[batch.source] == "forecast" and not row.targets)
                or any(type(v) is not int or v not in (0, 1) for v in row.targets.values())):
            raise ValueError("Invalid target")
    if batch.source == "sessions":
        assignment = {s["start"]:s["split"] for s in batch.sessions if s["outcome"]!="unknown"}
        if not assignment or set(assignment)!={r.group for r in rows}:
            raise ValueError("Missing recording provenance")
        split = {r.minute:assignment[r.group] for r in rows}
    else:
        split = _split(rows)
    data = [(r.minute, r.group, split[r.minute], r.flows, r.packets, r.bytes, _encode(r.targets)) for r in rows]
    counts = dict(batch.counts)
    parts = {}
    for part in (*SPLITS, "unsplit", "purged"):
        selected = [r for r in rows if split[r.minute] == part]
        if selected:
            parts[part] = _quality(selected)
    retained = [r for r in rows if split[r.minute] != "purged"]
    report = dict(schema=VERSION, source=batch.source, source_sha256=batch.fingerprint,
                  labels_sha256=batch.labels_hash, task=TASKS[batch.source],
                  clock="dataset_clock" if batch.source == "cicids2017" else "utc",
                  horizon_ms=HORIZON_MS if TASKS[batch.source]=="forecast" else 0, embargo_ms=HORIZON_MS,
                  features=list(FEATURES), groups=len({r.group for r in rows}),
                  counts=counts, quality=_quality(retained), partitions=parts,
                  split_ready=all(part in parts for part in SPLITS))
    report["two_class_targets"] = [key for key in sorted(report["quality"]["labels"])
        if all(key in parts.get(part, {}).get("labels", {})
               and not parts[part]["labels"][key]["single_class"] for part in SPLITS)]
    if batch.source == "sessions":
        report["sessions"] = batch.sessions
    report["version"] = hashlib.sha256(_encode([report, data]).encode()).hexdigest()
    return report, data


def register(path: Path, name: str, batch: Batch) -> dict:
    """Register once per content version. Refuse a mismatched source or unrelated database."""
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", name):
        raise ValueError("Choose a short non-sensitive dataset slug")
    report, data = prepare(batch)
    version = report["version"]
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        with connect(path, read_only=True) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='dataset_versions'").fetchone():
                raise ValueError("Registry path already contains a different database")
    with connect(path) as db, write_transaction(db):
        db.executescript(SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        previous = db.execute("SELECT name FROM dataset_versions WHERE version=?", (version,)).fetchone()
        if previous:
            if previous[0] != name:
                raise ValueError("Version already registered under another name")
            return report
        if db.execute("SELECT 1 FROM dataset_versions WHERE name=? AND source<>?", (name, batch.source)).fetchone():
            raise ValueError("A dataset name cannot change source families")
        if report["clock"]=="utc":
            from .truth import check_overlap
            check_overlap(db,report)
        db.execute("""INSERT INTO dataset_versions(name,source,version,registered_ms,report)
                   VALUES(?,?,?,?,?)""", (name, batch.source, version, learning.now_ms(), _encode(report)))
        db.executemany("INSERT INTO dataset_samples VALUES(?,?,?,?,?,?,?,?)",
                       ((version, *row) for row in data))
    LOG.info("Registered %d minutes from %s", len(data), batch.source)
    return report


def catalog(path: Path) -> list[dict]:
    """Read version summaries without accessing raw telemetry."""
    if not path.exists():
        return []
    with connect(path, read_only=True) as db:
        versions = [dict(name=r["name"], registered_ms=r["registered_ms"], **json.loads(r["report"]))
                    for r in db.execute("SELECT * FROM dataset_versions ORDER BY id DESC")]
    for item in versions:
        # Conservative clock-range check. A historical snapshot may include labelled sessions.
        item["overlapping_versions"] = [other["version"] for other in versions
            if other is not item and other["clock"] == item["clock"]
            and other["quality"]["first_ms"] < item["quality"]["end_ms"]
            and other["quality"]["end_ms"] > item["quality"]["first_ms"]]
    return versions


def _read_version(db: sqlite3.Connection, version: str) -> tuple[dict, list[tuple]]:
    """Detect damage or modification before writing an export."""
    saved = db.execute("SELECT report FROM dataset_versions WHERE version=?", (version,)).fetchone()
    if not saved:
        raise ValueError("Unknown version")
    report = json.loads(saved[0])
    data = [tuple(row) for row in db.execute("""SELECT minute,cohort,partition,flows,packets,bytes,targets
        FROM dataset_samples WHERE version=? ORDER BY minute""", (version,))]
    if report.pop("version") != version or hashlib.sha256(_encode([report, data]).encode()).hexdigest() != version:
        raise ValueError("Dataset integrity check failed")
    return report, data


def export(path: Path, version: str, partition: str, output: Path, *, ledger: Path | None = None) -> int:
    """Export one partition, preserving features separately from labels and metadata."""
    if partition not in (*SPLITS, "unsplit") or output.suffix.lower() != ".jsonl":
        raise ValueError("Choose an available partition and a new .jsonl file")
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        report, data = _read_version(db, version)
    selected = [row for row in data if row[2] == partition]
    if not selected:
        raise ValueError("Partition unavailable. Inspect the version report")
    if report["source"]=="sessions":
        from .truth import recheck
        if not ledger:
            raise ValueError("Session export needs current coverage")
        recheck(ledger,[s for s in report["sessions"] if s["outcome"]!="unknown"])
    if report["source"] == "learning":
        if not ledger:
            raise ValueError("Learning export needs a fresh trust check")
        with connect(ledger, read_only=True) as db:
            db.execute("BEGIN")
            for minute, _, _, flows, packets, size, _ in selected:
                actual = db.execute(f"""SELECT flows,packets,bytes FROM learning_minutes
                    WHERE minute=? AND {learning.TRUSTED}""", (minute,)).fetchone()
                if not actual or tuple(actual) != (flows, packets, size):
                    raise ValueError("Learning review changed. Rebuild the dataset")
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        for minute, group, _, flows, packets, size, targets in selected:
            stream.write(_encode(dict(version=version, partition=partition, minute_ms=minute,
                cohort=group, task=report["task"], clock=report["clock"], horizon_ms=report["horizon_ms"],
                features=dict(flows=flows, packets=packets, bytes=size), targets=json.loads(targets)))+"\n")
    return len(selected)
