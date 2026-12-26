"""Rolling, privacy-minimized activity summaries for the local learning ledger."""

import hashlib
import logging
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean

import psutil

from . import learning
from .database import connect, write_transaction
from .storage import ProcessEvent

LOG = logging.getLogger(__name__)
MINUTE, HOUR = learning.MINUTE, learning.HOUR
DAY = 24*HOUR
WINDOWS = {"1m": MINUTE, "10m": 10*MINUTE, "1h": HOUR, "24h": DAY, "7d": 7*DAY, "30d": 30*DAY}
SCOPES = ("network", "application", "process", "user", "destination", "app_destination")
METRICS = ("flows", "packets", "upload", "download", "connections")
MIN_HISTORY = 30
SCHEMA = """
CREATE TABLE IF NOT EXISTS memory_settings(id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB NOT NULL);
INSERT OR IGNORE INTO memory_settings VALUES(1, randomblob(16));
CREATE TABLE IF NOT EXISTS memory_owners(
    process TEXT PRIMARY KEY, account TEXT NOT NULL, updated_ms INTEGER NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS memory_minutes(
    minute INTEGER PRIMARY KEY, status TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS memory_activity(
    minute INTEGER NOT NULL REFERENCES memory_minutes(minute) ON DELETE CASCADE,
    kind TEXT NOT NULL, subject TEXT NOT NULL,
    flows INTEGER NOT NULL, packets INTEGER NOT NULL, upload INTEGER NOT NULL,
    download INTEGER NOT NULL, connections INTEGER NOT NULL,
    PRIMARY KEY(minute,kind,subject)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_memory_history ON memory_activity(kind,subject,minute);
CREATE INDEX IF NOT EXISTS ix_memory_sessions ON connection_sessions(first_seen_ms);
"""


def initialize(path: Path) -> None:
    """Only install summary tables inside a learning ledger."""
    if not path.is_file():
        raise ValueError("Learning has not started")
    with connect(path) as db, write_transaction(db):
        learning.state(db)
        db.executescript("BEGIN IMMEDIATE;\n"+SCHEMA)


def _key(salt: bytes, kind: str, *values: object) -> str:
    """Domain-separated, ledger-local pseudonym. Never use as an authentication token."""
    data = repr((kind, *values)).encode("utf-8")
    return hashlib.blake2b(data, salt=salt, digest_size=16).hexdigest()


def _owner(pid: int, birth: int, salt: bytes) -> str | None:
    """Read an OS account transiently, only for the original process lifetime."""
    try:
        process = psutil.Process(pid)
        if int(process.create_time()*1000) != birth:
            return None
        name = process.username()
        if name and process.is_running():
            return _key(salt, "account", name)
    except (psutil.Error, OSError):
        pass
    return None


def owners(db: sqlite3.Connection, observations: list[ProcessEvent]) -> None:
    """Account attribution uses PID and birth together. Never store the account name."""
    salt = db.execute("SELECT salt FROM memory_settings").fetchone()[0]
    updates = []
    for event in observations:
        if not event.process_name or not event.pid or not event.process_start_ms:
            continue
        token = _key(salt, "process", event.pid, event.process_start_ms)
        known = db.execute("SELECT updated_ms FROM memory_owners WHERE process=?", (token,)).fetchone()
        if known and event.observed_at_ms-known[0] < HOUR:
            continue
        account = _owner(event.pid, event.process_start_ms, salt)
        if account:
            updates.append((token, account, event.observed_at_ms))
    if updates:
        with write_transaction(db):
            db.executemany("INSERT OR REPLACE INTO memory_owners VALUES(?,?,?)", updates)


def _collect(db: sqlite3.Connection, minute: int, salt: bytes) -> dict:
    """Roll up one minute. Count tracked session starts once on their first observed direction."""
    starts = Counter()
    for row in db.execute("""SELECT host_id,interface,protocol,first_ip,first_port,peer_ip,peer_port
        FROM connection_sessions WHERE first_seen_ms>=? AND first_seen_ms<?""", (minute,minute+MINUTE)):
        starts[tuple(row)] += 1
    rows = db.execute("""SELECT n.host_id,n.interface,n.protocol,n.src_ip,n.src_port,n.dst_ip,n.dst_port,
        n.direction,n.packet_count,n.byte_count,p.pid,p.process_start_ms,p.process_name
        FROM network_events n LEFT JOIN correlated_events c ON c.network_event_id=n.id
        LEFT JOIN process_events p ON p.id=c.process_event_id
        WHERE n.last_seen_ms>=? AND n.last_seen_ms<?""", (minute,minute+MINUTE))
    data = defaultdict(lambda: [0,0,0,0,0])
    accounts = {}
    for row in rows:
        direction, size = row["direction"], row["byte_count"]
        outgoing, incoming = direction == "outbound", direction == "inbound"
        keys = [("network", "all")]
        peer = row["dst_ip"] if outgoing else row["src_ip"] if incoming else None
        if peer:
            keys.append(("destination", _key(salt, "destination", peer)))
        if row["process_name"] and row["pid"] and row["process_start_ms"]:
            app = row["process_name"].casefold()
            process = _key(salt, "process", row["pid"], row["process_start_ms"])
            keys.extend([("application", app), ("process", process)])
            if peer:
                keys.append(("app_destination", _key(salt, "pair", app, peer)))
            if process not in accounts:
                owner = db.execute("SELECT account FROM memory_owners WHERE process=?", (process,)).fetchone()
                accounts[process] = owner[0] if owner else None
            if accounts[process]:
                keys.append(("user", accounts[process]))
        sessions = starts.pop(tuple(row[:7]), 0)
        for key in keys:
            counts = data[key]
            counts[0] += 1
            counts[1] += row["packet_count"]
            counts[2] += size if outgoing else 0
            counts[3] += size if incoming else 0
            counts[4] += sessions
    return data


def refresh(path: Path) -> int:
    """Backfill retained telemetry and checkpoint a minute at a time, with bounded retention."""
    with connect(path) as db:
        cursor = learning.state(db)["cursor_ms"]
        if cursor is None:
            return 0
        salt = db.execute("SELECT salt FROM memory_settings").fetchone()[0]
        cutoff = cursor-30*DAY-MINUTE
        with write_transaction(db):
            db.execute("DELETE FROM memory_minutes WHERE minute<?", (cutoff,))
            db.execute("DELETE FROM memory_owners WHERE updated_ms<?", (cursor-26*HOUR,))
        pending = db.execute("""SELECT m.minute,m.flows,m.packets,m.upload,m.download
            FROM learning_minutes m LEFT JOIN memory_minutes a USING(minute)
            WHERE m.analyzed=1 AND a.minute IS NULL AND m.minute>=? AND m.minute<?
            ORDER BY m.minute""", (cutoff,cursor)).fetchall()
        for row in pending:
            minute = row["minute"]
            data = _collect(db, minute, salt)
            actual = data[("network","all")]
            status = "ok" if tuple(actual[:4]) == tuple(row[1:]) else "missing_raw"
            with write_transaction(db):
                inserted = db.execute("INSERT OR IGNORE INTO memory_minutes VALUES(?,?)",
                                      (minute,status)).rowcount
                if inserted and status == "ok":
                    db.executemany("INSERT INTO memory_activity VALUES(?,?,?,?,?,?,?,?)",
                                   ((minute,*key,*values) for key,values in data.items()))
        if pending:
            LOG.info("Checked %d finalized minutes for behavioural memory", len(pending))
        return len(pending)


def _metrics(rows: list) -> dict:
    """Summarize volume and frequency per active minute."""
    result = {name: sum(row[name] for row in rows) for name in METRICS}
    result["minutes"] = len(rows)
    result["connections_per_minute"] = result["connections"]/len(rows) if rows else None
    return result


def _calendar(rows: list, index: str) -> list[dict]:
    """Use UTC hours or weekdays so daylight-saving changes do not shift bins."""
    groups = defaultdict(list)
    for row in rows:
        dt = datetime.fromtimestamp(row["minute"]/1000,timezone.utc)
        groups[dt.hour if index == "hour" else dt.weekday()].append(row)
    return [{index:k, **_metrics(group)} for k,group in sorted(groups.items())]


def _drift(history: list, anchor: int) -> dict:
    """Flag large persistent shifts using two disjoint trusted reference intervals."""
    prior = [r for r in history if r["minute"] < anchor-DAY]
    recent = [r for r in history if r["minute"] >= anchor-DAY]
    changes = []
    ready = min(len(recent),len(prior)) >= MIN_HISTORY
    if ready:
        for name,floor in (("upload",65536), ("download",65536), ("connections",3), ("flows",5)):
            old, new = (mean(r[name] for r in group) for group in (prior,recent))
            if abs(old-new) >= floor and max(old,new) >= 2*min(old,new):
                changes.append(dict(metric=name, prior=old, recent=new))
    return dict(ready=ready, prior_minutes=len(prior), recent_minutes=len(recent), changes=changes)


def report(path: Path, kind: str = "network", subject: str | None = None) -> dict:
    """Compare the latest fully observed minute with earlier currently trusted observations."""
    if kind not in SCOPES:
        raise ValueError("Unknown memory scope")
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='memory_minutes'").fetchone():
            return {"status":"not_initialized"}
        anchor = db.execute(f"""SELECT MAX(minute) FROM memory_minutes JOIN learning_minutes USING(minute)
            WHERE status='ok' AND {learning.GOOD}""").fetchone()[0]
        if anchor is None:
            return {"status":"waiting"}
        start = anchor-30*DAY
        entities = [r[0] for r in db.execute("""SELECT subject FROM memory_activity
            WHERE minute=? AND kind=? ORDER BY upload+download DESC,subject LIMIT 100""",(anchor,kind))]
        if not entities and subject is None:
            return dict(status="unattributed", minute=anchor, kind=kind, entities=[])
        subject = subject if subject is not None else entities[0]
        rows = db.execute(f"""SELECT a.*,m.trusted FROM memory_activity a
            JOIN (SELECT minute,({learning.TRUSTED}) AS trusted FROM learning_minutes
                  WHERE {learning.GOOD}) m USING(minute)
            WHERE a.kind=? AND a.subject=? AND a.minute BETWEEN ? AND ?
            ORDER BY a.minute""", (kind,subject,start,anchor)).fetchall()
        if not rows:
            raise ValueError("Unknown subject or no healthy minutes in the current window")
        # For new entities absence only has meaning if prior trusted minutes cover their scope.
        support = db.execute(f"""SELECT COUNT(*) FROM learning_minutes m
            WHERE minute>=? AND minute<? AND {learning.TRUSTED} AND EXISTS(
                SELECT 1 FROM memory_activity a WHERE a.minute=m.minute AND a.kind=?)""",
            (start,anchor,kind)).fetchone()[0]
        new_entities = []
        if support >= MIN_HISTORY and entities:
            marks = ",".join("?" for _ in entities)
            prior = db.execute(f"""SELECT DISTINCT a.subject FROM memory_activity a
                WHERE a.kind=? AND a.subject IN ({marks}) AND a.minute>=? AND a.minute<?
                AND EXISTS(SELECT 1 FROM learning_minutes m
                           WHERE m.minute=a.minute AND {learning.TRUSTED})""", (kind,*entities,start,anchor))
            familiar = {r[0] for r in prior}
            new_entities = [key for key in entities if key not in familiar]
        missing = db.execute("SELECT COUNT(*) FROM memory_minutes WHERE status='missing_raw'").fetchone()[0]
    history = [r for r in rows if r["minute"] < anchor and r["trusted"]]
    active = rows[-1]["minute"] == anchor
    windows = {}
    for label, duration in WINDOWS.items():
        selected = [r for r in rows if r["minute"] > anchor-duration]
        windows[label] = dict(**_metrics(selected), trusted_minutes=sum(r["trusted"] for r in selected))
    days = len({r["minute"]//DAY for r in history})
    confidence = min(1.0, len(history)/1440, days/7)
    baseline = {name: mean(r[name] for r in history) if history else None for name in METRICS}
    changes = []
    if len(history) >= MIN_HISTORY and active:
        for name, floor in (("upload",65536),("download",65536),("connections",3),("flows",5)):
            if rows[-1][name] >= max(3*baseline[name],baseline[name]+floor):
                changes.append(name)
    familiarity = ("known" if history else "new" if active and support >= MIN_HISTORY
                   else "insufficient_history")
    return dict(status="ok", kind=kind, subject=subject, entities=entities, new_entities=new_entities, minute=anchor,
                active=active, windows=windows, reference_minutes=len(history), reference_days=days,
                coverage_score=confidence, scope_minutes=support, familiarity=familiarity,
                baseline=baseline, elevated=changes, drift=_drift(history,anchor),
                hours=_calendar(history,"hour"), weekdays=_calendar(history,"weekday"),
                missing_minutes=missing)
