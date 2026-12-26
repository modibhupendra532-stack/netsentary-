"""Local learning ledger. Only reviewed, fully observed and unflagged minutes are trusted."""

import hashlib
import json
import logging
import sqlite3
from itertools import chain
from datetime import datetime, timezone
from pathlib import Path
from time import time_ns

from .database import connect, initialize_database, write_transaction
from .settings import Settings

LOG = logging.getLogger(__name__)
MINUTE = 60_000
HOUR = 60 * MINUTE
VERSION = 1
DETECTORS = ("port_scan", "brute_force", "slow_scan", "udp_scan", "c2_beaconing",
             "data_exfiltration", "lateral_movement")
COMPARED = ("port_scan", "brute_force")
SCHEMA = """
CREATE TABLE IF NOT EXISTS learning_state(
    id INTEGER PRIMARY KEY CHECK(id=1), wanted INTEGER NOT NULL DEFAULT 0,
    session INTEGER, last_ms INTEGER, reason TEXT NOT NULL DEFAULT 'new',
    cursor_ms INTEGER, loss INTEGER NOT NULL DEFAULT 0);
INSERT OR IGNORE INTO learning_state(id) VALUES(1);
CREATE TABLE IF NOT EXISTS learning_sessions(
    id INTEGER PRIMARY KEY, started_ms INTEGER NOT NULL, ended_ms INTEGER,
    adapter TEXT NOT NULL, collector_pid INTEGER NOT NULL, birth REAL NOT NULL,
    settings_hash TEXT NOT NULL, reason TEXT);
CREATE TABLE IF NOT EXISTS learning_gaps(
    id INTEGER PRIMARY KEY, start_ms INTEGER NOT NULL, end_ms INTEGER NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS learning_minutes(
    minute INTEGER PRIMARY KEY, session INTEGER NOT NULL, observed_ms INTEGER NOT NULL DEFAULT 0
    CHECK(observed_ms BETWEEN 0 AND 60000), issue TEXT, analyzed INTEGER NOT NULL DEFAULT 0,
    suspect INTEGER NOT NULL DEFAULT 0, review TEXT NOT NULL DEFAULT 'pending',
    flows INTEGER DEFAULT 0, packets INTEGER DEFAULT 0, bytes INTEGER DEFAULT 0,
    upload INTEGER DEFAULT 0, download INTEGER DEFAULT 0, matched INTEGER DEFAULT 0,
    peers INTEGER DEFAULT 0, ports INTEGER DEFAULT 0, apps TEXT DEFAULT '[]');
CREATE TABLE IF NOT EXISTS learning_alerts(
    id INTEGER PRIMARY KEY, variant TEXT NOT NULL, detector TEXT NOT NULL, scope TEXT NOT NULL,
    start_ms INTEGER NOT NULL, last_ms INTEGER NOT NULL, confidence TEXT NOT NULL,
    basis TEXT NOT NULL, app TEXT, service INTEGER, hits INTEGER NOT NULL DEFAULT 1);
CREATE INDEX IF NOT EXISTS ix_learning_alert_scope ON learning_alerts(variant,scope,start_ms);
CREATE TABLE IF NOT EXISTS learning_alert_flows(
    alert INTEGER PRIMARY KEY REFERENCES learning_alerts(id) ON DELETE CASCADE,
    flow INTEGER NOT NULL REFERENCES network_events(id) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS learning_exposure(
    minute INTEGER PRIMARY KEY, syn_singles INTEGER NOT NULL, ssh INTEGER NOT NULL,
    smb INTEGER NOT NULL, rdp INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS learning_fast_windows(
    flow INTEGER PRIMARY KEY REFERENCES network_events(id) ON DELETE CASCADE,
    start_ms INTEGER NOT NULL, end_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS learning_reviews(
    id INTEGER PRIMARY KEY, reviewed_ms INTEGER NOT NULL, start_ms INTEGER NOT NULL, end_ms INTEGER NOT NULL,
    verdict TEXT NOT NULL, minutes INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS learning_exports(
    id INTEGER PRIMARY KEY, created_ms INTEGER NOT NULL, sha256 TEXT NOT NULL, minutes INTEGER NOT NULL);
"""
GOOD = "analyzed=1 AND observed_ms=60000 AND issue IS NULL"
NORMAL = GOOD + " AND review='normal'"
TRUSTED = NORMAL + " AND suspect=0 AND packets>0"


def now_ms() -> int:
    """Wall clock used for ledger boundaries."""
    return time_ns() // 1_000_000


def location(settings: Settings) -> Path:
    """Never operate on the configured production database."""
    primary = settings.database.path.resolve()
    path = primary.parent / "learning" / "learning.db"
    if path.resolve() == primary or path.is_symlink():
        raise ValueError("Unsafe learning path")
    return path


def initialize(path: Path) -> None:
    """Refuse adoption of an existing unrelated SQLite file."""
    if path.exists():
        with connect(path, read_only=True) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE name='learning_state'").fetchone():
                raise ValueError("This is not a learning database")
    initialize_database(path)
    with connect(path) as db:
        db.executescript(SCHEMA)


def state(db: sqlite3.Connection) -> sqlite3.Row:
    """Read the single durable control record."""
    return db.execute("SELECT * FROM learning_state WHERE id=1").fetchone()


def _gap(db: sqlite3.Connection, start: int, end: int, reason: str) -> None:
    if end <= start:
        return
    prev = db.execute("SELECT * FROM learning_gaps ORDER BY id DESC LIMIT 1").fetchone()
    if prev and prev["reason"] == reason and prev["end_ms"] == start:
        db.execute("UPDATE learning_gaps SET end_ms=? WHERE id=?", (end, prev["id"]))
    else:
        db.execute("INSERT INTO learning_gaps(start_ms,end_ms,reason) VALUES(?,?,?)", (start, end, reason))


def begin(db: sqlite3.Connection, at: int, adapter: str, pid: int, birth: float, settings_hash: str) -> int:
    """Claim the next session under a writer lock. The offline interval earns no credit."""
    current = state(db)
    last = current["last_ms"]
    if last is not None:
        if at < last:
            raise ValueError("System clock behind the last sample")
        db.execute("UPDATE learning_sessions SET ended_ms=?,reason='interrupted' WHERE ended_ms IS NULL", (last,))
        _gap(db, last, at, "restart" if current["wanted"] else "paused")
    session = db.execute("""INSERT INTO learning_sessions(started_ms,adapter,collector_pid,birth,settings_hash)
        VALUES(?,?,?,?,?)""", (at, adapter, pid, birth, settings_hash)).lastrowid
    db.execute("""UPDATE learning_state SET wanted=1,session=?,last_ms=?,reason='warming_up',
        cursor_ms=COALESCE(cursor_ms,?),loss=0""", (session, at, at // MINUTE * MINUTE))
    return session


def record(db: sqlite3.Connection, session: int, at: int, max_gap: int, problem: str | None,
           losses: int = 0) -> None:
    """Credit consecutive healthy samples only, splitting exactly on UTC minute boundaries."""
    current = state(db)
    if current["session"] != session:
        raise RuntimeError("Collector no longer owns the session")
    start = current["last_ms"]
    if at < start:
        raise ValueError("Clock moved backwards")
    if at - start > max_gap:
        problem = "sleep_or_stall"
    elif losses > current["loss"]:
        problem = "capture_loss"
    elif not problem and current["reason"] not in ("ok", "recovering"):
        problem = "recovering"
    if problem:
        _gap(db, start, at, problem)
        if problem == "capture_loss":
            db.execute("""UPDATE learning_minutes SET issue='capture_loss'
                WHERE minute+60000>? AND minute<?""", (start-15_000, at))
    else:
        while start < at:
            minute = start // MINUTE * MINUTE
            stop = min(at, minute+MINUTE)
            db.execute("""INSERT INTO learning_minutes(minute,session,observed_ms) VALUES(?,?,?)
                ON CONFLICT(minute) DO UPDATE SET observed_ms=observed_ms+excluded.observed_ms,
                issue=CASE WHEN session!=excluded.session THEN 'restart' ELSE issue END""",
                (minute, session, stop-start))
            start = stop
    db.execute("UPDATE learning_state SET last_ms=?,reason=?,loss=?", (at, problem or "ok", losses))


def review(path: Path, start: int, end: int, verdict: str) -> int:
    """Apply an independent verdict to a closed half-open range. Suspicion is never erased."""
    if verdict not in {"normal", "exclude", "pending"} or not 0 <= start < end:
        raise ValueError("Invalid review range or verdict")
    with connect(path) as db, write_transaction(db):
        count = db.execute("""UPDATE learning_minutes SET review=? WHERE analyzed=1
            AND minute>=? AND minute+60000<=?""", (verdict, start, end)).rowcount
        if not count:
            raise ValueError("No finalized minutes in review range")
        db.execute("""INSERT INTO learning_reviews(reviewed_ms,start_ms,end_ms,verdict,minutes)
            VALUES(?,?,?,?,?)""", (now_ms(), start, end, verdict, count))
    return count


def periods(path: Path) -> list[dict]:
    """List contiguous review ranges without hiding quality, session or quarantine changes."""
    result = []
    with connect(path, read_only=True) as db:
        rows = db.execute(f"""SELECT minute,session,review,suspect,({GOOD}) AS complete,
            packets,matched,flows FROM learning_minutes WHERE analyzed=1 ORDER BY minute""")
        prior = None
        for row in rows:
            key = tuple(row[1:5])
            start = row["minute"]
            if key != prior or result[-1]["end_ms"] != start:
                result.append(dict(session=row["session"], start_ms=start,
                    utc=datetime.fromtimestamp(start/1000, timezone.utc).isoformat(),
                    review=row["review"], suspect=bool(row["suspect"]), complete=bool(row["complete"]),
                    packets=0, matched=0, flows=0))
                prior = key
            result[-1]["end_ms"] = start + MINUTE
            for field in ("packets", "matched", "flows"):
                result[-1][field] += row[field]
    return result


def report(path: Path, target_days: int) -> dict:
    """Separate alert burden from confirmed false alarms and reviewed baseline coverage."""
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        control = state(db)
        result = dict(db.execute(f"""SELECT COALESCE(SUM(observed_ms),0) AS monitored_ms,
            COUNT(*) AS minutes, COUNT(*) FILTER(WHERE {GOOD}) AS complete_minutes,
            COUNT(*) FILTER(WHERE {NORMAL}) AS reviewed_normal,
            COUNT(*) FILTER(WHERE {TRUSTED}) AS trusted_minutes,
            COUNT(*) FILTER(WHERE suspect) AS quarantined,
            COUNT(*) FILTER(WHERE analyzed=0) AS pending_analysis,
            TOTAL(flows) AS flows,TOTAL(packets) AS packets,TOTAL(bytes) AS bytes,TOTAL(matched) AS matched
            FROM learning_minutes""").fetchone())
        result.update(wanted=bool(control["wanted"]), last_ms=control["last_ms"],
                      status=control["reason"] if control["wanted"] or control["reason"] in
                      ("new", "disk_reserve", "target_reached") else "paused",
                      target_days=target_days, schema_version=VERSION,
                      sessions=db.execute("SELECT COUNT(*) FROM learning_sessions").fetchone()[0],
                      gaps=db.execute("SELECT COUNT(*) FROM learning_gaps").fetchone()[0])
        if result["wanted"] and now_ms() - (control["last_ms"] or 0) > 30_000:
            result["status"] = "stale"
        result["reviewed_24h"] = result["reviewed_normal"] >= 24*60
        result["trusted_7d"] = result["trusted_minutes"] >= 7*24*60
        result["conditions"] = [dict(r) for r in db.execute(f"""SELECT basis,service,COUNT(*) AS alerts,
            COUNT(*) FILTER(WHERE {NORMAL}) AS reviewed_false_alarms
            FROM learning_alerts a LEFT JOIN learning_minutes m ON m.minute=a.start_ms/60000*60000
            WHERE variant='current' AND basis IN ('repeated_scan','short_exchange')
            GROUP BY basis,service ORDER BY basis,service""")]
        result["inbound_tcp_buckets"] = dict(db.execute(f"""SELECT TOTAL(syn_singles) AS single_syn,
            TOTAL(ssh) AS ssh,TOTAL(smb) AS smb,TOTAL(rdp) AS rdp
            FROM learning_exposure JOIN learning_minutes USING(minute) WHERE {GOOD}""").fetchone())
        rows = db.execute(f"""SELECT a.variant,a.detector,COUNT(*) AS alerts,
            COUNT(*) FILTER(WHERE {NORMAL}) AS false_alarms
            FROM learning_alerts a LEFT JOIN learning_minutes m ON m.minute=a.start_ms/60000*60000
            GROUP BY a.variant,a.detector ORDER BY a.variant,a.detector""")
        counts = {(r["variant"], r["detector"]): (r["alerts"], r["false_alarms"]) for r in rows}
        reviewed = result["reviewed_normal"]
        result["rules"] = []
        for variant, detectors in (("current", DETECTORS), ("without_additions", COMPARED)):
            for detector in detectors:
                alerts, false = counts.get((variant, detector), (0, 0))
                result["rules"].append(dict(variant=variant, detector=detector, alerts=alerts,
                    false_alarms=false if reviewed else None, per_normal_hour=false*60/reviewed if reviewed else None))
        return result


def export(path: Path) -> Path:
    """Write an immutable versioned JSONL snapshot, excluding unreviewed and suspect minutes."""
    with connect(path) as db, write_transaction(db):
        db.execute("BEGIN IMMEDIATE")
        rows = db.execute(f"""SELECT m.minute,m.flows,m.packets,m.bytes,m.upload,m.download,
            m.matched,m.peers,m.ports,m.apps,s.settings_hash FROM learning_minutes m
            JOIN learning_sessions s ON s.id=m.session WHERE {TRUSTED} ORDER BY minute""")
        first = rows.fetchone()
        if first is None:
            raise ValueError("No trusted, reviewed normal minutes available")
        stamp = now_ms()
        output = path.parent / f"normal-v{VERSION}-{stamp}.jsonl"
        digest = hashlib.sha256()
        with output.open("xb") as stream:
            for count, row in enumerate(chain([first], rows), 1):
                sample = dict(row, version=VERSION)
                sample["apps"] = json.loads(sample["apps"])
                line = (json.dumps(sample, sort_keys=True, allow_nan=False)+"\n").encode()
                digest.update(line)
                stream.write(line)
        db.execute("INSERT INTO learning_exports(created_ms,sha256,minutes) VALUES(?,?,?)",
                   (stamp, digest.hexdigest(), count))
    LOG.info("Exported %d trusted learning minutes", count)
    return output
