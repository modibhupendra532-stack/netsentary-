"""Local fleet ledger and strict, file-based exchange of aggregate network minutes."""

import json
from pathlib import Path
import platform
import re
import sqlite3
from uuid import uuid4

from . import fleet_intel as intel, incidents, learning
from .database import connect
from .settings import Settings

MINUTE, DAY = learning.MINUTE, intel.DAY
LIFETIME = 30*DAY
MAX_DEVICES = 100
SCHEMA = """
CREATE TABLE IF NOT EXISTS fleet_identity(id INTEGER PRIMARY KEY CHECK(id=1), node TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS fleet_nodes(node TEXT PRIMARY KEY, system TEXT, source TEXT,
    enabled INTEGER, updated_ms INTEGER, enrolled_ms INTEGER);
CREATE TABLE IF NOT EXISTS fleet_minutes(node TEXT REFERENCES fleet_nodes(node), minute INTEGER,
    session INTEGER, packets INTEGER, sent INTEGER, received INTEGER, flows INTEGER, stages TEXT,
    coverage TEXT, hits TEXT, PRIMARY KEY(node,minute)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ix_fleet_time ON fleet_minutes(minute);
CREATE TABLE IF NOT EXISTS fleet_audit(id INTEGER PRIMARY KEY, node TEXT, at_ms INTEGER,
    action TEXT, fingerprint TEXT, added INTEGER);
CREATE TABLE IF NOT EXISTS fleet_worker(id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT,
    heartbeat INTEGER, state TEXT);
"""
COVERAGE = {"not_configured","checked","outside_validity","incomplete","limited","expired",
            "not_yet_valid","counters_only"}
FIELDS = {"minute","session","packets","sent","received","flows","stages","coverage","hits"}


def location(primary: Path) -> Path:
    """Keep central state outside the collector, operator receipts and training ledgers."""
    path = primary.with_name(primary.name+".fleet.db")
    if path.is_symlink() or path.resolve()==primary.resolve():
        raise ValueError("Unsafe fleet location")
    return path


def initialize(primary: Path) -> str:
    """Create a random installation reference independent of host identifiers."""
    path = location(primary)
    path.parent.mkdir(exist_ok=True,parents=True)
    with connect(path) as db:
        if (db.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone() and
                not db.execute("SELECT 1 FROM sqlite_master WHERE name='fleet_identity'").fetchone()):
            raise ValueError("Not a fleet ledger")
        db.executescript("BEGIN IMMEDIATE;"+SCHEMA)
        db.execute("INSERT OR IGNORE INTO fleet_identity VALUES(1,?)",(uuid4().hex,))
        return db.execute("SELECT node FROM fleet_identity").fetchone()[0]


def encoded(doc: dict) -> bytes:
    """Use canonical UTF-8 for deterministic local receipts."""
    return json.dumps(doc,sort_keys=True,separators=(",",":"),allow_nan=False).encode()


def validate(doc: dict, now: int) -> None:
    """Fail closed on free text, private fields, invalid ranges, clock skew or missing data."""
    if (type(doc) is not dict or set(doc)!={"schema","node","system","source","created_ms","minutes"}
            or doc["schema"]!="netsentry-fleet-1" or type(doc["node"]) is not str
            or not re.fullmatch("[0-9a-f]{32}",doc["node"])
            or doc["system"] not in ("Windows","Linux","Darwin")
            or doc["source"] not in ("learning","counters")
            or type(doc["created_ms"]) is not int or not now-LIFETIME < doc["created_ms"] <= now+MINUTE
            or type(doc["minutes"]) is not list or not 1 <= len(doc["minutes"]) <= 1440):
        raise ValueError("Invalid fleet envelope")
    previous = now-LIFETIME
    portable = doc["source"]=="counters"
    for row in doc["minutes"]:
        if (type(row) is not dict or set(row)!=FIELDS
                or any(type(row[k]) is not int or not 0 <= row[k] < 2**53
                       for k in ("minute","session","packets","sent","received"))
                or not row["session"] or row["minute"]%MINUTE
                or not previous < row["minute"] < doc["created_ms"]//MINUTE*MINUTE
                or row["minute"]+MINUTE > now or type(row["coverage"]) is not str
                or row["coverage"] not in COVERAGE or portable != (row["coverage"]=="counters_only")
                or type(row["stages"]) is not list or type(row["hits"]) is not list
                or any(type(s) is not str or s not in incidents.STAGES for s in row["stages"])
                or row["stages"] != sorted(set(row["stages"])) or len(row["hits"])>64):
            raise ValueError("Invalid fleet minute")
        if portable:
            if row["flows"] is not None or row["stages"] or row["hits"]:
                raise ValueError("Counter-only sources cannot claim event evidence")
        elif type(row["flows"]) is not int or not 0 <= row["flows"] <= row["packets"]:
            raise ValueError("Invalid flow count")
        seen = set()
        for hit in row["hits"]:
            if (type(hit) is not list or len(hit)!=2 or type(hit[0]) is not str
                    or not re.fullmatch("[a-f0-9]{64}",hit[0]) or type(hit[1]) is not bool
                    or row["coverage"]!="checked" or hit[0] in seen):
                raise ValueError("Invalid intelligence evidence")
            seen.add(hit[0])
        previous = row["minute"]


def envelope(node: str, source: str, now: int, rows: list) -> dict:
    """Build a versioned, privacy-limited fleet export."""
    doc = dict(schema="netsentry-fleet-1", node=node, system=platform.system(),
               source=source, created_ms=now, minutes=rows)
    validate(doc,now)
    return doc


def snapshot(cfg: Settings, window: int = 60) -> dict:
    """Read completed minutes and matching event stages under one SQLite snapshot."""
    if type(window) is not int or not 1 <= window <= 1440:
        raise ValueError("Select a window of 1 to 1440 minutes")
    primary = cfg.database.path
    feed = intel.load(primary)
    now = learning.now_ms()
    end = now//MINUTE*MINUTE
    start = end-window*MINUTE
    items = []
    with connect(learning.location(cfg),read_only=True) as db:
        db.execute("BEGIN")
        stages = {}
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='incident_events'").fetchone():
            for t, stage in db.execute("""SELECT at_ms,stage FROM incident_events
                WHERE source='rule' AND at_ms>=? AND at_ms<?""",(start,end)):
                if stage in incidents.STAGES:
                    stages.setdefault(t//MINUTE*MINUTE,set()).add(stage)
        for row in db.execute(f"""SELECT minute,session,packets,upload,download,flows
                 FROM learning_minutes WHERE {learning.GOOD} AND review!='exclude'
                 AND minute>=? AND minute<? ORDER BY minute""",
                              (start,end)):
            at,session,packets,sent,received,flows = row
            coverage,hits = intel.matches(db,at,flows,feed,now)
            items.append(dict(minute=at,session=session,packets=packets,sent=sent,received=received,
                              flows=flows,stages=sorted(stages.get(at,())),coverage=coverage,hits=hits))
    if not items:
        raise ValueError("No complete network minutes in this window")
    return envelope(initialize(primary),"learning",now,items)


def _audit(db: sqlite3.Connection, node: str, action: str, now: int,
           fingerprint: str | None = None, added: int = 0) -> None:
    db.execute("INSERT INTO fleet_audit(node,at_ms,action,fingerprint,added) VALUES(?,?,?,?,?)",
               (node,now,action,fingerprint,added))
    db.execute("DELETE FROM fleet_audit WHERE id<=(SELECT MAX(id)-4096 FROM fleet_audit)")


def ingest(primary: Path, doc: dict, *, local: bool = False, enroll: bool = False) -> dict:
    """Pin each node to its platform and measurement type. Never double count overlapping reports."""
    now = learning.now_ms()
    validate(doc,now)
    node = doc["node"]
    if local != (node==initialize(primary)):
        raise ValueError("Local and imported identities must be distinct")
    added = updated = 0
    with connect(location(primary)) as db:
        db.execute("BEGIN IMMEDIATE")
        existing = db.execute("SELECT * FROM fleet_nodes WHERE node=?",(node,)).fetchone()
        if existing is None:
            if not local and not enroll:
                raise ValueError("Explicit enrollment required")
            occupied = db.execute("SELECT count(*) FROM fleet_nodes WHERE node != "
                                  "(SELECT node FROM fleet_identity)").fetchone()[0]
            if not local and occupied >= MAX_DEVICES-1:
                raise ValueError("Fleet capacity reached")
            db.execute("INSERT INTO fleet_nodes VALUES(?,?,?,1,?,?)",
                       (node,doc["system"],doc["source"],now,now))
            _audit(db,node,"enroll",now)
        elif not existing["enabled"] or (existing["system"],existing["source"]) != (doc["system"],doc["source"]):
            raise ValueError("Suspended or incompatible endpoint")
        for row in doc["minutes"]:
            at = row["minute"]
            values = (row["session"],row["packets"],row["sent"],row["received"],row["flows"],
                      json.dumps(row["stages"]),row["coverage"],json.dumps(row["hits"]))
            old = db.execute("SELECT * FROM fleet_minutes WHERE node=? AND minute=?",(node,at)).fetchone()
            if old is None:
                db.execute("INSERT INTO fleet_minutes VALUES(?,?,?,?,?,?,?,?,?,?)",(node,at,*values))
                added += 1
            elif old[2:7] != values[:5]:
                raise ValueError("Conflicting minute. Import discarded")
            elif old[7:] != values[5:]:
                # Late stages are additive. Never erase a previously verified match when raw data expire.
                stages = sorted(set(json.loads(old["stages"])) | set(row["stages"]))
                hits = dict(json.loads(old["hits"]))
                for key, linked in row["hits"]:
                    hits[key] = hits.get(key,False) or linked
                if len(hits)>64:
                    raise ValueError("Too many matches for one minute")
                coverage = "checked" if "checked" in (old["coverage"],row["coverage"]) else row["coverage"]
                new = (json.dumps(stages),coverage,json.dumps(sorted(hits.items())))
                if old[7:] != new:
                    db.execute("UPDATE fleet_minutes SET stages=?,coverage=?,hits=? WHERE node=? AND minute=?",
                               (*new,node,at))
                    updated += 1
        db.execute("DELETE FROM fleet_minutes WHERE minute<=?",(now-LIFETIME,))
        if added or updated:
            db.execute("UPDATE fleet_nodes SET updated_ms=? WHERE node=?",(now,node))
            _audit(db,node,"sync" if local else "import",now,intel.digest(encoded(doc)),added)
    return dict(node=node,added=added,updated=updated,unchanged=len(doc["minutes"])-added-updated)


def manage(primary: Path, node: str, enabled: bool) -> None:
    """Suspend or resume an enrolled remote source without deleting history or controlling its host."""
    if type(enabled) is not bool or not location(primary).is_file():
        raise ValueError("Unknown fleet or invalid action")
    with connect(location(primary)) as db:
        db.execute("BEGIN IMMEDIATE")
        if node == db.execute("SELECT node FROM fleet_identity").fetchone()[0]:
            raise ValueError("Cannot suspend local monitoring through fleet controls")
        if not db.execute("UPDATE fleet_nodes SET enabled=? WHERE node=?",(int(enabled),node)).rowcount:
            raise ValueError("Unknown endpoint")
        _audit(db,node,"resume" if enabled else "suspend",learning.now_ms())


def export(cfg: Settings, target: Path, window: int) -> dict:
    """Write only an explicitly requested new file. This command performs no transfer."""
    doc = snapshot(cfg, window)
    return write_export(doc,target)


def write_export(doc: dict, target: Path) -> dict:
    """Validate the complete envelope before publishing an operator-selected local file."""
    validate(doc,learning.now_ms())
    raw = encoded(doc)
    if len(raw)>intel.LIMIT:
        raise ValueError("Use a shorter export window")
    with target.open("xb") as stream:
        stream.write(raw)
    return dict(node=doc["node"],sha256=intel.digest(raw),minutes=len(doc["minutes"]))
