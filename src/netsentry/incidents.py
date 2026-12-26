"""Local multi-stage investigation across learning, endpoint and basic alert sessions."""

import hashlib
import logging
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from . import learning, memory
from .database import connect, write_transaction
from .severity import severity_for

LOG = logging.getLogger(__name__)
DAY, HOUR, MINUTE = memory.DAY, learning.HOUR, learning.MINUTE
IDLE = 2*DAY
CLOSURES = ("benign", "resolved", "inconclusive")
# ATT&CK references are hypotheses for review, never inferred execution of a technique.
TECHNIQUES = {"port_scan":"T1046", "slow_scan":"T1046", "slow_discovery":"T1046",
              "udp_scan":"T1046", "brute_force":"T1110", "slow_authentication":"T1110",
              "repeated_failures":"T1110", "lateral_movement":"T1021", "slow_lateral":"T1021"}
STAGES = {
    "discovery": ("port_scan", "udp_scan", "slow_scan", "slow_discovery", "contact_pattern"),
    "access": ("brute_force", "slow_authentication", "repeated_failures", "peer_success_after_failures"),
    "process": ("process_trend", "office_child_interpreter", "unusual_image_location", "process_anomaly"),
    "privilege": ("admin_group_change", "protection_disabled", "audit_policy", "privileged_resource_review"),
    "resource": ("sensitive_write", "sensitive_change", "repeated_resource", "metadata_changed"),
    "movement": ("slow_lateral", "lateral_movement"),
    "communication": ("recurring_external", "c2_beaconing", "dns_tunneling"),
    "transfer": ("gradual_upload", "data_exfiltration"),
    "protection": ("threat_detected",),
}
STAGE = {kind: stage for stage, kinds in STAGES.items() for kind in kinds}
SCHEMA = """
CREATE TABLE IF NOT EXISTS incident_cases(
    id INTEGER PRIMARY KEY AUTOINCREMENT, first_ms INTEGER NOT NULL, last_ms INTEGER NOT NULL,
    score INTEGER NOT NULL DEFAULT 0, confidence TEXT NOT NULL DEFAULT 'low',
    severity TEXT NOT NULL DEFAULT 'low', stages INTEGER NOT NULL DEFAULT 0,
    closed_ms INTEGER, resolution TEXT);
CREATE TABLE IF NOT EXISTS incident_events(
    id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES incident_cases(id) ON DELETE CASCADE,
    fingerprint TEXT NOT NULL UNIQUE, at_ms INTEGER NOT NULL, source TEXT NOT NULL, kind TEXT NOT NULL,
    stage TEXT NOT NULL, weight INTEGER NOT NULL, actor TEXT, parent TEXT, account TEXT, peer TEXT,
    session TEXT, prior_id INTEGER REFERENCES incident_events(id) ON DELETE SET NULL, relation TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_incident_time ON incident_events(at_ms);
CREATE INDEX IF NOT EXISTS ix_incident_case ON incident_events(case_id,at_ms);
CREATE TABLE IF NOT EXISTS incident_state(
    id INTEGER PRIMARY KEY CHECK(id=1), end_ms INTEGER NOT NULL, checked_ms INTEGER NOT NULL,
    endpoint_status TEXT NOT NULL, basic_status TEXT NOT NULL);
"""


@dataclass(frozen=True, slots=True)
class Signal:
    """A stable source reference and optional ledger-local aliases. No free-form event content."""

    source: str
    key: str
    at: int
    kind: str
    weight: int
    actor: str | None = None
    parent: str | None = None
    account: str | None = None
    peer: str | None = None
    session: str | None = None


def _relationship(event: Signal, old: sqlite3.Row) -> tuple[int, str]:
    """Return the strongest compatible identity link within its own time window."""
    gap = event.at-old["at_ms"]
    if not 0 <= gap <= IDLE:
        return 0, ""
    if event.parent and event.parent == old["actor"]:
        return 5, "parent_child"
    if event.account and old["account"] and event.account != old["account"]:
        return 0, ""
    if event.actor and event.actor == old["actor"]:
        return 5, "process_lifetime"
    if event.session and event.session == old["session"] and gap <= DAY:
        if event.source in ("ml","rule","slow") and old["source"] in ("ml","rule","slow"):
            return (3, "directed_pair") if gap <= 30*MINUTE else (0, "")
        return 4, "session"
    if event.session and old["session"] and event.session != old["session"]:
        return 0, ""
    if event.actor and old["actor"] and event.actor != old["actor"]:
        return 0, ""
    if event.account and event.account == old["account"] and gap <= 30*MINUTE:
        return 3, "account"
    if event.peer and event.peer == old["peer"] and gap <= 15*MINUTE:
        return 2, "peer"
    return 0, ""


def _rescore(db: sqlite3.Connection, case: int) -> None:
    """Escalate on distinct stages and independent sources. Repeat counts add no points."""
    rows = db.execute("SELECT * FROM incident_events WHERE case_id=? ORDER BY at_ms,id", (case,)).fetchall()
    stages = len({r["stage"] for r in rows})
    sources = len({r["source"] for r in rows})
    strong = any(r["relation"] in ("parent_child", "process_lifetime", "session") for r in rows)
    confidence = ("high" if stages >= 3 and sources >= 2 and strong else
                  "moderate" if stages >= 2 and (strong or sources >= 2) else "low")
    score = min(100, max(r["weight"] for r in rows) + min(30, 10*(stages-1)) +
                (5 if sources >= 2 and stages >= 2 else 0))
    db.execute("""UPDATE incident_cases SET first_ms=?,last_ms=?,score=?,confidence=?,severity=?,
        stages=? WHERE id=?""", (rows[0]["at_ms"],rows[-1]["at_ms"],score,confidence,severity_for(score),
                                  stages,case))


def ingest(path: Path, signals: list[Signal], end: int, *, endpoint_status: str = "unknown",
           basic_status: str = "unknown") -> int:
    """Atomically link events before an exclusive boundary and expire idle cases."""
    if not path.is_file() or end <= 0:
        raise ValueError("Missing learning ledger or cutoff")
    added = 0
    with connect(path) as db, write_transaction(db):
        learning.state(db)
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='incident_state'").fetchone():
            db.executescript(SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        previous = db.execute("SELECT end_ms FROM incident_state").fetchone()
        if previous and end < previous[0]:
            raise ValueError("Incident cutoff moved backwards")
        changed = set()
        for e in sorted(signals, key=lambda s: (s.at, s.source, s.key)):
            if not end-7*DAY <= e.at < end:
                continue
            if (e.kind not in STAGE or e.source not in ("rule","session","endpoint","ml","slow")
                    or not e.key or not 0 <= e.weight <= 100
                    or any(x is not None and (len(x) != 32 or any(c not in "0123456789abcdef" for c in x))
                           for x in (e.actor,e.parent,e.account,e.peer,e.session))):
                raise ValueError("Invalid incident signal")
            # SQLite can reuse source row IDs after retention deletes the highest row.
            key = (e.source,e.key,e.at if e.source in ("endpoint","rule","session") else None)
            token = hashlib.sha256(repr(key).encode()).hexdigest()
            if db.execute("SELECT 1 FROM incident_events WHERE fingerprint=?", (token,)).fetchone():
                continue
            candidates = db.execute("""SELECT e.* FROM incident_events e JOIN incident_cases c
                ON e.case_id=c.id WHERE c.closed_ms IS NULL AND e.at_ms BETWEEN ? AND ?
                AND (actor IN (?,?) OR account=? OR peer=? OR session=?) ORDER BY e.at_ms DESC,e.id DESC""",
                (e.at-IDLE,e.at,e.actor,e.parent,e.account,e.peer,e.session))
            best, case, prior, relation = 0, None, None, "initial"
            for row in candidates:
                rank, reason = _relationship(e,row)
                if rank > best:
                    best,case,prior,relation = rank,row["case_id"],row["id"],reason
                    if rank == 5:
                        break
            if case is None:
                case = db.execute("INSERT INTO incident_cases(first_ms,last_ms) VALUES(?,?)",(e.at,e.at)).lastrowid
            db.execute("""INSERT INTO incident_events(case_id,fingerprint,at_ms,source,kind,stage,
                weight,actor,parent,account,peer,session,prior_id,relation) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (case,token,e.at,e.source,e.kind,STAGE[e.kind],e.weight,e.actor,e.parent,e.account,
                 e.peer,e.session,prior,relation))
            changed.add(case)
            added += 1
        for case in changed:
            _rescore(db,case)
        db.execute("""UPDATE incident_cases SET closed_ms=?,resolution='idle'
                      WHERE closed_ms IS NULL AND last_ms<?""", (end,end-IDLE))
        db.execute("DELETE FROM incident_cases WHERE closed_ms<?", (end-30*DAY,))
        db.execute("INSERT OR REPLACE INTO incident_state VALUES(1,?,?,?,?)",
                   (end, learning.now_ms(), endpoint_status, basic_status))
    return added


def _host(path: Path | None, salt: bytes, start: int, end: int) -> tuple:
    """Bridge observed PID plus birth to learning aliases. Bare audit PIDs are never identities."""
    if not path or not path.is_file():
        return [], {}, "unavailable"
    children, signals = {}, []
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        owner = db.execute("SELECT last_ms,status FROM endpoint_control").fetchone()
        status = owner["status"] if owner and (owner["last_ms"] or 0) >= end-3*MINUTE else "stale"
        if status == "running" and db.execute("SELECT 1 FROM endpoint_health WHERE status!='ok'").fetchone():
            status = "partial"
        actors = {r[0]: memory._key(salt,"process",r[1],r[2]) for r in db.execute("""
            SELECT actor,record,at_ms FROM endpoint_events WHERE source='processes'
            AND at_ms>=? AND at_ms<? AND actor IS NOT NULL""", (end-7*DAY,end))}
        parents = {}
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='endpoint_parents'").fetchone():
            parents = dict(db.execute("SELECT actor,parent FROM endpoint_parents WHERE at_ms<?", (end,)))
        for row in db.execute("""SELECT id,at_ms,signal,actor,account,session,peer FROM endpoint_events
                                 WHERE at_ms>=? AND at_ms<? ORDER BY at_ms,id""", (end-7*DAY,end)):
            actor = actors.get(row["actor"])
            parent = actors.get(parents.get(row["actor"]))
            if actor:
                children[actor] = (parent,row["account"])
            kind = row["signal"]
            if kind in STAGE and row["at_ms"] >= start:
                signals.append(Signal("endpoint",str(row["id"]),row["at_ms"],kind,
                    70 if kind in ("threat_detected","protection_disabled","admin_group_change") else 40,
                    actor,parent,row["account"],row["peer"],None if actor else row["session"]))
    return signals, children, status


def _basic(path: Path | None, start: int, end: int, salt: bytes) -> tuple[list, str]:
    """Import existing basic source sessions without writing to the primary alert database."""
    if not path or not path.is_file():
        return [], "unavailable"
    events = []
    with connect(path, read_only=True) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='session_events'").fetchone():
            return [], "legacy_schema"
        for key, at, kind, risk, alert, ip in db.execute("""SELECT session_key,ts,event_type,risk,
                alert_id,src_ip FROM session_events WHERE ts>=? AND ts<? ORDER BY ts,alert_id""", (start,end)):
            if kind in STAGE:
                events.append(Signal("session",str(alert),at,kind,round(risk),
                                     session=memory._key(salt,"basic_session",key),
                                     peer=memory._key(salt,"destination",ip)))
    return events, "ok"


def refresh(path: Path, endpoint_path: Path | None, primary: Path | None, ml: dict, extended: dict) -> int:
    """Join independent finalized evidence. A missing optional source does not stop collection."""
    end = extended["end_ms"]
    with connect(path,read_only=True) as db:
        db.execute("BEGIN")
        salt = db.execute("SELECT salt FROM memory_settings").fetchone()[0]
        start = end-7*DAY
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='incident_state'").fetchone():
            last = db.execute("SELECT end_ms FROM incident_state").fetchone()
            if last:
                start = max(start,last[0]-HOUR)
        try:
            signals, children, host_status = _host(endpoint_path,salt,start,end)
        except (OSError,sqlite3.Error):
            LOG.warning("Endpoint incident source unavailable")
            signals, children, host_status = [], {}, "unavailable"
        try:
            basic, basic_status = _basic(primary,start,end,salt)
            signals.extend(basic)
        except (OSError,sqlite3.Error):
            LOG.warning("Basic session source unavailable")
            basic_status = "unavailable"
        scan_pairs = {}
        for row in db.execute(f"""SELECT a.id,a.start_ms,a.detector,a.confidence,n.direction,n.src_ip,
            n.dst_ip,p.pid,p.process_start_ms FROM learning_alerts a
            JOIN learning_minutes l ON l.minute=a.start_ms/{MINUTE}*{MINUTE}
            LEFT JOIN learning_alert_flows h ON h.alert=a.id
            LEFT JOIN network_events n ON n.id=h.flow
            LEFT JOIN correlated_events c ON c.network_event_id=n.id
            LEFT JOIN process_events p ON p.id=c.process_event_id
            WHERE a.variant='current' AND a.start_ms>=? AND a.start_ms<?
            AND l.analyzed=1 AND l.issue IS NULL AND l.observed_ms=60000 AND l.review!='exclude'""",
            (start,end)):
            if row[2] not in STAGE:
                continue
            actor = memory._key(salt,"process",row[7],row[8]) if row[7] and row[8] else None
            parent, account = children.get(actor,(None,None))
            ip = row[5] if row[4] == "inbound" else row[6]
            peer = memory._key(salt,"destination",ip) if ip else None
            pair = memory._key(salt,"tcp_pair",row[5],row[6]) if row[5] and row[6] else None
            if pair:
                scan_pairs[memory._key(salt,"pair_scan",row[4],row[5],row[6])] = (pair,peer)
            signals.append(Signal("rule",str(row[0]),row[1],row[2],
                                  {"high":75,"moderate":55}.get(row[3],35),actor,parent,account,peer,pair))
    for flag in ml.get("flags", []):
        if flag["scope"] != "process":
            continue
        actor = flag["subject"]
        parent, account = children.get(actor,(None,None))
        signals.append(Signal("ml",f"{actor}-{flag['minute_ms']}",flag["minute_ms"],
                              "process_anomaly",35,actor,parent,account))
    for link in ml.get("links", []):
        if link["relation"] == "direct":
            signals.append(Signal("ml",f"{link['pair']}-{link['minute_ms']}",link["minute_ms"],
                                  "contact_pattern",45,session=link["pair"]))
    for row in extended["findings"]:
        kind, key = row["kind"],row["subject"]
        actor = key if kind in ("process_trend","slow_lateral","recurring_external") else None
        parent, account = children.get(actor,(None,None))
        if kind in ("repeated_resource","privileged_resource_review"):
            account = key
        peer = row["evidence"].get("peer") or (key if kind == "gradual_upload" else None)
        session = None
        if kind == "slow_discovery":
            session,peer = scan_pairs.get(key,(key,None))
        elif kind == "slow_authentication":
            scope = row["evidence"].get("identity_scope")
            if scope == "account":
                account = key
            elif scope == "peer":
                peer = key
        ref = (kind,key,row["evidence"].get("peer"),row["evidence"].get("resource"),row["last_ms"]//HOUR)
        signals.append(Signal("slow",repr(ref),row["last_ms"],kind,row["score"],actor,parent,account,peer,session))
    return ingest(path, signals, end, endpoint_status=host_status, basic_status=basic_status)


def close(path: Path, case: int, resolution: str) -> None:
    """Close an open case exactly once, retaining its evidence and an allowlisted disposition."""
    if resolution not in CLOSURES or not path.is_file():
        raise ValueError("Invalid incident closure")
    with connect(path) as db, write_transaction(db):
        changed = db.execute("""UPDATE incident_cases SET closed_ms=?,resolution=?
                             WHERE id=? AND closed_ms IS NULL""", (learning.now_ms(),resolution,case))
        if not changed.rowcount:
            raise ValueError("Incident absent or already closed")


def report(path: Path, case: int | None = None, *, history: bool = False) -> dict:
    """List the latest cases or return one timeline with local relationship references."""
    if not path.is_file():
        return {"status":"waiting"}
    with connect(path,read_only=True) as db:
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='incident_state'").fetchone():
            return {"status":"waiting"}
        state = db.execute("SELECT * FROM incident_state").fetchone()
        if state is None:
            return {"status":"waiting"}
        result = dict(state)
        result["status"] = "ok"
        if case is None:
            where = "closed_ms IS NOT NULL" if history else "closed_ms IS NULL"
            result["cases"] = [dict(row) for row in db.execute(
                f"SELECT * FROM incident_cases WHERE {where} ORDER BY last_ms DESC,id DESC LIMIT 100")]
        else:
            item = db.execute("SELECT * FROM incident_cases WHERE id=?", (case,)).fetchone()
            if not item:
                raise ValueError("Unknown incident")
            result["case"] = dict(item)
            timeline = []
            for row in db.execute("""SELECT id,at_ms,source,stage,kind,relation,prior_id,weight,
                    substr(actor,1,12) actor,substr(account,1,12) account,substr(peer,1,12) peer
                    FROM incident_events WHERE case_id=? ORDER BY at_ms,id""", (case,)):
                timeline.append(dict(row, technique=TECHNIQUES.get(row["kind"])))
            result["timeline"] = timeline
            result["progression"] = [row["stage"] for i,row in enumerate(timeline)
                                     if not i or timeline[i-1]["stage"] != row["stage"]]
    return result
