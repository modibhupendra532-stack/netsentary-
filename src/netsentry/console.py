"""Read-only dashboard queries and a separate, evidence-bound review journal."""

import hashlib
import json
import logging
from pathlib import Path
import sqlite3

from . import advanced_risk, learning
from .database import connect
from .health import health_report

LOG = logging.getLogger(__name__)
VERDICTS = ("False positive", "Confirmed", "Unsure")
COUNTERS = ("queue_depth", "queue_capacity", "queue_waits", "queue_drops", "driver_drops",
            "received_packets", "stored_packets", "disconnects")
WINDOWS = {"1 hour": (1, 1), "24 hours": (24, 15), "7 days": (168, 60), "30 days": (720, 360)}


def has_table(db: sqlite3.Connection, name: str) -> bool:
    """Recognize archives that predate one of the optional components."""
    return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def components(path: Path, now: int) -> list[dict]:
    """Expose only known counters. An unavailable measurement must stay unknown."""
    with connect(path, read_only=True) as db:
        if not has_table(db, "component_heartbeat"):
            return []
    rows = []
    for item in health_report(path, now_ms=now):
        row = dict(component=item.component, at_ms=item.ts, status=item.status if item.ts <= now else "CLOCK")
        try:
            detail = json.loads(item.detail or "{}")
        except ValueError:
            LOG.warning("Invalid heartbeat counters")
            detail = {}
        for key in COUNTERS:
            value = detail.get(key) if isinstance(detail, dict) else None
            row[key] = value if type(value) is int and value >= 0 else None
        rows.append(row)
    return rows


def adapters(path: Path) -> list[str]:
    """Include retained adapters as well as idle capture workers."""
    with connect(path, read_only=True) as db:
        names = {r[0] for r in db.execute("SELECT DISTINCT interface FROM network_events")}
        if has_table(db, "component_heartbeat"):
            names.update(r[0][8:] for r in db.execute(
                "SELECT component FROM component_heartbeat WHERE component LIKE 'capture:%'"))
    return sorted(filter(None, names))


def flows(path: Path, adapter: str | None = None, *, term: str = "", direction: str = "All",
          port: int = 0, event_id: int = 0, since: int = 0, limit: int = 50, skip: int = 0,
          supporting: list[int] | None = None) -> list[dict]:
    """Seek newest matches first. Select only network and process metadata for display."""
    filters, args = [], []
    if supporting is not None:
        if not supporting:
            return []
        ids = supporting[-16:]
        filters.append("n.id IN (" + ",".join("?" for _ in ids) + ")")
        args.extend(ids)
    for value, clause in ((adapter, "n.interface=?"), (event_id, "n.id=?"), (since, "n.last_seen_ms>=?"),
                          (direction if direction != "All" else None, "COALESCE(n.direction,'unknown')=?")):
        if value:
            filters.append(clause)
            args.append(value)
    if port:
        filters.append("(n.src_port=? OR n.dst_port=?)")
        args.extend((port, port))
    if term:
        filters.append("""instr(lower(n.host_id || ' ' || n.src_ip || ' ' || n.dst_ip || ' ' ||
            n.protocol || ' ' || COALESCE(p.process_name,'')),?)>0""")
        args.append(term.strip().lower())
    where = " WHERE " + " AND ".join(filters) if filters else ""
    with connect(path, read_only=True) as db:
        columns = {r[1] for r in db.execute("PRAGMA table_info(correlated_events)")}
        reason = "COALESCE(c.match_reason,'pending')" if "match_reason" in columns else "'legacy'"
        confidence = "COALESCE(c.identity_confidence,'none')" if "identity_confidence" in columns else "'unknown'"
        replies = "n.reply_count" if any(r[1]=="reply_count" for r in db.execute(
            "PRAGMA table_info(network_events)")) else "NULL"
        sql = f"""SELECT n.id,n.host_id,n.interface,n.first_seen_ms,n.last_seen_ms,n.src_ip,n.src_port,
            n.dst_ip,n.dst_port,n.protocol,n.direction,n.packet_count,n.byte_count,n.tcp_flags,
            {replies} AS reply_count,p.pid,p.process_name,p.process_start_ms,
            {reason} AS match_reason,{confidence} AS identity_confidence
            FROM network_events n LEFT JOIN correlated_events c ON c.id=(
                SELECT MIN(other.id) FROM correlated_events other WHERE other.network_event_id=n.id)
            LEFT JOIN process_events p ON p.id=c.process_event_id""" + where
        return [dict(r) for r in db.execute(sql + " ORDER BY n.last_seen_ms DESC,n.id DESC LIMIT ? OFFSET ?",
                                            (*args, min(500, limit), skip))]


def traffic(path: Path, adapter: str | None, now: int) -> dict:
    """Read just the last completed and current UTC minute for the live tiles."""
    minute = now - now % learning.MINUTE
    scope = " AND interface=?" if adapter else ""
    args = (adapter,) if adapter else ()
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        last = db.execute("SELECT MAX(last_seen_ms) FROM network_events WHERE 1" + scope, args).fetchone()[0]
        packets = db.execute("""SELECT COALESCE(SUM(packet_count),0) FROM network_events
            WHERE last_seen_ms>=? AND last_seen_ms<?""" + scope, (minute-learning.MINUTE, minute, *args)).fetchone()[0]
        active = db.execute("""SELECT COUNT(*) FROM (SELECT 1 FROM network_events
            WHERE last_seen_ms>? AND last_seen_ms<=?""" + scope + """ GROUP BY host_id,interface,direction,
            src_ip,src_port,dst_ip,dst_port,protocol)""", (now-learning.MINUTE, now, *args)).fetchone()[0]
    return dict(last=last, packets=packets, active=active)


def history(path: Path, adapter: str | None, window: str, *, end: int | None = None) -> list[dict]:
    """Group retained flow buckets by last observation. Leave gaps unobserved."""
    hours, minutes = WINDOWS[window]
    step = minutes * learning.MINUTE
    scope = " AND interface=?" if adapter else ""
    args = (adapter,) if adapter else ()
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        if end is None:
            end = db.execute("SELECT MAX(last_seen_ms) FROM network_events WHERE 1" + scope, args).fetchone()[0]
        if end is None:
            return []
        start = end - end % step + step - hours * learning.HOUR
        return [dict(r) for r in db.execute("""SELECT last_seen_ms / ? * ? AS bucket_ms,COUNT(*) AS flows,
            SUM(packet_count) AS packets,SUM(byte_count) AS bytes,
            SUM(CASE WHEN direction='outbound' THEN byte_count ELSE 0 END) AS sent,
            SUM(CASE WHEN direction='inbound' THEN byte_count ELSE 0 END) AS received,
            MAX(last_seen_ms) AS last_ms FROM network_events WHERE last_seen_ms BETWEEN ? AND ?"""
            + scope + " GROUP BY 1 ORDER BY 1", (step, step, start, end, *args))]


def risk_history(timeline: list[dict], weights: dict) -> list[dict]:
    """Reconstruct evidence-only scores for up to 120 evenly spaced event timestamps."""
    times = sorted({row["at_ms"] for row in timeline})
    if len(times) > 120:
        times = [times[i*(len(times)-1)//119] for i in range(120)]
    events = [dict(row, case_id=row.get("case_id")) for row in timeline]
    return [dict(at_ms=t, score=advanced_risk._score(events, t, weights, {})["score"]) for t in times]


def fingerprint(record: dict) -> str:
    """Keep a review attached to the exact version shown to the operator."""
    return hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def feedback(path: Path, record: dict, verdict: str | None = None) -> dict | None:
    """Append only explicit decisions to a local sidecar, never to the training ledger."""
    journal = path.with_name(path.name + ".reviews.db")
    if verdict is None and not journal.is_file():
        return None
    if verdict is not None and verdict not in VERDICTS:
        raise ValueError("Invalid review")
    key = (record["id"], fingerprint(record))
    with connect(journal, read_only=verdict is None) as db:
        if verdict is not None:
            db.execute("""CREATE TABLE IF NOT EXISTS reviews(
                id INTEGER PRIMARY KEY, alert INTEGER, version TEXT, verdict TEXT, reviewed_ms INTEGER)""")
            db.execute("CREATE INDEX IF NOT EXISTS ix_review ON reviews(alert,version)")
            db.execute("INSERT INTO reviews(alert,version,verdict,reviewed_ms) VALUES(?,?,?,?)",
                       (*key, verdict, learning.now_ms()))
        row = db.execute("""SELECT verdict,reviewed_ms FROM reviews WHERE alert=? AND version=?
            ORDER BY id DESC LIMIT 1""", key).fetchone()
        return dict(row) if row else None
