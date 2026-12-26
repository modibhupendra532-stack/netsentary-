"""Compare the current rule set to the same rules without the two replay-derived conditions."""

import json
import logging
import sqlite3
from collections import defaultdict, deque
from pathlib import Path

from . import detect, tuning
from .correlate import correlate_events
from .database import connect, write_transaction
from .features import build_feature_vectors
from .learning import COMPARED, HOUR, MINUTE, state
from .maintenance import _drain
from .slow_scan import SlowScans

LOG = logging.getLogger(__name__)


def classify(event: detect.Event, hit: detect.Finding) -> tuple[str, bool]:
    """Return the supporting condition and whether it survives the two-condition ablation."""
    metrics = {m["metric"]: m["value"] for m in hit.alert.evidence[1:]}
    if "repeatedly_probed_ports" in metrics:
        return "repeated_scan", False
    if hit.alert.detector == "brute_force":
        # A SYN-only comparison requires the anchor itself to be an eligible opening.
        # All other service, reverse-flow, size and distinct-port checks are shared.
        if not event.flags & 2 or metrics["observed_openings"] < metrics["minimum_attempts"]:
            return "short_exchange", False
        return "observed_opening", True
    return "standard", True


def _save_hit(db: sqlite3.Connection, ts: int, hit: detect.Finding, variant: str,
              basis: str, app: str | None, port: int | None, flow: int) -> None:
    """Apply independent, scope-specific cooldowns while preserving repeated evidence."""
    header = hit.alert.evidence[0]
    kind, scope = hit.alert.detector, header["scope_id"]
    recent = db.execute("""SELECT id FROM learning_alerts WHERE variant=? AND scope=? AND detector=?
        AND start_ms>? AND start_ms<=? ORDER BY start_ms DESC LIMIT 1""",
        (variant, scope, kind, ts-detect._rule_cooldown_ms(kind), ts)).fetchone()
    if recent:
        db.execute("UPDATE learning_alerts SET last_ms=?,hits=hits+1 WHERE id=?", (ts, recent[0]))
    else:
        alert = db.execute("""INSERT INTO learning_alerts(variant,detector,scope,start_ms,last_ms,confidence,basis,app,service)
            VALUES(?,?,?,?,?,?,?,?,?)""", (variant, kind, scope, ts, ts, header["rule_confidence"], basis, app, port))
        if variant == "current":
            db.execute("INSERT INTO learning_alert_flows VALUES(?,?)", (alert.lastrowid, flow))


def _findings(db: sqlite3.Connection, start: int, stop: int) -> list:
    """Warm the detectors with prior events without publishing or scoring those events twice."""
    events = detect._events(db, start-detect._history_ms())
    slow = SlowScans(db, stop-1, live=False)
    for row in db.execute("""SELECT n.host_id,n.interface,n.direction,n.src_ip,n.dst_ip,
            w.start_ms,w.end_ms FROM learning_fast_windows w JOIN network_events n ON n.id=w.flow
            WHERE w.end_ms>=? ORDER BY w.start_ms""", (start-24*HOUR,)):
        slow.saved.setdefault(tuple(row[:5]), []).append(tuple(row[5:]))
    history = deque()
    probes = detect._ProbeWindow()
    found = []
    for e in events:
        if e.end >= stop:
            continue
        while history and history[0].end < min(e.start, e.end-detect._history_ms()):
            history.popleft()
        history.append(e)
        probes.advance(e)
        if e.end >= start:
            for hit in detect._rules_with_slow_scan(e, history, probes, slow):
                found.append((e, hit))
    return found


def analyze(path: Path, through: int, correlation_seconds: int) -> int:
    """Process finalized buckets in order and atomically advance the durable checkpoint."""
    with connect(path, read_only=True) as db:
        start = state(db)["cursor_ms"]
    stop = through // MINUTE * MINUTE
    if start is None or stop <= start:
        return 0
    correlate_events(path, correlation_seconds, since_ms=start)
    build_feature_vectors(path, correlation_seconds=correlation_seconds, since_ms=start)
    with connect(path) as db:
        found = _findings(db, start, stop)
        rows = db.execute("""SELECT n.last_seen_ms/60000*60000 AS minute,n.id,n.direction,n.packet_count,
                n.byte_count,n.src_ip,n.dst_ip,n.dst_port,p.process_name,c.process_event_id,
                f.id AS fid FROM network_events n LEFT JOIN correlated_events c ON c.network_event_id=n.id
                LEFT JOIN process_events p ON p.id=c.process_event_id
                LEFT JOIN feature_vectors f ON f.correlated_event_id=c.id AND f.window_end_ms=n.last_seen_ms
                WHERE n.last_seen_ms>=? AND n.last_seen_ms<?""", (start, stop))
        buckets = defaultdict(list)
        apps = {}
        for row in rows:
            if row["fid"] is None:
                raise RuntimeError("Missing finalized feature vector")
            buckets[row["minute"]].append(row)
            apps[row["id"]] = row["process_name"]
        with write_transaction(db):
            db.execute("BEGIN IMMEDIATE")
            if state(db)["cursor_ms"] != start:
                raise RuntimeError("Concurrent analysis checkpoint")
            db.execute("""INSERT INTO learning_exposure
                SELECT last_seen_ms/60000*60000,SUM(tcp_flags IS 2 AND packet_count=1),
                    SUM(dst_port IS 22),SUM(dst_port IS 445),SUM(dst_port IS 3389)
                FROM network_events WHERE last_seen_ms>=? AND last_seen_ms<?
                AND direction='inbound' AND protocol='TCP' GROUP BY 1""", (start, stop))
            for minute, flows in buckets.items():
                traffic = defaultdict(lambda: [0, 0, 0])
                for r in flows:
                    app = r["process_name"] or "unassigned"
                    counts = traffic[app]
                    counts[0] += 1
                    counts[1] += r["byte_count"] if r["direction"] == "outbound" else 0
                    counts[2] += r["byte_count"] if r["direction"] == "inbound" else 0
                db.execute("""UPDATE learning_minutes SET flows=?,packets=?,bytes=?,upload=?,download=?,
                    matched=?,peers=?,ports=?,apps=? WHERE minute=?""", (
                    len(flows), sum(r["packet_count"] for r in flows), sum(r["byte_count"] for r in flows),
                    sum(v[1] for v in traffic.values()), sum(v[2] for v in traffic.values()),
                    sum(r["process_event_id"] is not None for r in flows),
                    len({r["src_ip"] if r["direction"] == "inbound" else r["dst_ip"] for r in flows}),
                    len({r["dst_port"] for r in flows if r["dst_port"]}),
                    json.dumps([[k,*v] for k,v in sorted(traffic.items())]), minute))
            for event, hit in found:
                kind = hit.alert.detector
                basis, retained = classify(event, hit)
                for variant in (["current", "without_additions"] if kind in COMPARED and retained else ["current"]):
                    _save_hit(db, event.end, hit, variant, basis, apps.get(event.flow), event.port, event.flow)
                if kind == "port_scan":
                    db.execute("INSERT INTO learning_fast_windows VALUES(?,?,?)", (event.flow,event.start,event.end))
                # Also quarantine supporting minutes, even if the alert itself was cooled down.
                db.execute("""UPDATE learning_minutes SET suspect=1 WHERE minute<=? AND minute+60000>?""",
                           (event.end, event.start))
                ids = hit.alert.evidence[0].get("supporting_flow_ids", [])
                db.executemany("""UPDATE learning_minutes SET suspect=1 WHERE minute=(
                    SELECT last_seen_ms/60000*60000 FROM network_events WHERE id=?)""", [(i,) for i in ids])
            db.execute("UPDATE learning_minutes SET analyzed=1 WHERE minute>=? AND minute<?", (start, stop))
            db.execute("UPDATE learning_state SET cursor_ms=?", (stop,))
    LOG.info("Finalized learning buckets through %d", stop)
    return len(found)


def compact(path: Path, through: int) -> None:
    """Keep the configured history and an extra hour. Expire only this collector's raw metadata."""
    with connect(path, read_only=True) as db:
        cursor = state(db)["cursor_ms"]
    if cursor is None:
        return
    horizon = max(24 * HOUR, int(tuning.current["slow_scan"]["window_seconds"]*1000), detect._history_ms())
    cutoff = min(cursor, through) - horizon - HOUR
    for table, col in (("connection_sessions", "last_seen_ms"), ("feature_vectors", "window_end_ms"),
                       ("correlated_events", "observed_at_ms"), ("network_events", "last_seen_ms")):
        _drain(path, f"DELETE FROM {table} WHERE rowid IN (SELECT rowid FROM {table} WHERE {col}<? LIMIT ?)", cutoff)
    # Process snapshots already referenced by decisions remain until those decisions expire.
    _drain(path, """DELETE FROM process_events WHERE id IN (SELECT p.id FROM process_events p
        WHERE p.observed_at_ms<? AND NOT EXISTS(SELECT 1 FROM correlated_events c
        WHERE c.process_event_id=p.id) LIMIT ?)""", min(cursor, through)-HOUR)
