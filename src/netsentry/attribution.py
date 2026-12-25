"""Read-only process attribution and directional wire-byte reports."""

import sqlite3

from .correlate import INELIGIBLE

# Older databases may contain multiple decisions per flow. Use the same canonical
# decision as the reconciler, including for pending and unowned traffic.
_FLOW_JOIN = """
    FROM network_events n LEFT JOIN correlated_events c ON c.id=(
        SELECT MIN(id) FROM correlated_events WHERE network_event_id=n.id)
    LEFT JOIN process_events p ON p.id=c.process_event_id
"""


def coverage(db: sqlite3.Connection) -> dict:
    """Count evaluated, eligible and matched flows independently of legacy/pending rows."""
    rows = db.execute("""SELECT COALESCE(c.match_reason,'pending') AS reason,
        COALESCE(c.identity_confidence,'none') AS confidence, COUNT(*) AS flows,
        COUNT(p.id) AS matched, SUM(n.byte_count) AS bytes """ + _FLOW_JOIN +
        " GROUP BY 1,2 ORDER BY flows DESC,reason")
    reasons = [dict(row) for row in rows]
    decided = [r for r in reasons if r["reason"] not in ("pending", "legacy")]
    eligible = sum(r["flows"] for r in decided if r["reason"] not in INELIGIBLE)
    matched = sum(r["matched"] for r in decided)
    return {"eligible": eligible, "matched": matched, "reasons": reasons,
            "percent": 100 * matched / eligible if eligible else None}


def traffic(db: sqlite3.Connection, *, by_process: bool, term: str = "",
            limit: int = 50, offset: int = 0) -> list[dict]:
    """Group by host and image name or PID plus birth. Retain unassigned bytes separately."""
    identity = "p.pid, p.process_start_ms" if by_process else "NULL AS pid, NULL AS process_start_ms"
    group = "n.host_id, ownership, p.pid, p.process_start_ms" if by_process else "n.host_id, ownership, app"
    sql = f"""WITH totals AS (
        SELECT n.host_id, {identity}, MAX(p.process_name) AS process_name,
            COALESCE(p.process_name,'') AS app,
            CASE WHEN p.id IS NULL THEN 'unassigned' ELSE 'assigned' END AS ownership,
            COUNT(*) AS flows, SUM(n.packet_count) AS packets, SUM(n.byte_count) AS bytes,
            SUM(CASE WHEN n.direction='outbound' THEN n.byte_count ELSE 0 END) AS upload,
            SUM(CASE WHEN n.direction='inbound' THEN n.byte_count ELSE 0 END) AS download,
            SUM(CASE WHEN n.direction='local' THEN n.byte_count ELSE 0 END) AS local_bytes,
            SUM(CASE WHEN COALESCE(n.direction,'unknown') NOT IN ('inbound','outbound','local')
                THEN n.byte_count ELSE 0 END) AS other_bytes,
            MAX(n.last_seen_ms) AS last_ms
        {_FLOW_JOIN} GROUP BY {group})
        SELECT * FROM totals WHERE instr(lower(host_id || ' ' || COALESCE(pid,'') || ' ' ||
            COALESCE(process_name,'') || ' ' || ownership),?)>0
        ORDER BY bytes DESC,host_id,ownership,process_name,pid,process_start_ms LIMIT ? OFFSET ?"""
    return [dict(row) for row in db.execute(sql, (term.lower(), limit, offset))]


def ancestry(db: sqlite3.Connection, event_id: int) -> list[dict]:
    """Walk verified parent identities only, newest retained observation per identity."""
    result = []
    row = db.execute("SELECT * FROM process_lifecycle WHERE id=?", (event_id,)).fetchone()
    while row is not None and len(result) < 64:
        result.append(dict(row))
        birth = row["parent_start_ms"]
        if birth is None or birth >= row["process_start_ms"]:
            break
        row = db.execute("""SELECT * FROM process_lifecycle WHERE host_id=? AND pid=? AND process_start_ms=?
            AND event_type!='terminated' ORDER BY observed_at_ms DESC,id DESC LIMIT 1""",
            (row["host_id"], row["parent_pid"], birth)).fetchone()
    return result


def sample_health(db: sqlite3.Connection, now_ms: int, interval_seconds: int) -> dict[str, str]:
    """Check actual sample freshness on this endpoint independently of worker heartbeats."""
    result = {}
    for label, predicate in (("Processes", "IS NULL"), ("Sockets", "IS NOT NULL")):
        row = db.execute(f"""SELECT observed_at_ms FROM process_events INDEXED BY ix_process_observed
            WHERE protocol {predicate} ORDER BY observed_at_ms DESC LIMIT 1""").fetchone()
        if row is None:
            result[label] = "missing"
        else:
            age = now_ms - row[0]
            result[label] = "fresh" if 0 <= age <= interval_seconds * 3000 else "stale"
    return result
