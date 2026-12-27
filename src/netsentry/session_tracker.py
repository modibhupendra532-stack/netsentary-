"""Group alert stages into source-IP sessions using an idle timeout."""

import math
import sqlite3
import uuid
from pathlib import Path
from time import time_ns

from . import tuning
from .database import connect


def append_alert(db: sqlite3.Connection, src_ip: str, ts: int, event_type: str,
                 risk: float, alert_id: int) -> str:
    """Append one alert to the current source session, starting a session after an idle gap."""
    if not src_ip or not event_type or type(ts) is not int or type(alert_id) is not int:
        raise ValueError("Invalid session event")
    if type(risk) not in (int, float) or not math.isfinite(risk) or not 0 <= risk <= 100:
        raise ValueError("Session risk must be finite and between 0 and 100")
    gap_ms = int(tuning.current["session"]["idle_gap_seconds"] * 1000)
    latest = db.execute(
        "SELECT session_key, ts FROM session_events WHERE src_ip=? ORDER BY ts DESC LIMIT 1",
        (src_ip,),
    ).fetchone()
    if latest is not None and 0 <= ts - latest["ts"] <= gap_ms:
        session_key = latest["session_key"]
    else:
        session_key = str(uuid.uuid4())
    db.execute(
        """INSERT OR IGNORE INTO session_events
           (session_key,src_ip,ts,event_type,risk,alert_id) VALUES (?,?,?,?,?,?)""",
        (session_key, src_ip, ts, event_type, float(risk), alert_id),
    )
    return session_key


def get_session_from_db(db: sqlite3.Connection, src_ip: str, now: int | None = None) -> list[dict]:
    """Return the ordered stages in the active session for src_ip, or an empty list."""
    if not src_ip:
        raise ValueError("Source IP must not be empty")
    timestamp = now if now is not None else time_ns() // 1_000_000
    if type(timestamp) is not int:
        raise ValueError("Session time must be an integer timestamp in milliseconds")
    latest = db.execute(
        "SELECT session_key,ts FROM session_events WHERE src_ip=? AND ts<=? ORDER BY ts DESC LIMIT 1",
        (src_ip, timestamp),
    ).fetchone()
    gap_ms = int(tuning.current["session"]["idle_gap_seconds"] * 1000)
    if latest is None or timestamp - latest["ts"] > gap_ms:
        return []
    rows = db.execute(
        """SELECT session_key,src_ip,ts,event_type,risk,alert_id
           FROM session_events WHERE session_key=? AND ts<=? ORDER BY ts,alert_id""",
        (latest["session_key"],timestamp),
    ).fetchall()
    return [dict(row) for row in rows]


def get_session(src_ip: str, now: int | None = None, *,
                database_path: Path | str | None = None) -> list[dict]:
    """Read the active source session; defaults to the database selected by settings."""
    if database_path is None:
        from .settings import load_settings
        database_path = load_settings().database.path
    with connect(database_path, read_only=True) as db:
        return get_session_from_db(db, src_ip, now)
