"""Read the passive workers' durable state without starting or reconfiguring them."""

import logging
from pathlib import Path
import shutil
import sqlite3

from . import endpoint, learning
from .database import connect
from .settings import Settings

LOG = logging.getLogger(__name__)
MIB = 1024 ** 2
LEARNING_TIMEOUT = 30_000
CAPTURE_TIMEOUT = 15_000


def _state(row: sqlite3.Row, now: int, timeout: int, status: str) -> str:
    """An intentional pause stays distinct from an interrupted or overdue worker."""
    if not row["wanted"]:
        if status in ("interrupted", "disk_reserve", "target_reached", "idle", "new", "stopped"):
            return status
        return "paused"
    last = row["last_ms"]
    if last is None or now-last > timeout:
        return "stale"
    if last > now:
        return "clock_error"
    return status


def _learning(path: Path, now: int | None, history: bool) -> dict:
    """Compare the active session to its own adapter pulse and recorded coverage."""
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        row = db.execute("""SELECT s.wanted,s.reason,s.last_ms,l.started_ms,h.ts,h.status
            FROM learning_state s LEFT JOIN learning_sessions l ON l.id=s.session
            LEFT JOIN component_heartbeat h ON h.component='capture:'||l.adapter WHERE s.id=1""").fetchone()
        if row is None:
            raise ValueError("Missing learning control")
        # Sample time after the read. A worker can commit while the reader is opening.
        now = learning.now_ms() if now is None else now
        status = _state(row, now, LEARNING_TIMEOUT, row["reason"])
        if status == "ok":
            if row["ts"] is not None and row["ts"] > now:
                status = "clock_error"
            elif (row["started_ms"] is None or row["ts"] is None or row["ts"] < row["started_ms"]
                  or now-row["ts"] > CAPTURE_TIMEOUT or row["status"] != "ok"):
                status = "capture_unavailable"
        result = dict(status=status, last_ms=row["last_ms"])
        if history:
            end = now - now % learning.MINUTE
            start = end - 24*learning.HOUR
            totals = db.execute(f"""SELECT COALESCE(SUM(observed_ms),0),
                COUNT(*) FILTER(WHERE {learning.GOOD}) FROM learning_minutes
                WHERE minute>=? AND minute<?""", (start,end)).fetchone()
            result.update(start_ms=start, end_ms=end, observed_ms=totals[0], complete_minutes=totals[1],
                          gaps=[dict(r) for r in db.execute("""SELECT start_ms,end_ms,reason,
                              (end_ms-start_ms)/1000.0 AS seconds FROM learning_gaps
                              ORDER BY id DESC LIMIT 20""")])
        return result


def _endpoint(path: Path, now: int | None) -> dict:
    """Respect the running observer's polling interval."""
    with connect(path, read_only=True) as db:
        row = db.execute("SELECT status,wanted,last_ms,poll_seconds FROM endpoint_control WHERE id=1").fetchone()
        if row is None:
            raise ValueError("Missing endpoint control")
        now = learning.now_ms() if now is None else now
        status = _state(row, now, max(60_000,3000*row["poll_seconds"]), row["status"])
        return dict(status=status, last_ms=row["last_ms"])


def report(settings: Settings, *, history: bool = False, now_ms: int | None = None) -> dict:
    """Report interrupted coverage and disk reserve even if a sibling ledger fails."""
    alerts = []
    result = dict(alerts=alerts)
    for name, location in (("learning",learning.location), ("endpoint",endpoint.location)):
        try:
            path = location(settings)
            if not path.is_file():
                entry = dict(status="not_started", last_ms=None)
            else:
                entry = _learning(path,now_ms,history) if name == "learning" else _endpoint(path,now_ms)
        except (OSError, sqlite3.Error, TypeError, ValueError) as exc:
            LOG.warning("Cannot read %s worker state (%s)", name, type(exc).__name__)
            entry = dict(status="unavailable", last_ms=None)
        result[name] = entry
        if entry["status"] not in ("ok","running","new","not_started","idle","paused","stopped",
                                    "target_reached","starting","warming_up","recovering"):
            alerts.append(f"{name.title()} monitoring · {entry['status'].replace('_',' ')}")
    reserve = settings.learning.reserve_mb * MIB
    free = None
    try:
        folder = learning.location(settings).parent
        while not folder.exists() and folder != folder.parent:
            folder = folder.parent
        free = shutil.disk_usage(folder).free
        if free < reserve:
            alerts.append("Learning storage below disk reserve")
    except (OSError, ValueError) as exc:
        LOG.warning("Cannot check learning storage (%s)", type(exc).__name__)
        alerts.append("Learning storage unavailable")
    result.update(at_ms=learning.now_ms() if now_ms is None else now_ms, free_bytes=free, reserve_bytes=reserve)
    return result
