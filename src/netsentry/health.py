"""Persist and report lightweight component heartbeats."""

import logging
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from threading import Event, Thread
from time import time_ns

from .database import connect, write_transaction

LOG = logging.getLogger(__name__)
HEARTBEAT_INTERVAL_SECONDS = 30
STALE_AFTER_SECONDS = 120


@dataclass(frozen=True)
class ComponentHealth:
    """Last heartbeat and its computed age/status."""

    component: str
    ts: int
    age_seconds: float
    status: str
    detail: str | None


def write_heartbeat(db: sqlite3.Connection, component: str, *, ts: int | None = None,
                    status: str = "ok", detail: str | None = None) -> None:
    """Upsert one component heartbeat in the caller's transaction."""
    if not component or not status:
        raise ValueError("Heartbeat component and status are required")
    stamp = ts if ts is not None else time_ns() // 1_000_000
    if type(stamp) is not int:
        raise ValueError("Heartbeat timestamp must be integer milliseconds")
    db.execute(
        """INSERT INTO component_heartbeat(component,ts,status,detail) VALUES (?,?,?,?)
           ON CONFLICT(component) DO UPDATE SET ts=excluded.ts,status=excluded.status,detail=excluded.detail""",
        (component, stamp, status, detail),
    )


def record_heartbeat(database_path: Path | str, component: str, *, status: str = "ok",
                     detail: str | None = None) -> None:
    """Write one heartbeat using a dedicated database connection."""
    with connect(database_path) as db:
        with write_transaction(db):
            write_heartbeat(db, component, status=status, detail=detail)


def health_report(database_path: Path | str, *, now_ms: int | None = None,
                  stale_after_seconds: int = STALE_AFTER_SECONDS) -> list[ComponentHealth]:
    """Return all heartbeat rows with OK/STALE based on age and stored status."""
    if stale_after_seconds <= 0:
        raise ValueError("Stale threshold must be positive")
    now = now_ms if now_ms is not None else time_ns() // 1_000_000
    if type(now) is not int:
        raise ValueError("Health time must be integer milliseconds")
    with connect(database_path, read_only=True) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='component_heartbeat'").fetchone():
            return []
        rows = db.execute(
            "SELECT component,ts,status,detail FROM component_heartbeat ORDER BY component"
        ).fetchall()
    report = []
    for row in rows:
        age = max(0.0, (now - row["ts"]) / 1000)
        status = "OK" if row["ts"] <= now and age <= stale_after_seconds and row["status"] == "ok" else "STALE"
        report.append(ComponentHealth(row["component"], row["ts"], age, status, row["detail"]))
    return report


class Heartbeat:
    """Keep one component's heartbeat fresh without letting telemetry failures stop its worker."""

    def __init__(self, database_path: Path | str, component: str,
                 interval_seconds: int = HEARTBEAT_INTERVAL_SECONDS) -> None:
        if interval_seconds <= 0:
            raise ValueError("Heartbeat interval must be positive")
        self.database_path = Path(database_path)
        self.component = component
        self.interval_seconds = interval_seconds
        self._stop = Event()
        self._thread = Thread(target=self._run, name=f"netsentry-{component}-heartbeat", daemon=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                record_heartbeat(self.database_path, self.component)
            except Exception:
                LOG.exception("%s heartbeat could not be written; the component will continue", self.component)
            self._stop.wait(self.interval_seconds)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join()
