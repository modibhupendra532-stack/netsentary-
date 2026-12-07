"""Periodic retention of expired telemetry and its derived records."""

import logging
import time
from pathlib import Path
from threading import Event

from .database import connect, write_transaction


LOG = logging.getLogger(__name__)
RETENTION_DAYS = 90
RETENTION_INTERVAL_SECONDS = 24 * 60 * 60
BATCH_SIZE = 500
_DAY_MS = 24 * 60 * 60 * 1000


def _delete_batch(database_path: Path | str, sql: str, cutoff_ms: int,
                  batch_size: int, cutoff_count: int) -> int:
    with connect(database_path) as db:
        with write_transaction(db):
            cursor = db.execute(sql, (cutoff_ms,) * cutoff_count + (batch_size,))
            return cursor.rowcount


def _drain(database_path: Path | str, sql: str, cutoff_ms: int, *,
           cutoff_count: int = 1, repeat: bool = False) -> int:
    deleted = 0
    while True:
        count = _delete_batch(database_path, sql, cutoff_ms, BATCH_SIZE, cutoff_count)
        deleted += count
        if count == 0 or (not repeat and count < BATCH_SIZE):
            return deleted


def purge_expired(database_path: Path | str, *, now_ms: int | None = None) -> dict[str, int]:
    """Delete records older than 90 days in FK-safe batches; preserve chains with recent actions."""
    cutoff_ms = (int(time.time() * 1000) if now_ms is None else now_ms) - RETENTION_DAYS * _DAY_MS
    deleted: dict[str, int] = {}

    deleted["actions"] = _drain(database_path, """
        DELETE FROM actions WHERE id IN (
            SELECT old.id FROM actions AS old
            WHERE old.recorded_at_ms < ?
              AND NOT EXISTS (
                  SELECT 1 FROM actions AS child WHERE child.previous_action_id=old.id
              )
            LIMIT ?
        )
    """, cutoff_ms, repeat=True)
    deleted["alerts"] = _drain(database_path, """
        DELETE FROM alerts WHERE id IN (
            SELECT a.id FROM alerts AS a
            LEFT JOIN feature_vectors AS f ON f.id=a.feature_vector_id
            LEFT JOIN correlated_events AS c ON c.id=f.correlated_event_id
            LEFT JOIN network_events AS n ON n.id=c.network_event_id
            WHERE (a.created_at_ms < ? OR f.window_end_ms < ? OR c.observed_at_ms < ?
                   OR n.last_seen_ms < ?)
              AND NOT EXISTS (SELECT 1 FROM actions WHERE actions.alert_id=a.id)
            LIMIT ?
        )
    """, cutoff_ms, cutoff_count=4, repeat=True)
    deleted["forecasts"] = _drain(database_path, """
        DELETE FROM forecasts WHERE id IN (
            SELECT r.id FROM forecasts AS r
            LEFT JOIN feature_vectors AS f ON f.id=r.feature_vector_id
            LEFT JOIN correlated_events AS c ON c.id=f.correlated_event_id
            LEFT JOIN network_events AS n ON n.id=c.network_event_id
            WHERE (r.issued_at_ms < ? OR f.window_end_ms < ? OR c.observed_at_ms < ?
                   OR n.last_seen_ms < ?)
              AND NOT EXISTS (SELECT 1 FROM alerts WHERE alerts.primary_forecast_id=r.id)
            LIMIT ?
        )
    """, cutoff_ms, cutoff_count=4, repeat=True)
    deleted["feature_vectors"] = _drain(database_path, """
        DELETE FROM feature_vectors WHERE id IN (
            SELECT f.id FROM feature_vectors AS f
            LEFT JOIN correlated_events AS c ON c.id=f.correlated_event_id
            LEFT JOIN network_events AS n ON n.id=c.network_event_id
            WHERE (f.window_end_ms < ? OR c.observed_at_ms < ? OR n.last_seen_ms < ?)
              AND NOT EXISTS (SELECT 1 FROM alerts WHERE alerts.feature_vector_id=f.id)
              AND NOT EXISTS (SELECT 1 FROM forecasts WHERE forecasts.feature_vector_id=f.id)
            LIMIT ?
        )
    """, cutoff_ms, cutoff_count=3, repeat=True)
    deleted["correlated_events"] = _drain(database_path, """
        DELETE FROM correlated_events WHERE id IN (
            SELECT c.id FROM correlated_events AS c
            JOIN network_events AS n ON n.id=c.network_event_id
            WHERE (c.observed_at_ms < ? OR n.last_seen_ms < ?)
              AND NOT EXISTS (
                  SELECT 1 FROM feature_vectors WHERE feature_vectors.correlated_event_id=c.id
              )
            LIMIT ?
        )
    """, cutoff_ms, cutoff_count=2)
    deleted["network_events"] = _drain(database_path, """
        DELETE FROM network_events WHERE id IN (
            SELECT n.id FROM network_events AS n
            WHERE n.last_seen_ms < ?
              AND NOT EXISTS (
                  SELECT 1 FROM correlated_events WHERE correlated_events.network_event_id=n.id
              )
            LIMIT ?
        )
    """, cutoff_ms)
    deleted["process_events"] = _drain(database_path, """
        DELETE FROM process_events WHERE id IN (
            SELECT p.id FROM process_events AS p
            WHERE p.observed_at_ms < ?
              AND NOT EXISTS (
                  SELECT 1 FROM correlated_events WHERE correlated_events.process_event_id=p.id
              )
            LIMIT ?
        )
    """, cutoff_ms)
    deleted["host_network_counters"] = _drain(database_path, """
        DELETE FROM host_network_counters WHERE id IN (
            SELECT id FROM host_network_counters WHERE observed_at_ms < ? LIMIT ?
        )
    """, cutoff_ms)
    if any(deleted.values()):
        LOG.info("90-day retention removed records: %s", deleted)
    return deleted


def follow_retention(database_path: Path | str, stop: Event) -> None:
    """Repeat retention once per day while the collectors are running."""
    while not stop.wait(RETENTION_INTERVAL_SECONDS):
        purge_expired(database_path)
