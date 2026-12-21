"""Rebuild hourly host traffic aggregates from normalized flow metadata."""

import sqlite3
from pathlib import Path

from .database import connect, write_transaction

HOUR_MS = 60 * 60 * 1000


def update_host_baseline(db: sqlite3.Connection, since_ms: int | None = None) -> int:
    """Recompute all hours or only hours touched since since_ms; return affected host-hours."""
    if since_ms is None:
        with write_transaction(db):
            db.execute(f"""
                INSERT INTO host_baseline
                    (host_id,hour_start_ms,flows,bytes,distinct_destination_ips,distinct_destination_ports)
                SELECT host_id,(last_seen_ms / {HOUR_MS}) * {HOUR_MS},COUNT(*),SUM(byte_count),
                       COUNT(DISTINCT dst_ip),COUNT(DISTINCT dst_port)
                FROM network_events GROUP BY host_id,(last_seen_ms / {HOUR_MS})
                ON CONFLICT(host_id,hour_start_ms) DO UPDATE SET
                    flows=excluded.flows,bytes=excluded.bytes,
                    distinct_destination_ips=excluded.distinct_destination_ips,
                    distinct_destination_ports=excluded.distinct_destination_ports
            """)
            return db.execute("SELECT changes()").fetchone()[0]

    with write_transaction(db):
        affected = db.execute(
            f"""SELECT DISTINCT host_id,(last_seen_ms / {HOUR_MS}) * {HOUR_MS} AS hour_start_ms
                FROM network_events WHERE last_seen_ms>=?""",
            (since_ms,),
        ).fetchall()
        for item in affected:
            host_id, hour_start = item["host_id"], item["hour_start_ms"]
            values = db.execute(
                """SELECT COUNT(*) AS flows,COALESCE(SUM(byte_count),0) AS bytes,
                          COUNT(DISTINCT dst_ip) AS destinations,
                          COUNT(DISTINCT dst_port) AS ports
                   FROM network_events WHERE host_id=? AND last_seen_ms>=? AND last_seen_ms<?""",
                (host_id, hour_start, hour_start + HOUR_MS),
            ).fetchone()
            db.execute(
                """INSERT INTO host_baseline
                   (host_id,hour_start_ms,flows,bytes,distinct_destination_ips,distinct_destination_ports)
                   VALUES (?,?,?,?,?,?)
                   ON CONFLICT(host_id,hour_start_ms) DO UPDATE SET
                     flows=excluded.flows,bytes=excluded.bytes,
                     distinct_destination_ips=excluded.distinct_destination_ips,
                     distinct_destination_ports=excluded.distinct_destination_ports""",
                (host_id, hour_start, values["flows"], values["bytes"],
                 values["destinations"], values["ports"]),
            )
        return len(affected)


def rebuild_host_baseline(database_path: Path | str, since_ms: int | None = None) -> int:
    """Open the configured telemetry database and refresh its hourly aggregates."""
    with connect(database_path) as db:
        return update_host_baseline(db, since_ms)
