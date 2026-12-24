"""Attribute directional flows to sampled processes and build host-local event sequences."""

import logging
import sqlite3
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from threading import Event
from time import time_ns

from .database import connect, write_transaction


LOG = logging.getLogger(__name__)
_BATCH_SIZE = 128


class CorrelationError(RuntimeError):
    """A correlation pass or sequence read failed."""


class _DatabaseBusy(CorrelationError):
    """Another SQLite writer temporarily prevented a correlation transaction."""


@dataclass
class CorrelationStats:
    """Counts of flow decisions in this pass, including decisions already persisted."""

    matched: int = 0
    unresolved: int = 0
    inserted: int = 0
    updated: int = 0


@dataclass(frozen=True)
class CorrelatedEvent:
    """One persisted flow decision and its optional process identity."""

    network_event_id: int
    observed_at_ms: int
    host_id: str
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    protocol: str
    direction: str | None
    process_event_id: int | None
    pid: int | None
    process_start_ms: int | None
    process_name: str | None


def _ip(value: str | None) -> IPv4Address | IPv6Address | None:
    """Parse an endpoint without discarding an IPv6 scope identifier."""
    try:
        return ip_address(value) if value else None
    except ValueError:
        return None


def match_process(db: sqlite3.Connection, flow: sqlite3.Row, window: int, *, past_only: bool = False) -> int | None:
    """Find a corroborated process snapshot or abstain on insufficient/conflicting evidence."""
    protocol, direction = flow["protocol"], flow["direction"]
    if protocol not in ("TCP", "UDP") or direction not in ("inbound", "outbound", "local"):
        return None
    # Local-to-local rows describe the sender. The reverse flow represents the other side.
    local, peer = ("dst", "src") if direction == "inbound" else ("src", "dst")
    address, remote = _ip(flow[local + "_ip"]), _ip(flow[peer + "_ip"])
    port, remote_port = flow[local + "_port"], flow[peer + "_port"]
    if (address is None or remote is None or address.version != remote.version
            or address.is_unspecified or remote.is_unspecified or not port or not remote_port):
        return None
    # An unscoped link-local address can be present on more than one adapter.
    if any(isinstance(ip, IPv6Address) and ip.is_link_local and not ip.scope_id for ip in (address, remote)):
        return None

    first, last = flow["first_seen_ms"], flow["last_seen_ms"]
    low, high = first - window, last if past_only else last + window
    host, hint = flow["host_id"], flow["process_id"]
    sql = """SELECT pid, process_start_ms, local_ip, remote_ip, remote_port, socket_status, observed_at_ms
             FROM process_events WHERE host_id=? AND local_port=? AND protocol=?
             AND observed_at_ms BETWEEN ? AND ?"""
    params = [host, port, protocol, low, high]
    if address.version == 4:
        sql += " AND local_ip IN (?, '0.0.0.0')"
        params.append(str(address))

    owner = None
    supported = False
    for sock in db.execute(sql, params):
        bound = _ip(sock["local_ip"])
        if bound is None or bound.version != address.version or (bound != address and not bound.is_unspecified):
            continue
        if protocol == "TCP" and sock["socket_status"] in ("LISTEN", "TIME_WAIT", "CLOSE", "CLOSED", "DELETE_TCB"):
            continue
        exact_peer = sock["remote_port"] == remote_port and _ip(sock["remote_ip"]) == remote
        unconnected = protocol == "UDP" and sock["remote_port"] is None and sock["remote_ip"] is None
        if not (exact_peer or unconnected):
            continue
        pid, start = sock["pid"], sock["process_start_ms"]
        if (pid is None or pid <= 0 or start is None or start > min(first, sock["observed_at_ms"])
                or (hint is not None and hint != pid)):
            return None
        identity = (pid, start)
        if owner is not None and owner != identity:
            return None
        owner = identity
        # A wildcard binding or peerless UDP socket needs an independent flow PID.
        supported |= (exact_peer and bound == address) or hint == pid

    if owner is None or not supported:
        return None
    # A later birth with the same PID proves that the old process could not own the whole flow.
    reuse_sql = """
        SELECT 1 FROM process_events WHERE host_id=? AND pid=? AND process_start_ms>?
        AND process_start_ms<=? AND observed_at_ms>=process_start_ms
    """
    params = [host, *owner, last]
    if past_only:
        reuse_sql += " AND observed_at_ms <= ?"
        params.append(last)
    reused = db.execute(reuse_sql + " LIMIT 1", params).fetchone()
    if reused is not None:
        return None
    row = db.execute("""
        SELECT id FROM process_events
        WHERE host_id=? AND pid=? AND process_start_ms=? AND protocol IS NULL
          AND observed_at_ms BETWEEN ? AND ? AND observed_at_ms >= process_start_ms
        ORDER BY ABS(observed_at_ms - ?), observed_at_ms, id LIMIT 1
    """, (host, *owner, low, high, last)).fetchone()
    return row["id"] if row is not None else None


def _decisions(db: sqlite3.Connection, cursor: int, end_id: int, since_ms: int | None,
               window_ms: int) -> list[tuple[sqlite3.Row, int | None]]:
    """Read one bounded input batch and its first persisted decisions in ID order."""
    sql = """SELECT n.*, c.id AS decision, c.process_event_id AS previous, c.observed_at_ms AS stamp
             FROM network_events n LEFT JOIN correlated_events c ON c.id=(
                 SELECT MIN(id) FROM correlated_events WHERE network_event_id=n.id)
             WHERE n.id>? AND n.id<=?"""
    params = [cursor, end_id]
    if since_ms is not None:
        sql += " AND n.last_seen_ms>=?"
        params.append(since_ms)
    rows = db.execute(sql + " ORDER BY n.id LIMIT ?", (*params, _BATCH_SIZE))
    return [(row, match_process(db, row, window_ms)) for row in rows]


def _save_decisions(db: sqlite3.Connection, batch: list[tuple[sqlite3.Row, int | None]],
                    stats: CorrelationStats) -> None:
    """Write only changes, preserving IDs and the existing order of new decisions."""
    inserts, updates = [], []
    for flow, process in batch:
        stamp, flow_id = flow["last_seen_ms"], flow["id"]
        if process is None:
            stats.unresolved += 1
        else:
            stats.matched += 1
        if flow["decision"] is None:
            inserts.append((flow_id, process, stamp))
        elif (flow["previous"], flow["stamp"]) != (process, stamp):
            updates.append((process, stamp, flow_id))
    if inserts:
        db.executemany("""INSERT INTO correlated_events
            (network_event_id,process_event_id,observed_at_ms) VALUES (?,?,?)""", inserts)
    if updates:
        db.executemany("""UPDATE correlated_events SET process_event_id=?,observed_at_ms=?
                          WHERE network_event_id=?""", updates)
    stats.inserted += len(inserts)
    stats.updated += len(updates)


def correlate_events(database_path: Path | str, window_seconds: int, *, since_ms: int | None = None) -> CorrelationStats:
    """Reconcile persisted flows in short transactions, preserving event IDs across replays."""
    if window_seconds <= 0:
        raise ValueError("window_seconds must be positive")
    stats = CorrelationStats()
    try:
        with connect(database_path) as db:
            # Briefly share the writer gate so this lookup cannot collide with a concurrent commit.
            with write_transaction(db):
                if since_ms is None:
                    bounds = db.execute("SELECT MIN(id), MAX(id) FROM network_events").fetchone()
                else:
                    bounds = db.execute("SELECT MIN(id), MAX(id) FROM network_events WHERE last_seen_ms>=?",
                                        (since_ms,)).fetchone()
            if bounds[0] is None:
                return stats
            cursor, end_id = bounds[0] - 1, bounds[1]
            while cursor < end_id:
                with db:
                    db.execute("BEGIN")
                    revision = db.execute("PRAGMA data_version").fetchone()[0]
                    batch = _decisions(db, cursor, end_id, since_ms, window_seconds * 1000)
                if not batch:
                    break
                if all(r["decision"] is not None and r["previous"] == owner
                       and r["stamp"] == r["last_seen_ms"] for r, owner in batch):
                    _save_decisions(db, batch, stats)  # Counts only, no writer lock.
                else:
                    with write_transaction(db):
                        db.execute("BEGIN IMMEDIATE")
                        if revision != db.execute("PRAGMA data_version").fetchone()[0]:
                            # Another writer committed. Re-read just this batch under the lock.
                            batch = _decisions(db, cursor, end_id, since_ms, window_seconds * 1000)
                            if not batch:
                                break
                        _save_decisions(db, batch, stats)
                cursor = batch[-1][0]["id"]
    except sqlite3.Error as exc:
        name = getattr(exc, "sqlite_errorname", "SQLITE_ERROR")
        if (getattr(exc, "sqlite_errorcode", 0) & 255) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
            LOG.warning("Correlation deferred while SQLite is busy (%s)", name)
            raise _DatabaseBusy("SQLite is busy. Retry the correlation pass.") from None
        LOG.error("SQLite correlation pass failed (%s)", name)
        raise CorrelationError(f"Could not reconcile SQLite events ({name}).") from None
    return stats


def follow_correlations(database_path: Path | str, window_seconds: int, stop: Event) -> None:
    """Refresh recent flow buckets during collection; the launcher replays history after both writers drain."""
    try:
        while not stop.is_set():
            # Capture aggregates into one-minute buckets. Revisit recently extended buckets.
            since = time_ns() // 1_000_000 - (60 + 2 * window_seconds) * 1000
            try:
                correlate_events(database_path, window_seconds, since_ms=since)
            except _DatabaseBusy:
                # The next live pass retries, and the final replay covers older observations.
                pass
            stop.wait(min(window_seconds, 5))
    finally:
        stop.set()


def build_sequences(database_path: Path | str, length: int, stride: int = 1) -> Iterator[tuple[CorrelatedEvent, ...]]:
    """Yield full overlapping windows per host in event-time order, including unresolved events."""
    if length < 1 or stride < 1:
        raise ValueError("length and stride must be positive")
    sql = """
        SELECT n.id AS network_event_id, c.observed_at_ms, n.host_id,
               n.src_ip, n.src_port, n.dst_ip, n.dst_port, n.protocol, n.direction,
               c.process_event_id, p.pid, p.process_start_ms, p.process_name
        FROM correlated_events c JOIN network_events n ON n.id=c.network_event_id
        LEFT JOIN process_events p ON p.id=c.process_event_id
        WHERE c.id=(SELECT MIN(other.id) FROM correlated_events other WHERE other.network_event_id=n.id)
        ORDER BY n.host_id, c.observed_at_ms, n.id
    """
    window: deque[CorrelatedEvent] = deque(maxlen=length)
    host = None
    position = 0
    try:
        with connect(database_path) as db:
            for row in db.execute(sql):
                event = CorrelatedEvent(**dict(row))
                if event.host_id != host:
                    window.clear()
                    position, host = 0, event.host_id
                window.append(event)
                position += 1
                if position >= length and (position - length) % stride == 0:
                    yield tuple(window)
    except sqlite3.Error:
        LOG.error("SQLite sequence read failed")
        raise CorrelationError("Could not read correlated event sequences.") from None
