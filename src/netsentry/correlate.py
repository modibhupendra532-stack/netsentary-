"""Attribute directional flows to sampled processes and build host-local event sequences."""

import logging
import sqlite3
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_address
from pathlib import Path
from threading import Event
from time import time_ns

from .database import connect, write_transaction


LOG = logging.getLogger(__name__)
_BATCH_SIZE = 128
INELIGIBLE = frozenset({"unsupported_transport", "unknown_direction", "invalid_endpoint", "missing_scope"})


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
    reasons: dict[str, int] = field(default_factory=dict)

    @property
    def eligible(self) -> int:
        """Count structurally attributable flows, including those with missing samples."""
        return sum(count for reason, count in self.reasons.items() if reason not in INELIGIBLE)

    @property
    def match_percent(self) -> float | None:
        """Return no percentage when the pass had no eligible flows."""
        return 100 * self.matched / self.eligible if self.eligible else None


@dataclass(frozen=True)
class ProcessMatch:
    """Auditable evidence class. Confidence describes identity evidence, not risk."""

    reason: str
    sample_id: int | None = None
    confidence: str = "none"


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
        address = ip_address(value) if value else None
        if isinstance(address, IPv6Address) and not address.scope_id:
            return address.ipv4_mapped or address
        return address
    except ValueError:
        return None


def match_process(db: sqlite3.Connection, flow: sqlite3.Row, window: int, *, past_only: bool = False) -> int | None:
    """Find a corroborated process snapshot or abstain on insufficient/conflicting evidence."""
    return explain_match(db, flow, window, past_only=past_only).sample_id


def explain_match(db: sqlite3.Connection, flow: sqlite3.Row, window: int, *, past_only: bool = False) -> ProcessMatch:
    """Classify evidence for one flow without letting a later sample leak into past-only features."""
    protocol, direction = flow["protocol"], flow["direction"]
    if protocol not in ("TCP", "UDP"):
        return ProcessMatch("unsupported_transport")
    if direction not in ("inbound", "outbound", "local"):
        return ProcessMatch("unknown_direction")
    # Local-to-local rows describe the sender. The reverse flow represents the other side.
    local, peer = ("dst", "src") if direction == "inbound" else ("src", "dst")
    address, remote = _ip(flow[local + "_ip"]), _ip(flow[peer + "_ip"])
    port, remote_port = flow[local + "_port"], flow[peer + "_port"]
    if (address is None or remote is None or address.version != remote.version
            or address.is_unspecified or remote.is_unspecified or not port or not remote_port):
        return ProcessMatch("invalid_endpoint")
    # An unscoped link-local address can be present on more than one adapter.
    if any(isinstance(ip, IPv6Address) and ip.is_link_local and not ip.scope_id for ip in (address, remote)):
        return ProcessMatch("missing_scope")

    first, last = flow["first_seen_ms"], flow["last_seen_ms"]
    low, high = first - window, last if past_only else last + window
    host, hint = flow["host_id"], flow["process_id"]
    sql = """SELECT pid, process_start_ms, local_ip, remote_ip, remote_port, socket_status, observed_at_ms
             FROM process_events WHERE host_id=? AND local_port=? AND protocol=?
             AND observed_at_ms BETWEEN ? AND ?"""
    params = [host, port, protocol, low, high]
    owner = None
    exact = False
    reason = "no_socket"
    for sock in db.execute(sql, params):
        bound = _ip(sock["local_ip"])
        if bound is None or bound.version != address.version or (bound != address and not bound.is_unspecified):
            continue
        if protocol == "TCP" and sock["socket_status"] in ("LISTEN", "TIME_WAIT", "CLOSE", "CLOSED", "DELETE_TCB"):
            if reason == "no_socket":
                reason = "listener_or_inactive"
            continue
        exact_peer = sock["remote_port"] == remote_port and _ip(sock["remote_ip"]) == remote
        unconnected = protocol == "UDP" and sock["remote_port"] is None and sock["remote_ip"] is None
        if not (exact_peer or unconnected):
            reason = "peer_mismatch"
            continue
        pid, start = sock["pid"], sock["process_start_ms"]
        if pid is None or pid <= 0 or start is None or start > sock["observed_at_ms"]:
            return ProcessMatch("unknown_identity")
        if start > first:
            return ProcessMatch("birth_after_flow_start")
        if hint is not None and hint != pid:
            return ProcessMatch("pid_conflict")
        identity = (pid, start)
        if owner is not None and owner != identity:
            return ProcessMatch("pid_reuse" if owner[0] == pid else "multiple_owners")
        owner = identity
        # A wildcard binding or peerless UDP socket needs an independent flow PID.
        exact |= exact_peer and bound == address

    if owner is None:
        if reason == "no_socket" and not past_only:
            sample = db.execute("""SELECT 1 FROM process_events INDEXED BY ix_process_observed
                WHERE observed_at_ms BETWEEN ? AND ?
                AND host_id=? AND protocol IS NULL LIMIT 1""", (low, high, host)).fetchone()
            if sample is None:
                reason = "missing_host_samples"
        return ProcessMatch(reason)
    if not exact and hint is None:
        return ProcessMatch("unverified_binding")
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
        return ProcessMatch("pid_reuse")
    if db.execute("""SELECT 1 FROM process_lifecycle WHERE host_id=? AND pid=? AND process_start_ms=?
            AND event_type='terminated' AND observed_at_ms<=? LIMIT 1""", (host, *owner, last)).fetchone():
        return ProcessMatch("observed_exit")
    row = db.execute("""
        SELECT id FROM process_events
        WHERE host_id=? AND pid=? AND process_start_ms=? AND protocol IS NULL
          AND observed_at_ms BETWEEN ? AND ? AND observed_at_ms >= process_start_ms
        ORDER BY ABS(observed_at_ms - ?), observed_at_ms, id LIMIT 1
    """, (host, *owner, low, high, last)).fetchone()
    if row is None:
        return ProcessMatch("missing_process_snapshot")
    if exact:
        return ProcessMatch("exact_socket", row["id"], "high")
    return ProcessMatch("pid_confirmed_binding", row["id"], "moderate")


def _unchanged(flow: sqlite3.Row, match: ProcessMatch) -> bool:
    """Include late changes to evidence even when both decisions abstain."""
    return (flow["decision"] is not None and flow["previous"] == match.sample_id
            and flow["stamp"] == flow["last_seen_ms"] and flow["match_reason"] == match.reason
            and flow["identity_confidence"] == match.confidence)


def _decisions(db: sqlite3.Connection, cursor: int, end_id: int, since_ms: int | None,
               window_ms: int) -> list[tuple[sqlite3.Row, ProcessMatch]]:
    """Read one bounded input batch and its first persisted decisions in ID order."""
    sql = """SELECT n.*, c.id AS decision, c.process_event_id AS previous, c.observed_at_ms AS stamp,
                    c.match_reason, c.identity_confidence
             FROM network_events n LEFT JOIN correlated_events c ON c.id=(
                 SELECT MIN(id) FROM correlated_events WHERE network_event_id=n.id)
             WHERE n.id>? AND n.id<=?"""
    params = [cursor, end_id]
    if since_ms is not None:
        sql += " AND n.last_seen_ms>=?"
        params.append(since_ms)
    rows = db.execute(sql + " ORDER BY n.id LIMIT ?", (*params, _BATCH_SIZE))
    return [(row, explain_match(db, row, window_ms)) for row in rows]


def _save_decisions(db: sqlite3.Connection, batch: list[tuple[sqlite3.Row, ProcessMatch]],
                    stats: CorrelationStats) -> None:
    """Write only changes, preserving IDs and the existing order of new decisions."""
    inserts, updates = [], []
    for flow, match in batch:
        stats.reasons[match.reason] = stats.reasons.get(match.reason, 0) + 1
        process = match.sample_id
        stamp, flow_id = flow["last_seen_ms"], flow["id"]
        if process is None:
            stats.unresolved += 1
        else:
            stats.matched += 1
        values = (process, stamp, match.reason, match.confidence, flow_id)
        if flow["decision"] is None:
            inserts.append(values)
        elif not _unchanged(flow, match):
            updates.append(values)
    if inserts:
        db.executemany("""INSERT INTO correlated_events
            (process_event_id,observed_at_ms,match_reason,identity_confidence,network_event_id)
            VALUES (?,?,?,?,?)""", inserts)
    if updates:
        db.executemany("""UPDATE correlated_events SET process_event_id=?,observed_at_ms=?,
                          match_reason=?,identity_confidence=?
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
                if all(_unchanged(r, match) for r, match in batch):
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
