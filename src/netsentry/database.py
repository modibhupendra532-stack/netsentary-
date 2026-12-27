"""SQLite schema and transaction-scoped connections for NetSentry."""

import logging
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Condition, Lock, current_thread, local


LOG = logging.getLogger(__name__)
LOCK_WAIT_WARN_SECONDS = 1.0
BULK_YIELD_SECONDS = 0.5
_holder: tuple[str, float] | None = None
_local = local()
_turn = Condition()
_urgent_waiting = 0


def set_priority(urgent: bool) -> None:
    """Mark the calling thread as latency-critical. Its writes go ahead of bulk telemetry writes."""
    _local.urgent = urgent


# Collectors in this service share one configured SQLite database.
_WRITE_LOCK = Lock()


def _take_lock(urgent: bool) -> None:
    """Acquire the write lock. Bulk writers poll and step aside while an urgent writer is waiting."""
    global _urgent_waiting
    asked = time.monotonic()
    warned = False

    def warn() -> None:
        # Slow writers explain late alerts, so name who is holding the lock while we wait.
        who = _holder
        LOG.warning("%s has waited %.1fs for the write lock held by %s", current_thread().name,
                    time.monotonic() - asked,
                    f"{who[0]} for {time.monotonic() - who[1]:.1f}s" if who else "another writer")

    if urgent:
        with _turn:
            _urgent_waiting += 1
        try:
            if not _WRITE_LOCK.acquire(timeout=LOCK_WAIT_WARN_SECONDS):
                warn()
                _WRITE_LOCK.acquire()
        finally:
            with _turn:
                _urgent_waiting -= 1
                _turn.notify_all()
        return
    yield_until = asked + BULK_YIELD_SECONDS
    while True:
        with _turn:
            while _urgent_waiting and time.monotonic() < yield_until:
                _turn.wait(0.01)
        if _WRITE_LOCK.acquire(blocking=False):
            return
        if not warned and time.monotonic() - asked >= LOCK_WAIT_WARN_SECONDS:
            warned = True
            warn()
        time.sleep(0.002)


@contextmanager
def write_transaction(connection: sqlite3.Connection) -> Iterator[None]:
    """Serialize the service's writers before entering a SQLite transaction.

    Writers that serve alerts (see set_priority) are let in first. A bulk writer yields to them for at
    most BULK_YIELD_SECONDS per transaction, so it can slow down but never starve.
    """
    global _holder
    _take_lock(getattr(_local, "urgent", False))
    try:
        _holder = (current_thread().name, time.monotonic())
        try:
            with connection:
                yield
        finally:
            _holder = None
    finally:
        _WRITE_LOCK.release()

SCHEMA = """
CREATE TABLE IF NOT EXISTS network_events (
    id INTEGER PRIMARY KEY,
    host_id TEXT NOT NULL,
    interface TEXT NOT NULL,
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL CHECK (last_seen_ms >= first_seen_ms),
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER CHECK (src_port BETWEEN 0 AND 65535),
    dst_port INTEGER CHECK (dst_port BETWEEN 0 AND 65535),
    protocol TEXT NOT NULL,
    packet_count INTEGER NOT NULL CHECK (packet_count >= 0),
    byte_count INTEGER NOT NULL CHECK (byte_count >= 0)
);
CREATE INDEX IF NOT EXISTS ix_network_host_time ON network_events(host_id, last_seen_ms);
CREATE INDEX IF NOT EXISTS ix_network_last_seen ON network_events(last_seen_ms);
CREATE INDEX IF NOT EXISTS ix_network_scan_source_target_time
    ON network_events(src_ip, dst_ip, last_seen_ms, dst_port);

CREATE TABLE IF NOT EXISTS connection_sessions (
    session_id TEXT PRIMARY KEY,
    host_id TEXT NOT NULL,
    interface TEXT NOT NULL,
    protocol TEXT NOT NULL CHECK(protocol IN ('TCP','UDP')),
    first_ip TEXT NOT NULL, first_port INTEGER NOT NULL,
    peer_ip TEXT NOT NULL, peer_port INTEGER NOT NULL,
    first_direction TEXT NOT NULL,
    initiator_basis TEXT NOT NULL CHECK(initiator_basis IN ('syn','first_seen','unknown')),
    first_seen_ms INTEGER NOT NULL,
    last_seen_ms INTEGER NOT NULL CHECK(last_seen_ms >= first_seen_ms),
    duration_ms INTEGER GENERATED ALWAYS AS (last_seen_ms-first_seen_ms) VIRTUAL,
    forward_packets INTEGER NOT NULL, reverse_packets INTEGER NOT NULL,
    state TEXT NOT NULL,
    handshake_complete INTEGER NOT NULL,
    suspected_retransmissions INTEGER NOT NULL,
    end_reason TEXT
);
CREATE INDEX IF NOT EXISTS ix_connections_last_seen ON connection_sessions(last_seen_ms);

CREATE TABLE IF NOT EXISTS session_events (
    session_key TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    ts INTEGER NOT NULL,
    event_type TEXT NOT NULL,
    risk REAL NOT NULL CHECK (risk BETWEEN 0 AND 100),
    alert_id INTEGER NOT NULL REFERENCES alerts(id),
    PRIMARY KEY (session_key, alert_id)
);
CREATE INDEX IF NOT EXISTS ix_session_events_source_time ON session_events(src_ip, ts);
CREATE INDEX IF NOT EXISTS ix_session_events_alert ON session_events(alert_id);

CREATE TABLE IF NOT EXISTS forecasts_v2 (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL UNIQUE REFERENCES alerts(id),
    session_key TEXT NOT NULL,
    issued_at_ms INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('not_trained', 'abstain', 'ok')),
    escalation_probability REAL CHECK (
        escalation_probability IS NULL OR escalation_probability BETWEEN 0 AND 1
    ),
    next_steps_json TEXT NOT NULL CHECK (json_valid(next_steps_json)),
    confidence REAL NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    model_version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_forecasts_v2_session_time
    ON forecasts_v2(session_key, issued_at_ms);

CREATE TABLE IF NOT EXISTS host_baseline (
    host_id TEXT NOT NULL,
    hour_start_ms INTEGER NOT NULL,
    flows INTEGER NOT NULL CHECK (flows >= 0),
    bytes INTEGER NOT NULL CHECK (bytes >= 0),
    distinct_destination_ips INTEGER NOT NULL CHECK (distinct_destination_ips >= 0),
    distinct_destination_ports INTEGER NOT NULL CHECK (distinct_destination_ports >= 0),
    PRIMARY KEY (host_id, hour_start_ms)
);
CREATE INDEX IF NOT EXISTS ix_host_baseline_hour ON host_baseline(hour_start_ms);

CREATE TABLE IF NOT EXISTS component_heartbeat (
    component TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    status TEXT NOT NULL,
    detail TEXT
);

CREATE TABLE IF NOT EXISTS traffic_totals (
    direction TEXT PRIMARY KEY,
    packet_count INTEGER NOT NULL,
    byte_count INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS flow_dns_domains (
    network_event_id INTEGER NOT NULL REFERENCES network_events(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    question_count INTEGER NOT NULL CHECK (question_count > 0),
    PRIMARY KEY (network_event_id, name)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS process_events (
    id INTEGER PRIMARY KEY,
    host_id TEXT NOT NULL,
    observed_at_ms INTEGER NOT NULL,
    pid INTEGER CHECK (pid >= 0),
    process_start_ms INTEGER,
    parent_pid INTEGER CHECK (parent_pid >= 0),
    process_name TEXT,
    cpu_percent REAL CHECK (cpu_percent >= 0),
    rss_bytes INTEGER CHECK (rss_bytes >= 0),
    local_ip TEXT,
    local_port INTEGER CHECK (local_port BETWEEN 0 AND 65535),
    remote_ip TEXT,
    remote_port INTEGER CHECK (remote_port BETWEEN 0 AND 65535),
    protocol TEXT
);
CREATE INDEX IF NOT EXISTS ix_process_socket_time
    ON process_events(host_id, local_ip, local_port, observed_at_ms);
-- IPv6 match candidates cannot be restricted by the textual form of local_ip.
CREATE INDEX IF NOT EXISTS ix_process_port_time
    ON process_events(host_id, local_port, protocol, observed_at_ms) WHERE local_port IS NOT NULL;
CREATE INDEX IF NOT EXISTS ix_process_observed ON process_events(observed_at_ms);
CREATE INDEX IF NOT EXISTS ix_process_identity
    ON process_events(host_id, pid, process_start_ms, observed_at_ms);

CREATE TABLE IF NOT EXISTS process_lifecycle (
    id INTEGER PRIMARY KEY,
    host_id TEXT NOT NULL,
    observed_at_ms INTEGER NOT NULL,
    pid INTEGER NOT NULL,
    process_start_ms INTEGER NOT NULL,
    event_type TEXT NOT NULL CHECK(event_type IN ('baseline','created','discovered','terminated')),
    parent_pid INTEGER,
    parent_start_ms INTEGER,
    process_name TEXT
);
CREATE INDEX IF NOT EXISTS ix_lifecycle_time ON process_lifecycle(observed_at_ms);
CREATE INDEX IF NOT EXISTS ix_lifecycle_identity
    ON process_lifecycle(host_id, pid, process_start_ms, event_type, observed_at_ms);

CREATE TABLE IF NOT EXISTS host_network_counters (
    id INTEGER PRIMARY KEY,
    host_id TEXT NOT NULL,
    observed_at_ms INTEGER NOT NULL,
    bytes_sent INTEGER NOT NULL,
    bytes_recv INTEGER NOT NULL,
    packets_sent INTEGER NOT NULL,
    packets_recv INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_host_network_time ON host_network_counters(host_id, observed_at_ms);
CREATE INDEX IF NOT EXISTS ix_host_counters_observed ON host_network_counters(observed_at_ms);

CREATE TABLE IF NOT EXISTS correlated_events (
    id INTEGER PRIMARY KEY,
    network_event_id INTEGER NOT NULL REFERENCES network_events(id),
    process_event_id INTEGER REFERENCES process_events(id),
    observed_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_correlation_network ON correlated_events(network_event_id);
CREATE INDEX IF NOT EXISTS ix_correlation_process ON correlated_events(process_event_id);
CREATE INDEX IF NOT EXISTS ix_correlation_time ON correlated_events(observed_at_ms);

CREATE TABLE IF NOT EXISTS feature_vectors (
    id INTEGER PRIMARY KEY,
    correlated_event_id INTEGER NOT NULL REFERENCES correlated_events(id),
    window_start_ms INTEGER NOT NULL,
    window_end_ms INTEGER NOT NULL CHECK (window_end_ms >= window_start_ms),
    schema_version INTEGER NOT NULL CHECK (schema_version >= 1),
    features_json TEXT NOT NULL CHECK (json_valid(features_json))
);
CREATE INDEX IF NOT EXISTS ix_features_event_time
    ON feature_vectors(correlated_event_id, window_end_ms);
CREATE INDEX IF NOT EXISTS ix_features_time_version ON feature_vectors(window_end_ms, schema_version);

CREATE TABLE IF NOT EXISTS forecasts (
    id INTEGER PRIMARY KEY,
    feature_vector_id INTEGER NOT NULL REFERENCES feature_vectors(id),
    issued_at_ms INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('next_event', 'horizon_risk')),
    horizon_seconds INTEGER,
    class_name TEXT NOT NULL,
    probability REAL NOT NULL CHECK (probability BETWEEN 0 AND 1),
    status TEXT NOT NULL,
    model_version TEXT NOT NULL,
    CHECK ((kind = 'next_event' AND horizon_seconds IS NULL) OR
           (kind = 'horizon_risk' AND horizon_seconds IS NOT NULL AND horizon_seconds > 0))
);
CREATE INDEX IF NOT EXISTS ix_forecasts_vector ON forecasts(feature_vector_id);
CREATE INDEX IF NOT EXISTS ix_forecasts_kind_time ON forecasts(kind, issued_at_ms);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    feature_vector_id INTEGER NOT NULL REFERENCES feature_vectors(id),
    primary_forecast_id INTEGER REFERENCES forecasts(id),
    created_at_ms INTEGER NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    risk_score REAL NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
    title TEXT NOT NULL,
    explanation TEXT NOT NULL,
    evidence_json TEXT NOT NULL CHECK (json_valid(evidence_json))
);
CREATE INDEX IF NOT EXISTS ix_alerts_vector ON alerts(feature_vector_id);
CREATE INDEX IF NOT EXISTS ix_alerts_forecast ON alerts(primary_forecast_id);
CREATE INDEX IF NOT EXISTS ix_alerts_severity_time ON alerts(severity, created_at_ms);

CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY,
    alert_id INTEGER NOT NULL REFERENCES alerts(id),
    previous_action_id INTEGER REFERENCES actions(id),
    recorded_at_ms INTEGER NOT NULL,
    action_type TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    actor TEXT NOT NULL,
    expires_at_ms INTEGER,
    details_json TEXT CHECK (details_json IS NULL OR json_valid(details_json))
);
CREATE INDEX IF NOT EXISTS ix_actions_alert_time ON actions(alert_id, recorded_at_ms);
CREATE INDEX IF NOT EXISTS ix_actions_previous ON actions(previous_action_id);
CREATE TABLE IF NOT EXISTS prevention_switch (
    id INTEGER PRIMARY KEY, recorded_at_ms INTEGER NOT NULL,
    stopped INTEGER NOT NULL CHECK(stopped IN (0,1)), actor TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS prevention_reviews (
    request INTEGER PRIMARY KEY REFERENCES actions(id) ON DELETE CASCADE,
    recorded_at_ms INTEGER NOT NULL, outcome TEXT NOT NULL CHECK(outcome IN ('false_block','justified'))
);
"""


@contextmanager
def connect(path: Path | str, *, read_only: bool = False) -> Iterator[sqlite3.Connection]:
    """Open one connection per caller/thread, managing its transaction and lifetime."""
    target = Path(path).resolve().as_uri() + "?mode=ro" if read_only else path
    connection = sqlite3.connect(target, timeout=10.0, uri=read_only)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        # In WAL mode NORMAL syncs at checkpoints instead of every commit. The file cannot be corrupted,
        # and short write locks keep capture, host telemetry and live detection from stalling each other.
        connection.execute("PRAGMA synchronous = NORMAL")
        with connection:
            yield connection
    finally:
        connection.close()


def storage_usage(path: Path | str) -> dict[str, int]:
    """Report SQLite file growth and reusable space without forcing a checkpoint."""
    database = Path(path)
    with connect(database, read_only=True) as db:
        page_size = db.execute("PRAGMA page_size").fetchone()[0]
        free_pages = db.execute("PRAGMA freelist_count").fetchone()[0]
        sizes = {"database_bytes": database.stat().st_size, "reusable_bytes": free_pages * page_size}
        for suffix in ("wal", "shm"):
            try:
                sizes[suffix + "_bytes"] = Path(str(database) + "-" + suffix).stat().st_size
            except FileNotFoundError:
                sizes[suffix + "_bytes"] = 0
    return sizes


def initialize_database(path: Path | str) -> None:
    """Create the storage directory and all schema objects in one transaction."""
    database_path = Path(path)
    database_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Write-ahead logging lets the dashboard read while capture writes.
    setup = sqlite3.connect(database_path, timeout=10.0)
    try:
        setup.execute("PRAGMA journal_mode=WAL")
    finally:
        setup.close()
    with connect(database_path) as connection:
        connection.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
        decisions = {row["name"] for row in connection.execute("PRAGMA table_info(correlated_events)")}
        for name, default in (("match_reason", "legacy"), ("identity_confidence", "unknown")):
            if name not in decisions:
                connection.execute(f"ALTER TABLE correlated_events ADD COLUMN {name} TEXT NOT NULL DEFAULT '{default}'")
        forecast_columns = {row["name"] for row in connection.execute("PRAGMA table_info(forecasts)")}
        if "details_json" not in forecast_columns:
            connection.execute("""ALTER TABLE forecasts ADD COLUMN details_json TEXT
                               CHECK (details_json IS NULL OR json_valid(details_json))""")
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(network_events)")}
        # Phase 0 databases may already contain observations and references to their IDs.
        for name, sql_type in (
            ("direction", "TEXT"), ("tcp_flags", "INTEGER"), ("dns_query", "TEXT"),
            ("http_method", "TEXT"), ("http_path", "TEXT"), ("tls_sni", "TEXT"),
            ("process_id", "INTEGER"), ("syn_count", "INTEGER"), ("dns_query_count", "INTEGER"),
            ("dns_response_count", "INTEGER"), ("dns_response_bytes", "INTEGER"),
            ("reply_count", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if name not in columns:
                connection.execute(f"ALTER TABLE network_events ADD COLUMN {name} {sql_type}")
        # Legacy rows have NULL direction. Port -1 is outside the valid port range.
        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS ux_network_capture_minute ON network_events (
                host_id, interface, src_ip, IFNULL(src_port, -1), dst_ip, IFNULL(dst_port, -1),
                protocol, (first_seen_ms / 60000)
            ) WHERE direction IS NOT NULL
        """)
        process_columns = {row["name"] for row in connection.execute("PRAGMA table_info(process_events)")}
        for name in ("executable_path", "username", "socket_status"):
            if name not in process_columns:
                connection.execute(f"ALTER TABLE process_events ADD COLUMN {name} TEXT")
        if connection.execute("SELECT 1 FROM traffic_totals LIMIT 1").fetchone() is None:
            connection.execute("""
                INSERT INTO traffic_totals(direction,packet_count,byte_count)
                SELECT COALESCE(direction,'unknown'),SUM(packet_count),SUM(byte_count)
                FROM network_events GROUP BY COALESCE(direction,'unknown')
            """)
        connection.execute("""
            CREATE TRIGGER IF NOT EXISTS tr_network_totals_insert AFTER INSERT ON network_events
            BEGIN
                INSERT INTO traffic_totals(direction,packet_count,byte_count)
                VALUES(COALESCE(NEW.direction,'unknown'),NEW.packet_count,NEW.byte_count)
                ON CONFLICT(direction) DO UPDATE SET
                    packet_count=packet_count+excluded.packet_count,
                    byte_count=byte_count+excluded.byte_count;
            END
        """)
        connection.execute("""
            CREATE TRIGGER IF NOT EXISTS tr_network_totals_update AFTER UPDATE OF
                direction,packet_count,byte_count ON network_events
            BEGIN
                UPDATE traffic_totals SET
                    packet_count=packet_count-OLD.packet_count,
                    byte_count=byte_count-OLD.byte_count
                WHERE direction=COALESCE(OLD.direction,'unknown');
                INSERT INTO traffic_totals(direction,packet_count,byte_count)
                VALUES(COALESCE(NEW.direction,'unknown'),NEW.packet_count,NEW.byte_count)
                ON CONFLICT(direction) DO UPDATE SET
                    packet_count=packet_count+excluded.packet_count,
                    byte_count=byte_count+excluded.byte_count;
            END
        """)
        connection.execute("""
            CREATE TRIGGER IF NOT EXISTS tr_network_totals_delete AFTER DELETE ON network_events
            BEGIN
                UPDATE traffic_totals SET
                    packet_count=packet_count-OLD.packet_count,
                    byte_count=byte_count-OLD.byte_count
                WHERE direction=COALESCE(OLD.direction,'unknown');
            END
        """)
