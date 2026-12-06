"""SQLite schema and transaction-scoped connections for NetSentry."""

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from threading import Lock


# Collectors in this service share one configured SQLite database.
_WRITE_LOCK = Lock()


@contextmanager
def write_transaction(connection: sqlite3.Connection) -> Iterator[None]:
    """Serialize the service's writers before entering a SQLite transaction."""
    with _WRITE_LOCK, connection:
        yield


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
CREATE INDEX IF NOT EXISTS ix_process_identity
    ON process_events(host_id, pid, process_start_ms, observed_at_ms);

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

CREATE TABLE IF NOT EXISTS correlated_events (
    id INTEGER PRIMARY KEY,
    network_event_id INTEGER NOT NULL REFERENCES network_events(id),
    process_event_id INTEGER REFERENCES process_events(id),
    observed_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_correlation_network ON correlated_events(network_event_id);
CREATE INDEX IF NOT EXISTS ix_correlation_process ON correlated_events(process_event_id);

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
"""


@contextmanager
def connect(path: Path | str, *, read_only: bool = False) -> Iterator[sqlite3.Connection]:
    """Open one connection per caller/thread, managing its transaction and lifetime."""
    target = Path(path).resolve().as_uri() + "?mode=ro" if read_only else path
    connection = sqlite3.connect(target, timeout=10.0, uri=read_only)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        with connection:
            yield connection
    finally:
        connection.close()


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
