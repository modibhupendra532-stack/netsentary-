"""Persist normalized network flows and host metadata in SQLite."""

import json
import logging
import sqlite3
from time import monotonic, time_ns
from collections.abc import Sequence
from dataclasses import dataclass
from typing import NamedTuple

from .database import write_transaction
from .severity import severity_for
from .tracking import Session

LOG = logging.getLogger(__name__)
SLOW_BATCH_SECONDS = 1.0
_ROWS_PER_STATEMENT = 40  # Up to 18 columns per row stays below SQLite's older 999 variable limit.


@dataclass(frozen=True)
class Observation:
    """Metadata from one IP packet. Application fields are optional and pre-sanitized."""

    timestamp_ms: int
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    protocol: str
    size: int
    direction: str
    tcp_flags: int | None = None
    dns_query: str | None = None
    http_method: str | None = None
    http_path: str | None = None
    tls_sni: str | None = None
    dns_questions: tuple[str, ...] | None = None
    dns_response_size: int | None = None
    tcp_seq: int | None = None
    tcp_ack: int | None = None
    tcp_length: int = 0


_UPSERT_HEAD = """
INSERT INTO network_events (
    host_id, interface, first_seen_ms, last_seen_ms, src_ip, src_port, dst_ip, dst_port,
    protocol, packet_count, byte_count, direction, tcp_flags, dns_query, http_method,
    http_path, tls_sni, process_id, syn_count, dns_query_count, dns_response_count, dns_response_bytes,
    reply_count
) VALUES """
_UPSERT_ROW = "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)"
_UPSERT_TAIL = """
ON CONFLICT DO UPDATE SET
    first_seen_ms = MIN(first_seen_ms, excluded.first_seen_ms),
    last_seen_ms = MAX(last_seen_ms, excluded.last_seen_ms),
    packet_count = packet_count + excluded.packet_count,
    reply_count = reply_count + excluded.reply_count,
    byte_count = byte_count + excluded.byte_count,
    syn_count = syn_count + excluded.syn_count,
    dns_query_count = dns_query_count + excluded.dns_query_count,
    dns_response_count = dns_response_count + excluded.dns_response_count,
    dns_response_bytes = dns_response_bytes + excluded.dns_response_bytes,
    tcp_flags = CASE WHEN excluded.tcp_flags IS NULL THEN tcp_flags
                     ELSE COALESCE(tcp_flags, 0) | excluded.tcp_flags END,
    dns_query = COALESCE(excluded.dns_query, dns_query),
    http_method = COALESCE(excluded.http_method, http_method),
    http_path = CASE WHEN excluded.http_method IS NULL THEN http_path ELSE excluded.http_path END,
    tls_sni = COALESCE(excluded.tls_sni, tls_sni)
"""
_FLOW_ROWS_PER_STATEMENT = 40  # 22 values per row stays under SQLite's older 999 variable limit


def _flow_values(values: dict) -> list:
    """The bound values of one flow, in the column order of _UPSERT_ROW."""
    return [values["host_id"], values["interface"], values["timestamp_ms"], values["timestamp_ms"],
            values["src_ip"], values["src_port"], values["dst_ip"], values["dst_port"], values["protocol"],
            1, values["size"], values["direction"], values["tcp_flags"], values["dns_query"],
            values["http_method"], values["http_path"], values["tls_sni"], values["syn_count"],
            values["dns_query_count"], values["dns_response_count"], values["dns_response_bytes"],
            values["reply_count"]]


def _upsert_flows(connection: sqlite3.Connection, rows: list[list], *, returning: bool = False):
    """Merge flows in one statement. Rows apply in order, so repeats of a flow still add up."""
    return connection.execute(_UPSERT_HEAD + ", ".join([_UPSERT_ROW] * len(rows)) + _UPSERT_TAIL
                              + (" RETURNING id" if returning else ""),
                              [value for row in rows for value in row])


_SESSION_INSERT = """
    INSERT INTO connection_sessions (
        session_id,host_id,interface,protocol,first_ip,first_port,peer_ip,peer_port,
        first_direction,initiator_basis,first_seen_ms,last_seen_ms,forward_packets,
        reverse_packets,state,handshake_complete,suspected_retransmissions,end_reason
    ) VALUES """
_SESSION_UPDATE = """
    ON CONFLICT(session_id) DO UPDATE SET
        first_seen_ms=excluded.first_seen_ms,last_seen_ms=excluded.last_seen_ms,
        forward_packets=excluded.forward_packets,reverse_packets=excluded.reverse_packets,
        state=excluded.state,handshake_complete=excluded.handshake_complete,
        suspected_retransmissions=excluded.suspected_retransmissions,end_reason=excluded.end_reason
"""


def _upsert_sessions(connection: sqlite3.Connection, host_id: str, interface: str,
                     sessions: Sequence[Session]) -> None:
    """Apply multiple snapshots per SQLite step, including during shutdown and idle expiry."""
    row = "(" + ",".join(["?"] * 18) + ")"
    for start in range(0, len(sessions), _ROWS_PER_STATEMENT):
        chunk = sessions[start:start + _ROWS_PER_STATEMENT]
        connection.execute(_SESSION_INSERT + ",".join([row] * len(chunk)) + _SESSION_UPDATE,
                           [value for session in chunk for value in session.values(host_id, interface)])


def _metadata_rows(host: str, interface: str, batch: Sequence[Observation],
                   replies: Sequence[bool]) -> list[list] | None:
    """Fold repeated updates after ordered session tracking, matching the minute index."""
    grouped = {}
    for item, reply in zip(batch, replies):
        if (item.dns_questions is not None or item.dns_query is not None or item.dns_response_size is not None
                or item.http_method is not None or item.http_path is not None or item.tls_sni is not None
                or (item.protocol == "TCP" and item.tcp_flags is None)):
            return None  # Preserve application metadata ordering and nullable SYN counts.
        at = item.timestamp_ms
        key = (item.src_ip, item.src_port, item.dst_ip, item.dst_port, item.protocol, at//60000)
        syn = int(item.protocol == "TCP" and bool((item.tcp_flags or 0) & 2))
        row = grouped.get(key)
        if row is None:
            grouped[key] = [host, interface, at, at, *key[:5], 1, item.size, item.direction,
                            item.tcp_flags, None, None, None, None, syn, 0, 0, 0, int(reply)]
        else:
            row[2] = min(row[2], at)
            row[3] = max(row[3], at)
            row[9] += 1
            row[10] += item.size
            if item.tcp_flags is not None:
                row[12] = (row[12] or 0) | item.tcp_flags
            row[17] += syn
            row[21] += int(reply)
    return list(grouped.values())


def store_observations(connection: sqlite3.Connection, host_id: str, interface: str,
                       batch: Sequence[Observation], *, replies: Sequence[bool] | None = None,
                       sessions: Sequence[Session] = ()) -> None:
    """Merge one batch atomically. SQLite's unique flow index also covers absent ports."""
    if replies is not None and len(replies) != len(batch):
        raise ValueError("One reply classification is required per observation")
    if replies is not None and len(batch) > 1:
        rows = _metadata_rows(host_id, interface, batch, replies)
        if rows is not None:
            with write_transaction(connection):
                for start in range(0, len(rows), _FLOW_ROWS_PER_STATEMENT):
                    _upsert_flows(connection, rows[start:start+_FLOW_ROWS_PER_STATEMENT])
                if sessions:
                    _upsert_sessions(connection, host_id, interface, sessions)
            return
    context = {"host_id": host_id, "interface": interface}
    with write_transaction(connection):
        pending: list[list] = []
        for index, item in enumerate(batch):
            names = item.dns_questions
            if names is None and item.dns_query is not None:
                names = (item.dns_query,)
            values = vars(item) | context | {
                "reply_count": int(replies[index]) if replies is not None else 0,
                "syn_count": int(bool((item.tcp_flags or 0) & 2)) if item.protocol == "TCP" else 0,
                "dns_query_count": int(names is not None),
                "dns_response_count": int(item.dns_response_size is not None),
                "dns_response_bytes": item.dns_response_size or 0,
            }
            if item.protocol == "TCP" and item.tcp_flags is None:
                values["syn_count"] = None
            if names:
                # A DNS flow needs its row id, so earlier flows are merged first to keep the order.
                if pending:
                    _upsert_flows(connection, pending)
                    pending = []
                flow_id = _upsert_flows(connection, [_flow_values(values)], returning=True).fetchone()[0]
                connection.executemany("""
                    INSERT INTO flow_dns_domains(network_event_id,name,question_count) VALUES (?,?,1)
                    ON CONFLICT(network_event_id,name) DO UPDATE SET question_count=question_count+1
                """, ((flow_id, name) for name in names))
            else:
                pending.append(_flow_values(values))
                if len(pending) >= _FLOW_ROWS_PER_STATEMENT:
                    _upsert_flows(connection, pending)
                    pending = []
        if pending:
            _upsert_flows(connection, pending)
        if sessions:
            _upsert_sessions(connection, host_id, interface, sessions)


class ProcessEvent(NamedTuple):
    """A process sample or a socket observation with its kernel-reported owner."""

    observed_at_ms: int
    pid: int | None
    process_start_ms: int | None = None
    parent_pid: int | None = None
    process_name: str | None = None
    executable_path: str | None = None
    username: str | None = None
    cpu_percent: float | None = None
    rss_bytes: int | None = None
    protocol: str | None = None
    local_ip: str | None = None
    local_port: int | None = None
    remote_ip: str | None = None
    remote_port: int | None = None
    socket_status: str | None = None


class NetworkCounters(NamedTuple):
    """Cumulative system-wide network I/O reported by psutil at one poll."""

    observed_at_ms: int
    bytes_sent: int
    bytes_recv: int
    packets_sent: int
    packets_recv: int


class ProcessLifecycle(NamedTuple):
    """An observed transition with the parent identity if independently verified."""

    observed_at_ms: int
    pid: int
    process_start_ms: int
    event_type: str
    parent_pid: int | None
    parent_start_ms: int | None
    process_name: str | None


HostEvent = ProcessEvent | NetworkCounters | ProcessLifecycle


def store_host_events(connection: sqlite3.Connection, host_id: str, batch: Sequence[HostEvent]) -> None:
    """Commit process, socket and host-wide observations together on the writer connection."""
    started = inserted = monotonic()
    with write_transaction(connection):
        started = monotonic()  # The lock is ours now, so waiting for it is not counted below.
        for model, table in ((ProcessEvent, "process_events"), (NetworkCounters, "host_network_counters"),
                             (ProcessLifecycle, "process_lifecycle")):
            columns = ", ".join(("host_id", *model._fields))
            placeholders = ", ".join("?" for _ in range(len(model._fields) + 1))
            rows = [(host_id, *event) for event in batch if isinstance(event, model)]
            # Several rows per statement. Each statement step hands the interpreter lock to other
            # threads once, and with busy threads that handoff cost more than the insert itself.
            for start in range(0, len(rows), _ROWS_PER_STATEMENT):
                chunk = rows[start:start + _ROWS_PER_STATEMENT]
                connection.execute(
                    f"INSERT INTO {table} ({columns}) VALUES " + ", ".join([f"({placeholders})"] * len(chunk)),
                    [value for row in chunk for value in row],
                )
        inserted = monotonic()
    done = monotonic()
    if done - started >= SLOW_BATCH_SECONDS:
        # Shows whether a slow writer spent its time inserting rows or committing (disk, checkpoint).
        LOG.warning("Slow host batch of %d rows: insert %.1fs, commit %.1fs", len(batch),
                    inserted - started, done - inserted)



@dataclass(frozen=True)
class DetectionAlert:
    """Evidence and severity for a detector-owned alert."""

    feature_vector_id: int
    detector: str
    title: str
    score: float
    explanation: str
    evidence: list[dict]


RISK_SOURCE = "netsentry.risk.v1"


def split_risk_evidence(evidence: list[dict]) -> tuple[list[dict], dict | None]:
    """Separate detector measurements from the risk assessment appended to a detector alert."""
    if len(evidence) > 1 and evidence[-1].get("source") == RISK_SOURCE:
        return evidence[:-1], evidence[-1]
    return evidence, None


def reconcile_detection_alerts(db: sqlite3.Connection, desired: dict[tuple[int, str], DetectionAlert],
                               enabled: set[str]) -> tuple[int, int, int, int]:
    """Reconcile owned alerts in the caller's transaction, preserving IDs and audit links."""
    existing = {}
    for row in db.execute("""
        SELECT *, json_extract(evidence_json,'$[0].detector') AS detector FROM alerts
        WHERE json_extract(evidence_json,'$[0].source')='netsentry.detect.v1'
    """) if enabled else ():
        if row["detector"] in enabled:
            existing[row["feature_vector_id"], row["detector"]] = row
    inserted = updated = unchanged = withdrawn = 0
    for key, alert in desired.items():
        payload = json.dumps(alert.evidence, allow_nan=False, sort_keys=True, separators=(",", ":"))
        severity = severity_for(alert.score)
        values = (alert.title, alert.explanation, alert.score, severity, payload)
        old = existing.pop(key, None)
        if old is None:
            db.execute("""INSERT INTO alerts
                (feature_vector_id,created_at_ms,title,explanation,risk_score,severity,evidence_json)
                VALUES (?,?,?,?,?,?,?)""", (alert.feature_vector_id, time_ns() // 1_000_000, *values))
            inserted += 1
        else:
            measurements, assessment = split_risk_evidence(json.loads(old["evidence_json"]))
            # Compare detector-owned inputs, so replay preserves an unchanged composite assessment.
            if assessment is not None:
                original = assessment["detector_input"]
                same = (old["title"] == alert.title and original["explanation"] == alert.explanation
                        and original["score"] == alert.score and measurements == alert.evidence)
            else:
                same = tuple(old[k] for k in ("title", "explanation", "risk_score", "severity", "evidence_json")) == values
            if same:
                unchanged += 1
                continue
            db.execute("UPDATE alerts SET title=?,explanation=?,risk_score=?,severity=?,evidence_json=?,primary_forecast_id=NULL WHERE id=?",
                       (*values, old["id"]))
            updated += 1
    for row in existing.values():
        evidence, _ = split_risk_evidence(json.loads(row["evidence_json"]))
        if evidence[0].get("state") != "withdrawn":
            evidence[0]["state"] = "withdrawn"
            db.execute("""UPDATE alerts SET risk_score=0,severity='low',explanation=?,evidence_json=?,primary_forecast_id=NULL WHERE id=?""",
                       ("Withdrawn after replay of revised telemetry.", json.dumps(evidence), row["id"]))
            withdrawn += 1
    return inserted, updated, unchanged, withdrawn
