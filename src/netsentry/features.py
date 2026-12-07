"""Build point-in-time detection and forecasting features from correlated flow events."""

import json
import logging
import math
import sqlite3
from collections import Counter, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from statistics import mean, pstdev

from .correlate import match_process
from .database import connect, write_transaction


LOG = logging.getLogger(__name__)
SCHEMA_VERSION = 1
DNS_PORTS = {53, 5353, 5355}


class FeatureError(RuntimeError):
    """Feature generation could not complete atomically."""


@dataclass
class FeatureStats:
    """Number of persisted or reused vectors in one replay."""

    inserted: int = 0
    updated: int = 0
    unchanged: int = 0


@dataclass(frozen=True)
class _Flow:
    cid: int
    ts: int
    dst: str
    port: int | None
    direction: str | None
    packets: int
    size: int
    syn: int | None
    queries: int | None
    replies: int | None
    reply_bytes: int | None
    names: dict[str, int] | None
    kind: str


def _flow(db: sqlite3.Connection, row: sqlite3.Row) -> _Flow:
    """Read measured counters, retaining uncertainty for old or partially measured buckets."""
    proto, packets = row["protocol"], row["packet_count"]
    syn, flags = row["syn_count"], row["tcp_flags"]
    if syn is None:
        if proto != "TCP" or (flags is not None and not flags & 2):
            syn = 0
        elif packets == 1 and flags is not None:
            syn = 1
    queries, replies, size = row["dns_query_count"], row["dns_response_count"], row["dns_response_bytes"]
    names: dict[str, int] | None = {}
    if queries is None:
        if proto not in ("TCP", "UDP") or not DNS_PORTS.intersection((row["src_port"], row["dst_port"])):
            queries = replies = size = 0
        else:
            names = None
            if packets == 1 and row["dns_query"] is not None:
                queries, replies, size = 1, 0, 0
    elif queries:
        names = dict(db.execute("SELECT name,question_count FROM flow_dns_domains WHERE network_event_id=?",
                                (row["id"],)))
    if queries or row["dns_query"]:
        kind = "dns_query"
    elif replies:
        kind = "dns_response"
    elif row["http_method"]:
        kind = "http_request"
    elif row["tls_sni"]:
        kind = "tls_client_hello"
    else:
        kind = f"{proto.lower()}_{row['direction'] or 'unknown'}"
    return _Flow(row["cid"], row["observed_at_ms"], row["dst_ip"], row["dst_port"], row["direction"],
                 packets, row["byte_count"], syn, queries, replies, size, names, kind)


def _total(values: Iterable[int | None]) -> int | None:
    result = 0
    for value in values:
        if value is None:
            return None
        result += value
    return result


def _network_dns(window: Sequence[_Flow], seconds: int) -> tuple[dict, dict]:
    """Aggregate completed flow buckets in the trailing time window."""
    outgoing = sum(f.packets for f in window if f.direction == "outbound")
    incoming = sum(f.packets for f in window if f.direction == "inbound")
    gaps = [right.ts - left.ts for left, right in zip(window, window[1:])]
    queries = _total(f.queries for f in window)
    replies = _total(f.replies for f in window)
    reply_bytes = _total(f.reply_bytes for f in window)
    network = {
        "packet_count": sum(f.packets for f in window), "byte_count": sum(f.size for f in window),
        "unique_destination_count": len({f.dst for f in window}),
        "unique_port_count": len({f.port for f in window if f.port is not None}),
        "syn_count": _total(f.syn for f in window), "dns_query_count": queries,
        "outbound_packets": outgoing, "inbound_packets": incoming,
        "outbound_inbound_ratio": outgoing / incoming if incoming else None,
        "interval_ms": {"count": len(gaps), "min": min(gaps) if gaps else None,
                        "max": max(gaps) if gaps else None, "mean": mean(gaps) if gaps else None,
                        "std": pstdev(gaps) if gaps else None},
    }
    domains: Counter[str] = Counter()
    complete = True
    for f in window:
        if f.names is None:
            complete = False
            break
        domains.update(f.names)
    questions = sum(domains.values())
    dns = {
        "query_count": queries, "queries_per_second": queries / seconds if queries is not None else None,
        "unique_domain_count": len(domains) if complete else None,
        "mean_query_length_chars": (sum(len(name) * n for name, n in domains.items()) / questions
                                    if complete and questions else None),
        "response_count": replies, "response_bytes": reply_bytes,
        "mean_response_bytes": reply_bytes / replies if replies and reply_bytes is not None else None,
    }
    return network, dns


def _process(db: sqlite3.Connection, row: sqlite3.Row, tolerance_ms: int) -> dict:
    """Resolve executable, CPU, parent and observed sockets using evidence available by the anchor."""
    result = dict.fromkeys(("pid", "start_ms", "name", "executable_path", "parent_pid", "parent_name",
                            "cpu_percent", "rss_bytes", "socket_count"))
    sample_id = match_process(db, row, tolerance_ms, past_only=True)
    if sample_id is None:
        return result
    p = db.execute("SELECT * FROM process_events WHERE id=?", (sample_id,)).fetchone()
    cpu, host, stamp = p["cpu_percent"], p["host_id"], row["observed_at_ms"]
    result.update(pid=p["pid"], start_ms=p["process_start_ms"], name=p["process_name"],
                  executable_path=p["executable_path"], parent_pid=p["parent_pid"], rss_bytes=p["rss_bytes"],
                  cpu_percent=cpu if cpu is not None and math.isfinite(cpu) else None)
    if p["parent_pid"] is not None:
        parent = db.execute("""
            SELECT process_name,process_start_ms FROM process_events WHERE host_id=? AND pid=?
            AND protocol IS NULL AND observed_at_ms BETWEEN ? AND ? AND process_start_ms IS NOT NULL
            ORDER BY observed_at_ms DESC,id DESC LIMIT 1
        """, (host, p["parent_pid"], stamp-tolerance_ms, stamp)).fetchone()
        if parent is not None and parent["process_start_ms"] <= p["process_start_ms"]:
            result["parent_name"] = parent["process_name"]
    count = db.execute("""
        WITH samples AS (
            SELECT observed_at_ms,protocol,local_ip,local_port,remote_ip,remote_port
            FROM process_events WHERE host_id=? AND pid=? AND process_start_ms=?
            AND protocol IS NOT NULL AND observed_at_ms BETWEEN ? AND ?
        )
        SELECT COUNT(*) FROM (SELECT DISTINCT protocol,local_ip,local_port,remote_ip,remote_port
                              FROM samples WHERE observed_at_ms=(SELECT MAX(observed_at_ms) FROM samples))
    """, (host, p["pid"], p["process_start_ms"], stamp-tolerance_ms, stamp)).fetchone()[0]
    result["socket_count"] = count or None
    return result


def _sequence(events: Sequence[_Flow]) -> dict:
    """Describe up to ten ordered host events with sequence-relative cumulative counters."""
    packets = size = 0
    packet_counts, byte_counts = [], []
    for event in events:
        packets += event.packets
        size += event.size
        packet_counts.append(packets)
        byte_counts.append(size)
    return {
        "event_ids": [e.cid for e in events], "event_types": [e.kind for e in events],
        "time_gaps_ms": [b.ts-a.ts for a,b in zip(events, events[1:])],
        "cumulative_packets": packet_counts, "cumulative_bytes": byte_counts,
    }


def _baselines(current: dict, history: deque[dict]) -> dict:
    """Compare each metric to prior host windows, excluding the anchor and missing samples."""
    result = {}
    for key, value in current.items():
        past = [record[key] for record in history if record[key] is not None]
        center = mean(past) if past else None
        delta = value - center if value is not None and center is not None else None
        result[key] = {"samples": len(past), "mean": center, "std": pstdev(past) if past else None,
                       "deviation": delta if delta is not None and math.isfinite(delta) else None}
    return result


def _baseline_metrics(vector: dict) -> dict:
    """Extract the same measured values used by _baselines from a saved vector."""
    network, dns, process = vector["network"], vector["dns"], vector["process"]
    metrics = {key: value for key, value in network.items() if key != "interval_ms"}
    metrics.update(
        queries_per_second=dns["queries_per_second"],
        unique_domain_count=dns["unique_domain_count"],
        mean_query_length_chars=dns["mean_query_length_chars"],
        mean_response_bytes=dns["mean_response_bytes"],
        mean_interval_ms=network["interval_ms"]["mean"],
        cpu_percent=process["cpu_percent"],
        rss_bytes=process["rss_bytes"],
        socket_count=process["socket_count"],
    )
    return metrics


def _persist(db: sqlite3.Connection, cid: int, start: int, end: int, vector: dict, stats: FeatureStats) -> None:
    payload = json.dumps(vector, allow_nan=False, separators=(",", ":"), sort_keys=True)
    old = db.execute("""SELECT id,window_start_ms,window_end_ms,features_json FROM feature_vectors
                        WHERE correlated_event_id=? AND schema_version=? ORDER BY id LIMIT 1""",
                     (cid, SCHEMA_VERSION)).fetchone()
    if old is None:
        db.execute("""INSERT INTO feature_vectors
            (correlated_event_id,window_start_ms,window_end_ms,schema_version,features_json)
            VALUES (?,?,?,?,?)""", (cid, start, end, SCHEMA_VERSION, payload))
        stats.inserted += 1
    elif (old["window_start_ms"], old["window_end_ms"], old["features_json"]) != (start, end, payload):
        db.execute("UPDATE feature_vectors SET window_start_ms=?,window_end_ms=?,features_json=? WHERE id=?",
                   (start, end, payload, old["id"]))
        stats.updated += 1
    else:
        stats.unchanged += 1


def build_feature_vectors(database_path: Path | str, *, window_seconds: int = 60,
                          baseline_windows: int = 20, correlation_seconds: int = 5,
                          since_ms: int | None = None) -> FeatureStats:
    """Replay correlated events per host, storing one versioned vector per anchor, including warm-up."""
    if any(type(n) is not int or n <= 0 for n in (window_seconds, baseline_windows, correlation_seconds)):
        raise ValueError("Feature window sizes must be positive integers")
    query = """
        SELECT c.id AS cid,c.observed_at_ms,n.* FROM correlated_events c
        JOIN network_events n ON n.id=c.network_event_id
        WHERE c.id=(SELECT MIN(c2.id) FROM correlated_events c2 WHERE c2.network_event_id=n.id)
        AND n.last_seen_ms>=?
        ORDER BY n.host_id,c.observed_at_ms,n.id
    """
    # Live passes need only the configured network window; prior baseline samples come from saved vectors.
    first = 0 if since_ms is None else since_ms - window_seconds * 1000
    pending: list[tuple[int, int, int, dict]] = []
    stats = FeatureStats()
    window: deque[_Flow] = deque()
    recent: deque[_Flow] = deque(maxlen=10)
    history: deque[dict] = deque(maxlen=baseline_windows)
    host = None
    try:
        with connect(database_path) as db:
            if since_ms is None:
                db.execute("BEGIN IMMEDIATE")
            for row in db.execute(query, (first,)):
                if host != row["host_id"]:
                    window.clear()
                    recent.clear()
                    history.clear()
                    host = row["host_id"]
                    if since_ms is not None:
                        prior_flows = db.execute("""
                            SELECT c.id AS cid,c.observed_at_ms,n.* FROM correlated_events c
                            JOIN network_events n ON n.id=c.network_event_id
                            WHERE n.host_id=? AND c.id=(SELECT MIN(c2.id) FROM correlated_events c2
                                                       WHERE c2.network_event_id=n.id)
                              AND c.observed_at_ms<?
                            ORDER BY c.observed_at_ms DESC,n.id DESC LIMIT 9
                        """, (host, first)).fetchall()
                        for prior_flow in reversed(prior_flows):
                            recent.append(_flow(db, prior_flow))
                        prior = db.execute("""
                            SELECT f.features_json FROM feature_vectors f
                            JOIN correlated_events c ON c.id=f.correlated_event_id
                            JOIN network_events n ON n.id=c.network_event_id
                            WHERE n.host_id=? AND f.schema_version=? AND c.observed_at_ms<?
                              AND f.id=(SELECT MIN(f2.id) FROM feature_vectors f2
                                        WHERE f2.correlated_event_id=c.id AND f2.schema_version=?)
                            ORDER BY c.observed_at_ms DESC,n.id DESC LIMIT ?
                        """, (host, SCHEMA_VERSION, first, SCHEMA_VERSION, baseline_windows)).fetchall()
                        for saved in reversed(prior):
                            history.append(_baseline_metrics(json.loads(saved["features_json"])))
                if row["last_seen_ms"] != row["observed_at_ms"]:
                    if since_ms is not None:
                        continue  # Still growing. The next pass picks it up after correlation.
                    LOG.error("Flow changed after correlation")
                    raise FeatureError("Flow timestamps changed. Reconcile before rebuilding features.")
                event = _flow(db, row)
                start = event.ts - window_seconds * 1000
                while window and window[0].ts <= start:
                    window.popleft()
                window.append(event)
                recent.append(event)
                network, dns = _network_dns(tuple(window), window_seconds)
                process = _process(db, row, correlation_seconds * 1000)
                metrics = {k: v for k, v in network.items() if k != "interval_ms"}
                metrics.update(queries_per_second=dns["queries_per_second"],
                               unique_domain_count=dns["unique_domain_count"],
                               mean_query_length_chars=dns["mean_query_length_chars"],
                               mean_response_bytes=dns["mean_response_bytes"],
                               mean_interval_ms=network["interval_ms"]["mean"],
                               cpu_percent=process["cpu_percent"], rss_bytes=process["rss_bytes"],
                               socket_count=process["socket_count"])
                vector = {"window_seconds": window_seconds, "baseline_windows": baseline_windows,
                          "network": network, "dns": dns, "process": process,
                          "baseline": _baselines(metrics, history), "sequence": _sequence(tuple(recent))}
                if since_ms is None:
                    _persist(db, event.cid, max(0, start), event.ts, vector, stats)
                elif event.ts >= since_ms:
                    pending.append((event.cid, max(0, start), event.ts, vector))
                history.append(metrics)
            if pending:
                # Computation is finished, so the write lock is held only while saving.
                with write_transaction(db):
                    db.execute("BEGIN IMMEDIATE")
                    for item in pending:
                        _persist(db, *item, stats)
    except (sqlite3.Error, ValueError, ArithmeticError, TypeError, KeyError) as exc:
        LOG.error("Feature replay failed (%s)", type(exc).__name__)
        raise FeatureError("Could not build SQLite feature vectors.") from None
    return stats
