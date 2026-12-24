"""Build point-in-time detection and forecasting features from correlated flow events."""

import json
import logging
import math
import sqlite3
from collections import Counter, deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from functools import lru_cache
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


def _network_dns_reference(window: Sequence[_Flow], seconds: int) -> tuple[dict, dict]:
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


def _integer_moments(n: int, total: int, squares: int) -> tuple[int | float, float]:
    """Return the integer sample mean and population deviation with one final rounding."""
    center = total // n if total % n == 0 else total / n
    numerator = n * squares - total * total
    if not numerator:
        return center, 0.0
    # Round sqrt(numerator) / n at the binary64 midpoint using exact integer comparisons.
    # Rounding the variance first can change the last digit of a persisted feature.
    shift = 53 - math.frexp(math.sqrt(numerator) / n)[1]
    scaled = numerator << (2 * max(0, shift))
    divisor = n << max(0, -shift)
    lower = math.isqrt(scaled) // divisor
    gap = 4 * scaled - ((2 * lower + 1) * divisor) ** 2
    if gap > 0 or (gap == 0 and lower % 2):
        lower += 1
    return center, math.ldexp(lower, -shift)


class _FeatureWindow:
    """Maintain flow-window metrics as events enter and leave the trailing window."""

    def __init__(self) -> None:
        self.flows: deque[_Flow] = deque()
        self.totals: Counter[str] = Counter()
        self.missing: Counter[str] = Counter()
        self.destinations: Counter[str] = Counter()
        self.ports: Counter[int] = Counter()
        self.domains: Counter[str] = Counter()
        self.domain_questions = 0
        self.domain_characters = 0
        self.unknown_names = 0
        self.gaps: deque[tuple[int, int]] = deque()
        self.gap_total = self.gap_squares = 0
        self.gap_min: deque[tuple[int, int]] = deque()
        self.gap_max: deque[tuple[int, int]] = deque()
        self.next_gap_id = 0

    def clear(self) -> None:
        self.__init__()

    def _change_flow(self, flow: _Flow, direction: int) -> None:
        self.totals["packets"] += direction * flow.packets
        self.totals["bytes"] += direction * flow.size
        if flow.direction == "outbound":
            self.totals["outbound"] += direction * flow.packets
        elif flow.direction == "inbound":
            self.totals["inbound"] += direction * flow.packets
        for key, value in (("syn", flow.syn), ("queries", flow.queries),
                           ("replies", flow.replies), ("reply_bytes", flow.reply_bytes)):
            if value is None:
                self.missing[key] += direction
            else:
                self.totals[key] += direction * value
        self.destinations[flow.dst] += direction
        if not self.destinations[flow.dst]:
            del self.destinations[flow.dst]
        if flow.port is not None:
            self.ports[flow.port] += direction
            if not self.ports[flow.port]:
                del self.ports[flow.port]
        if flow.names is None:
            self.unknown_names += direction
        else:
            for name, count in flow.names.items():
                self.domains[name] += direction * count
                if not self.domains[name]:
                    del self.domains[name]
                self.domain_questions += direction * count
                self.domain_characters += direction * len(name) * count

    def _add_gap(self, left: _Flow, right: _Flow) -> None:
        gap = right.ts - left.ts
        gap_id = self.next_gap_id
        self.next_gap_id += 1
        self.gaps.append((gap_id, gap))
        self.gap_total += gap
        self.gap_squares += gap * gap
        while self.gap_min and self.gap_min[-1][1] > gap:
            self.gap_min.pop()
        self.gap_min.append((gap_id, gap))
        while self.gap_max and self.gap_max[-1][1] < gap:
            self.gap_max.pop()
        self.gap_max.append((gap_id, gap))

    def append(self, flow: _Flow) -> None:
        if self.flows:
            self._add_gap(self.flows[-1], flow)
        self.flows.append(flow)
        self._change_flow(flow, 1)

    def _remove_oldest(self) -> None:
        if len(self.flows) > 1:
            gap_id, gap = self.gaps.popleft()
            self.gap_total -= gap
            self.gap_squares -= gap * gap
            if self.gap_min and self.gap_min[0][0] == gap_id:
                self.gap_min.popleft()
            if self.gap_max and self.gap_max[0][0] == gap_id:
                self.gap_max.popleft()
        flow = self.flows.popleft()
        self._change_flow(flow, -1)

    def expire(self, start: int) -> None:
        while self.flows and self.flows[0].ts <= start:
            self._remove_oldest()

    def network_dns(self, seconds: int) -> tuple[dict, dict]:
        """Return incrementally maintained aggregates, computing ordered gap statistics once."""
        gaps = len(self.gaps)
        if gaps:
            interval_mean, interval_std = _integer_moments(gaps, self.gap_total, self.gap_squares)
            interval_min, interval_max = self.gap_min[0][1], self.gap_max[0][1]
        else:
            interval_mean = interval_std = interval_min = interval_max = None

        def total(key: str) -> int | None:
            return None if self.missing[key] else self.totals[key]

        queries, replies, reply_bytes = total("queries"), total("replies"), total("reply_bytes")
        network = {
            "packet_count": self.totals["packets"], "byte_count": self.totals["bytes"],
            "unique_destination_count": len(self.destinations), "unique_port_count": len(self.ports),
            "syn_count": total("syn"), "dns_query_count": queries,
            "outbound_packets": self.totals["outbound"], "inbound_packets": self.totals["inbound"],
            "outbound_inbound_ratio": (self.totals["outbound"] / self.totals["inbound"]
                                       if self.totals["inbound"] else None),
            "interval_ms": {"count": gaps, "min": interval_min, "max": interval_max,
                            "mean": interval_mean, "std": interval_std},
        }
        complete = self.unknown_names == 0
        dns = {
            "query_count": queries, "queries_per_second": queries / seconds if queries is not None else None,
            "unique_domain_count": len(self.domains) if complete else None,
            "mean_query_length_chars": (
                self.domain_characters / self.domain_questions
                if complete and self.domain_questions else None
            ),
            "response_count": replies, "response_bytes": reply_bytes,
            "mean_response_bytes": (
                reply_bytes / replies if replies and reply_bytes is not None else None
            ),
        }
        return network, dns


def _network_dns(window: _FeatureWindow, seconds: int) -> tuple[dict, dict]:
    return window.network_dns(seconds)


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


def _baselines_reference(current: dict, history: deque[dict]) -> dict:
    """Compare each metric to prior host windows, excluding the anchor and missing samples."""
    result = {}
    for key, value in current.items():
        past = [record[key] for record in history if record[key] is not None]
        center = mean(past) if past else None
        delta = value - center if value is not None and center is not None else None
        result[key] = {"samples": len(past), "mean": center, "std": pstdev(past) if past else None,
                       "deviation": delta if delta is not None and math.isfinite(delta) else None}
    return result


class _BaselineWindow:
    """Keep only the configured bounded history needed for exact baseline statistics."""

    def __init__(self, maximum: int) -> None:
        self.maximum = maximum
        self.records: deque[dict] = deque()
        self._stats = lru_cache(maxsize=512, typed=True)(_metric_stats)

    def clear(self) -> None:
        self.records.clear()
        self._stats.cache_clear()

    def append(self, record: dict) -> None:
        if len(self.records) == self.maximum:
            self.records.popleft()
        self.records.append(record)

    def baseline(self, current: dict) -> dict:
        result = {}
        for key, value in current.items():
            past = [record[key] for record in self.records if record[key] is not None]
            center, deviation = self._stats(*past) if past else (None, None)
            delta = value - center if value is not None and center is not None else None
            result[key] = {"samples": len(past), "mean": center, "std": deviation,
                           "deviation": delta if delta is not None and math.isfinite(delta) else None}
        return result


def _metric_stats(*values: int | float) -> tuple[int | float, float]:
    """Reuse identical metric windows without conflating integer and floating-point series."""
    if all(type(v) is int for v in values):
        return _integer_moments(len(values), sum(values), sum(v * v for v in values))
    return mean(values), pstdev(values)


def _baselines(current: dict, history: _BaselineWindow) -> dict:
    return history.baseline(current)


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


def _publish(db: sqlite3.Connection, stats: FeatureStats, revision: int | None) -> None:
    """Publish complete staged vectors atomically, preserving IDs and rejecting stale inputs."""
    with write_transaction(db):
        db.execute("BEGIN IMMEDIATE")
        if revision is not None and db.execute("PRAGMA data_version").fetchone()[0] != revision:
            raise FeatureError("Telemetry changed during feature replay. Retry on a stable snapshot.")
        if revision is None:
            # A live bucket can grow while JSON is being computed. Retry it next pass.
            db.execute("""DELETE FROM staged_vectors WHERE NOT EXISTS (
                SELECT 1 FROM correlated_events c JOIN network_events n ON n.id=c.network_event_id
                WHERE c.id=staged_vectors.cid AND c.observed_at_ms=staged_vectors.stop
                    AND n.last_seen_ms=staged_vectors.stop)""")
        stats.updated = db.execute("""UPDATE feature_vectors AS f
            SET window_start_ms=s.start,window_end_ms=s.stop,features_json=s.payload
            FROM staged_vectors s WHERE f.id=s.old_id""").rowcount
        stats.inserted = db.execute("""INSERT INTO feature_vectors
            (correlated_event_id,window_start_ms,window_end_ms,schema_version,features_json)
            SELECT cid,start,stop,?,payload FROM staged_vectors s WHERE old_id IS NULL
            AND NOT EXISTS (SELECT 1 FROM feature_vectors f INDEXED BY ix_features_event_time
                            WHERE f.correlated_event_id=s.cid
                            AND f.schema_version=?) ORDER BY s.rowid""",
            (SCHEMA_VERSION, SCHEMA_VERSION)).rowcount


def _stage(db: sqlite3.Connection, pending: list[tuple[int, int, int, str]], stats: FeatureStats) -> None:
    """Fetch existing payloads once per batch and spool only changed rows to SQLite temp storage."""
    ids = [row[0] for row in pending]
    marks = ",".join("?" for _ in ids)
    previous = {}
    for old in db.execute(f"""SELECT correlated_event_id,id,window_start_ms,window_end_ms,features_json
            FROM feature_vectors INDEXED BY ix_features_event_time
            WHERE correlated_event_id IN ({marks}) AND schema_version=?
            ORDER BY id""", (*ids, SCHEMA_VERSION)):
        previous.setdefault(old[0], old)
    changes = []
    for cid, start, stop, payload in pending:
        old = previous.get(cid)
        if old is not None and old[2:] == (start, stop, payload):
            stats.unchanged += 1
        else:
            changes.append((cid, start, stop, payload, old[1] if old is not None else None))
    db.executemany("INSERT INTO staged_vectors VALUES (?,?,?,?,?)", changes)
    pending.clear()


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
        AND n.last_seen_ms>=? AND c.observed_at_ms>=?
        ORDER BY n.host_id,c.observed_at_ms,n.id
    """
    # The first baseline sample itself needs a complete trailing window.
    # Older samples can be read from the persisted vectors.
    warmup = 0 if since_ms is None else since_ms - window_seconds * 1000
    first = 0 if since_ms is None else warmup - window_seconds * 1000
    pending: list[tuple[int, int, int, str]] = []
    stats = FeatureStats()
    window = _FeatureWindow()
    recent: deque[_Flow] = deque(maxlen=10)
    history = _BaselineWindow(baseline_windows)
    host = None
    try:
        with connect(database_path) as db:
            db.execute("CREATE TEMP TABLE staged_vectors(cid INTEGER,start INTEGER,stop INTEGER,payload TEXT,old_id INTEGER)")
            db.execute("BEGIN")
            revision = db.execute("PRAGMA data_version").fetchone()[0] if since_ms is None else None
            for row in db.execute(query, (first, first)):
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
                              AND n.last_seen_ms<? AND c.observed_at_ms=n.last_seen_ms
                            ORDER BY n.last_seen_ms DESC,n.id DESC LIMIT 9
                        """, (host, first)).fetchall()
                        for prior_flow in reversed(prior_flows):
                            recent.append(_flow(db, prior_flow))
                        prior = db.execute("""
                            SELECT f.features_json FROM network_events n
                            JOIN correlated_events c ON c.network_event_id=n.id
                            JOIN feature_vectors f ON f.correlated_event_id=c.id
                            WHERE n.host_id=? AND f.schema_version=? AND n.last_seen_ms<?
                              AND c.observed_at_ms=n.last_seen_ms AND f.window_end_ms=n.last_seen_ms
                              AND f.id=(SELECT MIN(f2.id) FROM feature_vectors f2
                                        WHERE f2.correlated_event_id=c.id AND f2.schema_version=?)
                            ORDER BY n.last_seen_ms DESC,n.id DESC LIMIT ?
                        """, (host, SCHEMA_VERSION, warmup, SCHEMA_VERSION, baseline_windows)).fetchall()
                        for saved in reversed(prior):
                            history.append(_baseline_metrics(json.loads(saved["features_json"])))
                if row["last_seen_ms"] != row["observed_at_ms"]:
                    if since_ms is not None:
                        continue  # Still growing. The next pass picks it up after correlation.
                    LOG.error("Flow changed after correlation")
                    raise FeatureError("Flow timestamps changed. Reconcile before rebuilding features.")
                event = _flow(db, row)
                start = event.ts - window_seconds * 1000
                window.expire(start)
                window.append(event)
                recent.append(event)
                if event.ts < warmup:
                    continue
                network, dns = _network_dns(window, window_seconds)
                process = _process(db, row, correlation_seconds * 1000)
                metrics = {k: v for k, v in network.items() if k != "interval_ms"}
                metrics.update(queries_per_second=dns["queries_per_second"],
                               unique_domain_count=dns["unique_domain_count"],
                               mean_query_length_chars=dns["mean_query_length_chars"],
                               mean_response_bytes=dns["mean_response_bytes"],
                               mean_interval_ms=network["interval_ms"]["mean"],
                               cpu_percent=process["cpu_percent"], rss_bytes=process["rss_bytes"],
                               socket_count=process["socket_count"])
                if since_ms is None or event.ts >= since_ms:
                    vector = {"window_seconds": window_seconds, "baseline_windows": baseline_windows,
                              "network": network, "dns": dns, "process": process,
                              "baseline": _baselines(metrics, history), "sequence": _sequence(tuple(recent))}
                    payload = json.dumps(vector, allow_nan=False, separators=(",", ":"), sort_keys=True)
                    pending.append((event.cid, max(0, start), event.ts, payload))
                    if len(pending) == 128:
                        _stage(db, pending, stats)
                history.append(metrics)
            if pending:
                _stage(db, pending, stats)
            db.commit()
            if db.execute("SELECT 1 FROM staged_vectors LIMIT 1").fetchone():
                _publish(db, stats, revision)
    except (sqlite3.Error, ValueError, ArithmeticError, TypeError, KeyError) as exc:
        LOG.error("Feature replay failed (%s)", type(exc).__name__)
        raise FeatureError("Could not build SQLite feature vectors.") from None
    return stats
