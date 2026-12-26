"""Detect evidence-backed suspicious activity in saved NetSentry feature vectors."""

import hashlib
import json
import logging
import math
import sqlite3
from collections import Counter, deque
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from itertools import islice
from pathlib import Path
from statistics import mean, pstdev
from typing import Any

from .database import connect, write_transaction
from . import tuning
from . import forecast_v2
from .features import SCHEMA_VERSION
from .severity import severity_for
from .slow_scan import SlowScans
from .storage import DetectionAlert, reconcile_detection_alerts, split_risk_evidence
from .session_tracker import append_alert, get_session_from_db


LOG = logging.getLogger(__name__)
PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
ADMIN_PORTS = {22, 135, 139, 445, 3389, 5985, 5986}
POLICIES = {
    "port_scan": ("Possible port scan", 72, "Short SYN flows reached many ports on one peer."),
    "slow_scan": ("Possible slow port scan", 48, "One source reached many destination ports over a long window."),
    "c2_beaconing": ("C2-like beaconing", 72, "One process opened small external connections at regular intervals."),
    "dns_tunneling": ("Possible DNS tunneling", 78, "Many distinct, long DNS labels shared one parent domain."),
    "data_exfiltration": ("Possible data exfiltration", 80, "External upload volume exceeded the host baseline and return traffic."),
    "lateral_movement": ("Possible lateral movement", 76, "One process exchanged administrative traffic with several internal peers."),
    "udp_scan": ("Possible UDP port scan", 60, "Small UDP datagrams reached many ports on one peer."),
    "brute_force": ("Possible brute-force login attempts", 74, "Repeated connection attempts reached a login service. Authentication outcomes are unknown."),
    "isolation_forest": ("Sustained traffic anomaly", 55, "Two disjoint windows exceeded the calibrated Isolation Forest threshold."),
}


class DetectionError(RuntimeError):
    """Detection failed before a consistent result could be committed."""


@dataclass
class DetectionStats:
    """Counts for the enabled engines in this replay."""

    vectors: int = 0
    model_scored: int = 0
    active: int = 0
    inserted: int = 0
    updated: int = 0
    unchanged: int = 0
    withdrawn: int = 0


def _history_ms() -> int:
    return int(tuning.current["general"]["history_seconds"] * 1000)


def _cooldown_ms() -> int:
    return int(tuning.current["general"]["cooldown_seconds"] * 1000)


def _rule_cooldown_ms(detector: str) -> int:
    if detector == "slow_scan":
        return int(tuning.current["slow_scan"]["cooldown_seconds"] * 1000)
    return _cooldown_ms()


def _zone(address: str) -> str:
    try:
        ip = ip_address(address)
    except ValueError:
        return "unknown"
    if any(ip in subnet for subnet in PRIVATE):
        return "internal"
    return "external" if ip.is_global and not ip.is_multicast else "other"


@dataclass
class Event:
    """A feature vector together with its observed anchor flow."""

    fid: int
    flow: int
    cid: int
    host: str
    iface: str
    start: int
    end: int
    first: int
    src: str
    dst: str
    sport: int | None
    port: int | None
    protocol: str
    direction: str | None
    packets: int
    size: int
    flags: int
    zone: str
    owner: tuple[int, int] | None
    network: dict
    dns: dict
    baseline: dict
    names: dict[str, int]
    reply_only: bool = False
    health_request: bool = False


def _events(db: sqlite3.Connection, since_ms: int | None = None) -> list[Event]:
    """Read feature anchors in event order. Only normalized DNS metadata is used."""
    sql = """SELECT f.id AS fid,c.id AS cid,f.window_start_ms,f.window_end_ms,c.observed_at_ms,
                    f.features_json,n.* FROM feature_vectors f
             JOIN correlated_events c ON c.id=f.correlated_event_id
             JOIN network_events n ON n.id=c.network_event_id
             WHERE f.schema_version=? AND n.last_seen_ms>=? AND f.window_end_ms>=?
             ORDER BY n.host_id,f.window_end_ms,n.id,f.id"""
    result = []
    for r in db.execute(sql, (SCHEMA_VERSION, since_ms or 0, since_ms or 0)):
        if r["window_end_ms"] != r["last_seen_ms"] or r["observed_at_ms"] != r["last_seen_ms"]:
            if since_ms is not None:
                continue  # A flow that is still growing is evaluated on the next live pass.
            raise DetectionError("Flow timestamps changed. Rebuild feature vectors before detection.")
        data = json.loads(r["features_json"])
        if not isinstance(data, dict) or not isinstance(data.get("network"), dict):
            raise DetectionError("Invalid feature vector. Rebuild features before detection.")
        process = data.get("process") if isinstance(data.get("process"), dict) else {}
        dns = data.get("dns")
        baseline = data.get("baseline")
        volume = baseline.get("byte_count") if isinstance(baseline, dict) else None
        identity = (process.get("pid"), process.get("start_ms"))
        owner = identity if all(type(v) is int and v > 0 for v in identity) else None
        names = {}
        if r["direction"] == "outbound" and r["dns_query_count"]:
            names = dict(db.execute("SELECT name,question_count FROM flow_dns_domains WHERE network_event_id=?",
                                    (r["id"],)))
        result.append(Event(
            r["fid"], r["id"], r["cid"], r["host_id"], r["interface"], r["window_start_ms"], r["window_end_ms"],
            r["first_seen_ms"], r["src_ip"], r["dst_ip"], r["src_port"], r["dst_port"], r["protocol"],
            r["direction"], r["packet_count"], r["byte_count"], r["tcp_flags"] or 0, _zone(r["dst_ip"]), owner,
            data["network"], dns if isinstance(dns, dict) else {}, volume if isinstance(volume, dict) else {}, names,
            0 < r["reply_count"] == r["packet_count"],
            r["http_method"] in ("GET", "HEAD") and r["http_path"] in ("/health", "/healthz", "/ready", "/readyz"),
        ))
    return result


@dataclass
class Finding:
    """A detector decision with its deduplication scope."""

    scope: tuple
    alert: DetectionAlert


def build_evidence(kind: str, anchor: Event, flows: list[Event], metrics: dict) -> list[dict]:
    """Attach the vector, contributing flow IDs, and finite observed measurements."""
    if kind not in POLICIES or not flows or not metrics:
        raise ValueError("Incomplete detection evidence")
    ids = list(dict.fromkeys(f.flow for f in flows))
    evidence = [{"source": "netsentry.detect.v1", "detector": kind, "state": "active",
                 "feature_vector_id": anchor.fid, "correlated_event_id": anchor.cid,
                 "window_end_ms": anchor.end, "supporting_flow_count": len(ids),
                 "supporting_flow_ids": ids[-16:]}]
    for metric, value in metrics.items():
        if not math.isfinite(value):
            raise ValueError("Invalid evidence measurement")
        evidence.append({"metric": metric, "value": value})
    return evidence


def _finding(kind: str, anchor: Event, scope: tuple, flows: list[Event], *, strength: float = 1.0,
             **metrics: float) -> Finding:
    """Score from the configured range: base_score at the threshold, rising as strength (observed/required) grows."""
    title, _, explanation = POLICIES[kind]
    score = tuning.score_for(kind, strength)
    evidence = build_evidence(kind, anchor, flows, metrics)
    return Finding((kind, *scope), DetectionAlert(anchor.fid, kind, title, score, explanation, evidence))


def _grew(old_score, old_evidence, new: DetectionAlert) -> bool:
    """True when a later hit of the same attack is stronger: higher score, or (once the score
    has saturated) a larger main measurement such as more scanned ports."""
    if new.score != old_score:
        return new.score > old_score
    try:
        old, cur = old_evidence[1], new.evidence[1]
        return old["metric"] == cur["metric"] and float(cur["value"]) > float(old["value"])
    except (IndexError, KeyError, TypeError, ValueError):
        return False


def _escalate(first: DetectionAlert, stronger: DetectionAlert) -> DetectionAlert:
    """Keep the first alert's anchor but carry the stronger score and measurements of a growing attack."""
    head = dict(stronger.evidence[0], feature_vector_id=first.feature_vector_id,
                correlated_event_id=first.evidence[0]["correlated_event_id"],
                latest_window_ms=stronger.evidence[0]["window_end_ms"],
                window_end_ms=first.evidence[0]["window_end_ms"])
    return DetectionAlert(first.feature_vector_id, first.detector, first.title, stronger.score,
                          stronger.explanation, [head, *stronger.evidence[1:]])


def _port_count(evidence: list[dict]) -> int | float | None:
    """Return a measured distinct-port count, if the detector recorded one."""
    for measurement in evidence[1:]:
        if measurement.get("metric") in ("distinct_syn_only_ports", "distinct_udp_ports"):
            return measurement["value"]
    return None


def _log_alert_updated(detector: str, old_score: float, new_score: float,
                       old_evidence: list[dict], new_evidence: list[dict]) -> None:
    """Log an escalation only when its detector score increased."""
    if new_score <= old_score:
        return
    old_ports, new_ports = _port_count(old_evidence), _port_count(new_evidence)
    if old_ports is not None and new_ports is not None:
        LOG.info("ALERT UPDATED: %s %g -> %g (ports %g -> %g)",
                 detector, old_score, new_score, old_ports, new_ports)
    else:
        LOG.info("ALERT UPDATED: %s %g -> %g", detector, old_score, new_score)


def _repeated_scan(e: Event, probes: list[Event]) -> Finding | None:
    """Detect breadth across a few heavily retried ports without counting retransmissions."""
    t = tuning.current["port_scan"]
    required, per_port = t["min_repeated_ports"], t["min_sources_per_port"]
    if len(probes) < required * per_port or e.flags != 2 or e.packets != 1:
        return None
    attempts: dict[int, set[int]] = {}
    singles = []
    for f in probes:
        if f.flags == 2 and f.packets == 1 and f.sport and f.size <= t["max_probe_bytes"]:
            attempts.setdefault(f.port, set()).add(f.sport)
            singles.append(f)
    ports = {port for port, sources in attempts.items() if len(sources) >= per_port}
    if len(ports) < required or e.port not in ports:
        return None
    count = sum(len(attempts[p]) for p in ports)
    return _finding("port_scan", e, (e.iface, e.src, e.dst), [f for f in singles if f.port in ports],
                    strength=count / (required * per_port), distinct_probe_attempts=count,
                    repeatedly_probed_ports=len(ports), minimum_repeated_ports=required,
                    minimum_source_ports_per_target=per_port)


def _scan(e: Event, window: list[Event]) -> Finding | None:
    """Count short TCP probes to distinct ports on one peer, in either direction.

    The probe set is scoped to the anchor's direction, interface and endpoint pair, so an
    inbound scan is measured independently of unrelated host traffic. Pure SYNs and completed
    TCP connects are both counted. A completed connect keeps the SYN bit and gains ACK, so a
    SYN-only filter would hide it. Rows that are replies to an earlier reverse-direction flow
    (for example the victim's SYN-ACK answering an outbound connection) are excluded so normal
    responses are not mistaken for probes.
    """
    if e.direction not in ("inbound", "outbound") or e.protocol != "TCP" or not e.port:
        return None


    t = tuning.current["port_scan"]
    endpoint = (e.src, e.dst)
    strict = [f for f in window if f.direction == e.direction and f.iface == e.iface
              and (f.src, f.dst) == endpoint and f.protocol == "TCP" and f.port and f.sport
              and not f.reply_only and f.flags & 2 and not f.flags & 16 and f.packets <= t["max_probe_packets"]
              and f.size <= t["max_probe_bytes"]]
    reverse_first: dict[tuple, int] = {}
    for f in window:
        if f.direction != e.direction and f.iface == e.iface and f.protocol == "TCP":
            key = (f.src, f.dst, f.sport, f.port)
            reverse_first[key] = min(reverse_first.get(key, f.first), f.first)
    completed = [f for f in window if f.direction == e.direction and f.iface == e.iface
                 and (f.src, f.dst) == endpoint and f.protocol == "TCP" and f.port and f.sport
                 and not f.reply_only and f.flags & 2 and f.flags & 16 and f.packets <= t["max_connect_packets"]
                 and f.size <= t["max_connect_bytes"]
                 and reverse_first.get((f.dst, f.src, f.port, f.sport), f.first) >= f.first]
    keep = {f.flow for f in strict} | {f.flow for f in completed}
    probes = [f for f in window if f.flow in keep]
    ports = len({f.port for f in probes})
    if probes and probes[-1].fid == e.fid and ports < t["min_ports"]:
        return _repeated_scan(e, probes)
    if probes and probes[-1].fid == e.fid and ports >= t["min_ports"]:
        return _finding("port_scan", e, (e.iface, e.src, e.dst), probes, strength=ports / t["min_ports"],
                        distinct_syn_only_ports=ports, minimum_ports=t["min_ports"], short_probe_flows=len(probes))
    return None


def _udp_scan(e: Event, window: list[Event]) -> Finding | None:
    """Count small UDP datagrams to distinct ports on one peer. Replies to earlier flows are not probes."""
    if e.direction not in ("inbound", "outbound") or e.protocol != "UDP" or not e.port:
        return None
    t = tuning.current["udp_scan"]
    endpoint = (e.src, e.dst)
    reverse_first: dict[tuple, int] = {}
    for f in window:
        if f.direction != e.direction and f.iface == e.iface and f.protocol == "UDP":
            key = (f.src, f.dst, f.sport, f.port)
            reverse_first[key] = min(reverse_first.get(key, f.first), f.first)
    probes = [f for f in window if f.direction == e.direction and f.iface == e.iface
              and (f.src, f.dst) == endpoint and f.protocol == "UDP" and f.port and f.sport
              and not f.reply_only
              and f.packets <= t["max_probe_packets"] and f.size <= t["max_probe_bytes"]
              and reverse_first.get((f.dst, f.src, f.port, f.sport), f.first) >= f.first]
    ports = len({f.port for f in probes})
    if probes and probes[-1].fid == e.fid and ports >= t["min_ports"]:
        return _finding("udp_scan", e, (e.iface, e.src, e.dst), probes, strength=ports / t["min_ports"],
                        distinct_udp_ports=ports, minimum_ports=t["min_ports"], probe_flows=len(probes))
    return None


def _brute(e: Event, window: list[Event]) -> Finding | None:
    """Separate observed SYN attempts from short service exchanges missing their opening."""
    t = tuning.current["brute_force"]
    if (e.direction not in ("inbound", "outbound") or e.protocol != "TCP"
            or e.port not in t["service_ports"] or e.reply_only):
        return None
    reverse = {}
    for f in window:
        if (f.protocol == "TCP" and f.direction != e.direction and f.flags & 2
                and (f.src, f.dst, f.sport) == (e.dst, e.src, e.port)):
            reverse[f.port] = min(reverse.get(f.port, f.first), f.first)
    attempts = []
    openings, exchanges = set(), set()
    for f in window:
        if (f.protocol != "TCP" or f.direction != e.direction or f.iface != e.iface
                or (f.src, f.dst, f.port) != (e.src, e.dst, e.port) or f.reply_only
                or not f.sport or not 0 < f.size <= t["max_attempt_bytes"]):
            continue
        if f.flags & 16 and reverse.get(f.sport, f.first) < f.first:
            continue
        if f.flags & 2:
            openings.add(f.sport)
        elif (f.direction == "inbound" and f.flags & 16 and not f.flags & 4
              and f.packets >= t["min_exchange_packets"] and 0 < f.end - f.first <= t["max_exchange_ms"]):
            exchanges.add(f.sport)
        else:
            continue
        attempts.append(f)
    count = len(openings | exchanges)
    if attempts and attempts[-1].fid == e.fid and count >= t["min_attempts"]:
        return _finding("brute_force", e, (e.iface, e.src, e.dst, e.port), attempts, strength=count / t["min_attempts"],
                        connection_attempts=count, minimum_attempts=t["min_attempts"], service_port=e.port,
                        observed_openings=len(openings), short_exchanges_without_syn=len(exchanges - openings),
                        syn_only_attempts=len({f.sport for f in attempts if not f.flags & 16}))
    return None


def _beacon(e: Event, history: deque[Event]) -> Finding | None:
    if (e.zone != "external" or e.protocol != "TCP" or e.owner is None or not e.flags & 2
            or not e.port or e.reply_only):
        return None
    t = tuning.current["c2_beaconing"]
    sessions = [f for f in history if f.direction == "outbound" and f.protocol == "TCP" and f.flags & 2
                and not f.reply_only
                and (f.iface, f.src, f.dst, f.port, f.owner) == (e.iface, e.src, e.dst, e.port, e.owner)
                and f.first >= e.end - _history_ms()]
    sessions = sorted(sessions, key=lambda f: (f.first, f.flow))[-(t["min_sessions"] + 2):]
    if (len(sessions) < t["min_sessions"] or sessions[-1].fid != e.fid
            or any(f.size > t["max_session_bytes"] or not f.sport for f in sessions)):
        return None
    if len({f.sport for f in sessions}) != len(sessions):
        return None
    gaps = [b.first - a.first for a, b in zip(sessions, sessions[1:])]
    period = mean(gaps)
    limit = t["max_interval_cv"]
    if t["min_interval_ms"] <= period <= t["max_interval_ms"] and pstdev(gaps) <= limit * period:
        cv = pstdev(gaps) / period
        health = sum(f.health_request for f in sessions)
        replies = {(f.port, f.sport) for f in history if f.iface == e.iface and f.direction == "inbound"
                   and f.protocol == "TCP" and f.src == e.dst and f.dst == e.src and f.flags & 16
                   and not f.flags & 4 and f.first >= sessions[0].first}
        returned = sum((f.sport, f.port) in replies for f in sessions)
        return _finding("c2_beaconing", e, (e.iface, e.src, e.dst, e.port, e.owner), sessions,
                        strength=limit / max(cv, limit / 8),
                        distinct_connections=len(sessions), mean_interval_ms=round(period, 2),
                        interval_cv=round(cv, 4), max_interval_cv=limit, source_pid=e.owner[0],
                        process_start_ms=e.owner[1], health_requests=health, responding_sessions=returned)
    return None


def _dns(e: Event, outbound: list[Event]) -> Finding | None:
    t = tuning.current["dns_tunneling"]
    queries = e.dns.get("query_count")
    if not e.names or type(queries) is not int or queries < t["min_queries"]:
        return None
    groups: dict[str, Counter] = {}
    totals: Counter = Counter()
    sources: dict[str, list[Event]] = {}
    for f in outbound:
        if f.dst != e.dst:
            continue
        parents = set()
        for name, count in f.names.items():
            if type(count) is not int or count < 1:
                continue
            label, _, parent = name.lower().rstrip(".").partition(".")
            if "." not in parent or parent.endswith((".arpa", ".local")):
                continue
            totals[parent] += count
            if len(label) < t["min_label_length"]:
                continue
            entropy = -sum((n / len(label)) * math.log2(n / len(label)) for n in Counter(label).values())
            if entropy >= t["min_label_entropy"]:
                groups.setdefault(parent, Counter())[label] += count
                parents.add(parent)
        for parent in parents:
            sources.setdefault(parent, []).append(f)
    for parent, labels in sorted(groups.items(), key=lambda item: -len(item[1])):
        total = sum(labels.values())
        if (sources[parent][-1].fid == e.fid and total >= t["min_queries"]
                and len(labels) >= max(t["min_distinct_labels"], t["min_distinct_ratio"] * totals[parent])):
            return _finding("dns_tunneling", e, (e.iface, e.src, e.dst, parent), sources[parent],
                            strength=total / t["min_queries"],
                            qualifying_questions=total, distinct_long_labels=len(labels),
                            parent_questions=totals[parent], distinct_ratio=round(len(labels) / totals[parent], 4),
                            minimum_ratio=t["min_distinct_ratio"], minimum_questions=t["min_queries"],
                            minimum_label_length=t["min_label_length"], minimum_label_entropy=t["min_label_entropy"])
    return None


def _exfil(e: Event, outbound: list[Event], window: list[Event]) -> Finding | None:
    t = tuning.current["data_exfiltration"]
    center, std = e.baseline.get("mean"), e.baseline.get("std")
    samples = e.baseline.get("samples")
    if (e.zone != "external" or e.protocol not in ("TCP", "UDP") or not e.port or not e.sport
            or type(samples) is not int or samples < t["min_baseline_samples"]):
        return None
    if not all(type(v) in (int,float) and 0 <= v <= 1e30 for v in (center,std)):
        return None
    sent = [f for f in outbound if f.dst == e.dst and f.protocol == e.protocol and f.sport and f.port
            and f.owner == e.owner]
    sockets = {(f.port, f.sport) for f in sent}
    replies = [f for f in window if f.direction == "inbound" and f.src == e.dst and f.dst == e.src
               and f.protocol == e.protocol and (f.sport, f.port) in sockets]
    tx, rx = sum(f.size for f in sent), sum(f.size for f in replies)
    threshold = max(t["min_bytes"], t["baseline_multiplier"] * center, center + t["baseline_std_multiplier"] * std)
    if tx >= threshold and tx >= t["min_upload_ratio"] * max(rx, 1):
        return _finding("data_exfiltration", e, (e.iface, e.src, e.dst, e.protocol, e.owner), sent + replies,
                        strength=tx / threshold,
                        outbound_peer_bytes=tx, inbound_peer_bytes=rx, threshold_bytes=math.ceil(threshold),
                        host_baseline_mean_bytes=center, baseline_samples=samples,
                        minimum_upload_ratio=t["min_upload_ratio"], attributed=int(e.owner is not None),
                        response_bytes=sum(f.size for f in sent if f.reply_only))
    return None


def _lateral(e: Event, outbound: list[Event], window: list[Event]) -> Finding | None:
    # Either half can complete the pair. Reverse the inbound tuple to identify the observed initiator.
    if e.protocol != "TCP" or (e.port if e.direction == "outbound" else e.sport) not in ADMIN_PORTS:
        return None
    replies = {(f.dst, f.src, f.port, f.sport): f for f in window if f.direction == "inbound"
               and f.protocol == "TCP" and f.flags & 16 and not f.flags & 4}
    pairs = []
    owner = None
    for f in outbound:
        reverse = replies.get((f.src, f.dst, f.sport, f.port))
        if (f.zone == "internal" and f.src != f.dst and _zone(f.src) == "internal" and f.owner
                and f.protocol == "TCP" and f.port in ADMIN_PORTS and f.sport and not f.reply_only
                and f.flags & 16 and not f.flags & 4 and reverse and reverse.first >= f.first
                and reverse.owner in (None, f.owner)):
            pairs.append((f, reverse))
            if e.fid in (f.fid, reverse.fid):
                owner = f.owner
    confirmed = [(f, r) for f, r in pairs if f.owner == owner]
    peers = len({f.dst for f, _ in confirmed})
    needed = tuning.current["lateral_movement"]["min_peers"]
    if owner and peers >= needed:
        return _finding("lateral_movement", e, (e.iface, owner), [v for pair in confirmed for v in pair],
                        strength=peers / needed, confirmed_admin_peers=peers, minimum_peers=needed,
                        source_pid=owner[0], process_start_ms=owner[1],
                        owner_matched_peers=len({f.dst for f, r in confirmed if r.owner == owner}))
    return None


def _rules_reference(e: Event, history: deque[Event]) -> list[Finding]:
    if e.direction not in ("inbound", "outbound"):
        return []
    window = [f for f in history if f.end > e.start and f.iface == e.iface]
    local = e.src if e.direction == "outbound" else e.dst
    outbound = [f for f in window if f.direction == "outbound" and f.src == local]
    findings = [_lateral(e, outbound, window), _scan(e, window), _udp_scan(e, window), _brute(e, window)]
    if e.direction == "outbound":
        findings.extend((_beacon(e, history), _dns(e, outbound), _exfil(e, outbound, window)))
    return [finding for finding in findings if finding is not None]


class _CandidateCounts:
    """Track unique probe flows and ports in one active endpoint window."""

    def __init__(self) -> None:
        self.flows: dict[int, Event] = {}
        self.flow_counts: Counter[int] = Counter()
        self.ports: Counter[int] = Counter()
        self.duplicate_flows = 0

    def add(self, event: Event) -> None:
        if self.flow_counts[event.flow] == 1:
            self.duplicate_flows += 1
        self.flow_counts[event.flow] += 1
        if self.flow_counts[event.flow] == 1:
            self.flows[event.flow] = event
            self.ports[event.port] += 1

    def remove(self, event: Event) -> None:
        self.flow_counts[event.flow] -= 1
        if self.flow_counts[event.flow] == 1:
            self.duplicate_flows -= 1
        if not self.flow_counts[event.flow]:
            del self.flow_counts[event.flow]
            del self.flows[event.flow]
            self.ports[event.port] -= 1
            if not self.ports[event.port]:
                del self.ports[event.port]

    @property
    def has_duplicates(self) -> bool:
        return self.duplicate_flows > 0


@dataclass
class _TCPProbeGroup:
    candidates: _CandidateCounts
    active: int = 0
    reverse_keys: Counter[tuple] = field(default_factory=Counter)


@dataclass
class _UDPProbeGroup:
    candidates: _CandidateCounts
    active: int = 0


class _ProbeWindow:
    """Incrementally index scan candidates in the anchor's trailing feature window."""

    def __init__(self) -> None:
        self.active: deque[tuple[Event, bool, bool]] = deque()
        self.tcp: dict[tuple, _TCPProbeGroup] = {}
        self.udp: dict[tuple, _UDPProbeGroup] = {}
        self.tcp_endpoint_active: Counter[tuple] = Counter()
        self.tcp_sockets: Counter[tuple] = Counter()
        self.udp_endpoint_active: Counter[tuple] = Counter()
        self.last_start: int | None = None
        self.usable = True

    @staticmethod
    def _key(event: Event) -> tuple:
        return event.iface, event.direction, event.src, event.dst

    @staticmethod
    def _has_reverse(groups: dict, active: Counter, event: Event) -> bool:
        endpoint = event.iface, event.dst, event.src
        same_direction = groups.get((event.iface, event.direction, event.dst, event.src))
        return active[endpoint] > (same_direction.active if same_direction is not None else 0)

    def needs_tcp_review(self, group: _TCPProbeGroup, event: Event) -> bool:
        """Only an exact reverse tuple can disqualify a completed TCP probe.

        Delegate timing, direction and ties to the reference rule on possible overlap.
        Unrelated reverse traffic is common in bidirectional dataset replays.
        """
        if not group.reverse_keys or not self._has_reverse(self.tcp, self.tcp_endpoint_active, event):
            return False
        return any(key in self.tcp_sockets for key in group.reverse_keys)

    @staticmethod
    def _tcp_strict(event: Event) -> bool:
        t = tuning.current["port_scan"]
        return (event.direction in ("inbound", "outbound") and event.protocol == "TCP"
                and not event.reply_only and bool(event.port and event.sport) and event.flags & 2 and not event.flags & 16
                and event.packets <= t["max_probe_packets"] and event.size <= t["max_probe_bytes"])

    @staticmethod
    def _tcp_completed(event: Event) -> bool:
        t = tuning.current["port_scan"]
        return (event.direction in ("inbound", "outbound") and event.protocol == "TCP"
                and not event.reply_only and bool(event.port and event.sport) and event.flags & 2 and event.flags & 16
                and event.packets <= t["max_connect_packets"] and event.size <= t["max_connect_bytes"])

    @staticmethod
    def _udp_candidate(event: Event) -> bool:
        t = tuning.current["udp_scan"]
        return (event.direction in ("inbound", "outbound") and event.protocol == "UDP"
                and not event.reply_only and bool(event.port and event.sport) and event.packets <= t["max_probe_packets"]
                and event.size <= t["max_probe_bytes"])

    def _change(self, event: Event, candidate: bool, udp_candidate: bool, direction: int) -> None:
        key = self._key(event)
        if event.protocol == "TCP":
            endpoint = event.iface, event.src, event.dst
            self.tcp_endpoint_active[endpoint] += direction
            if key not in self.tcp:
                self.tcp[key] = _TCPProbeGroup(_CandidateCounts())
            group = self.tcp[key]
            socket_key = (*endpoint, event.sport, event.port)
            self.tcp_sockets[socket_key] += direction
            if not self.tcp_sockets[socket_key]:
                del self.tcp_sockets[socket_key]
            if candidate and event.flags & 16:
                reverse = (event.iface, event.dst, event.src, event.port, event.sport)
                group.reverse_keys[reverse] += direction
                if not group.reverse_keys[reverse]:
                    del group.reverse_keys[reverse]
            if candidate:
                (group.candidates.add if direction > 0 else group.candidates.remove)(event)
            group.active += direction
            if not group.active:
                del self.tcp[key]
            if not self.tcp_endpoint_active[endpoint]:
                del self.tcp_endpoint_active[endpoint]
        elif event.protocol == "UDP":
            endpoint = event.iface, event.src, event.dst
            self.udp_endpoint_active[endpoint] += direction
            group = self.udp.setdefault(key, _UDPProbeGroup(_CandidateCounts()))
            if udp_candidate:
                (group.candidates.add if direction > 0 else group.candidates.remove)(event)
            group.active += direction
            if not group.active:
                del self.udp[key]
            if not self.udp_endpoint_active[endpoint]:
                del self.udp_endpoint_active[endpoint]

    def advance(self, event: Event) -> None:
        if self.last_start is not None and event.start < self.last_start:
            self.usable = False
            return
        self.last_start = event.start
        while self.active and self.active[0][0].end <= event.start:
            old, candidate, udp_candidate = self.active.popleft()
            self._change(old, candidate, udp_candidate, -1)
        candidate = self._tcp_strict(event) or self._tcp_completed(event)
        udp_candidate = self._udp_candidate(event)
        self._change(event, candidate, udp_candidate, 1)
        self.active.append((event, candidate, udp_candidate))


def _indexed_finding(kind: str, event: Event, scope: tuple, candidates: _CandidateCounts,
                     minimum: int, metric: str, flow_name: str) -> Finding | None:
    ports = len(candidates.ports)
    if not candidates.flows:
        return None
    last_flow = next(reversed(candidates.flows))
    if candidates.flows[last_flow].fid != event.fid:
        return None
    if ports < minimum:
        t = tuning.current["port_scan"]
        if (kind == "port_scan" and ports >= t["min_repeated_ports"]
                and len(candidates.flows) >= t["min_repeated_ports"] * t["min_sources_per_port"]):
            return _repeated_scan(event, list(candidates.flows.values()))
        return None
    ids = list(islice(reversed(candidates.flows), 16))
    ids.reverse()
    title, _, explanation = POLICIES[kind]
    score = tuning.score_for(kind, ports / minimum)
    evidence = [{
        "source": "netsentry.detect.v1", "detector": kind, "state": "active",
        "feature_vector_id": event.fid, "correlated_event_id": event.cid,
        "window_end_ms": event.end, "supporting_flow_count": len(candidates.flows),
        "supporting_flow_ids": ids,
    }, {"metric": metric, "value": ports}, {"metric": "minimum_ports", "value": minimum},
        {"metric": flow_name, "value": len(candidates.flows)}]
    return Finding((kind, *scope), DetectionAlert(event.fid, kind, title, score, explanation, evidence))


def _rules(e: Event, history: deque[Event], probes: _ProbeWindow | None = None) -> list[Finding]:
    """Use incrementally maintained scan counts where other rules cannot match."""
    if probes is not None and probes.usable and e.direction == "inbound":
        if (e.protocol == "TCP" and e.sport not in ADMIN_PORTS
                and e.port not in tuning.current["brute_force"]["service_ports"]):
            candidate = _ProbeWindow._tcp_strict(e) or _ProbeWindow._tcp_completed(e)
            if not candidate:
                return []
            group = probes.tcp.get(probes._key(e))
            if (group is not None and not probes.needs_tcp_review(group, e)
                    and not group.candidates.has_duplicates):
                finding = _indexed_finding(
                    "port_scan", e, (e.iface, e.src, e.dst), group.candidates,
                    tuning.current["port_scan"]["min_ports"], "distinct_syn_only_ports",
                    "short_probe_flows")
                return [finding] if finding is not None else []
        elif e.protocol == "UDP":
            if not _ProbeWindow._udp_candidate(e):
                return []
            group = probes.udp.get(probes._key(e))
            if (group is not None and not probes._has_reverse(probes.udp, probes.udp_endpoint_active, e)
                    and not group.candidates.has_duplicates):
                finding = _indexed_finding(
                    "udp_scan", e, (e.iface, e.src, e.dst), group.candidates,
                    tuning.current["udp_scan"]["min_ports"], "distinct_udp_ports",
                    "probe_flows")
                return [finding] if finding is not None else []
    return _rules_reference(e, history)


def _confidence(kind: str, metrics: dict) -> tuple[str, str]:
    """Describe support for the observed pattern. These grades are not probabilities."""
    if kind == "port_scan":
        if "repeatedly_probed_ports" in metrics:
            return "moderate", "Repeated single SYNs across several ports. Check for service retries."
        grade = "high" if metrics["distinct_syn_only_ports"] >= 2 * metrics["minimum_ports"] else "moderate"
        return grade, "Check whether the initiating endpoint performs approved discovery."
    if kind == "slow_scan":
        grade = "high" if metrics["distinct_destination_ports"] >= 2 * metrics["minimum_ports"] else "moderate"
        return grade, "Verify connection direction and compare with planned service checks."
    if kind == "udp_scan":
        grade = "moderate" if metrics["distinct_udp_ports"] >= 2 * metrics["minimum_ports"] else "low"
        return grade, "UDP roles are inferred. Check for return datagrams and discovery traffic."
    if kind == "brute_force":
        grade = "moderate" if metrics["observed_openings"] - metrics["syn_only_attempts"] >= metrics["minimum_attempts"] else "low"
        return grade, "Corroborate with authentication failures. Connections alone cannot establish a failed login."
    if kind == "c2_beaconing":
        if metrics["health_requests"] == metrics["distinct_connections"]:
            return "low", "Periodic health requests observed. Verify the process and monitoring schedule."
        grade = "moderate" if metrics["responding_sessions"] >= 2 else "low"
        return grade, "Check update schedules, keepalives and the process owning these connections."
    if kind == "dns_tunneling":
        grade = "high" if metrics["distinct_ratio"] >= 0.9 and metrics["qualifying_questions"] >= 2 * metrics["minimum_questions"] else "moderate"
        return grade, "Check resolver logs for legitimate generated labels and security lookups."
    if kind == "data_exfiltration":
        if metrics["response_bytes"] or not metrics["attributed"]:
            return "low", "Check server replies and identify the process before attributing an upload."
        return "moderate", "Compare transfer volume with scheduled backups and cloud synchronization."
    if kind == "lateral_movement":
        grade = "high" if metrics["owner_matched_peers"] >= metrics["minimum_peers"] else "moderate"
        return grade, "Confirm the process start time and approved internal administration activity."
    raise ValueError("Unknown rule")


def _rules_with_slow_scan(e: Event, history: deque[Event], probes: _ProbeWindow,
                          slow: SlowScans) -> list[Finding]:
    """Exclude observed fast-scan intervals from the chronological long window."""
    hits = _rules(e, history, probes)
    counts = slow.advance(e, any(hit.alert.detector == "port_scan" for hit in hits))
    if counts is not None:
        ports, total, ids = counts
        minimum = tuning.current["slow_scan"]["min_distinct_ports"]
        hit = _finding("slow_scan", e, (e.iface, e.direction, e.src, e.dst), [e],
                       strength=ports / minimum, distinct_destination_ports=ports,
                       minimum_ports=minimum, long_window_flows=total,
                       window_seconds=tuning.current["slow_scan"]["window_seconds"])
        hit.alert.evidence[0].update(supporting_flow_count=total, supporting_flow_ids=ids)
        hits.append(hit)
    for hit in hits:
        evidence = hit.alert.evidence
        metrics = {m["metric"]: m["value"] for m in evidence[1:]}
        confidence, review = _confidence(hit.alert.detector, metrics)
        # Keep process/service-specific cooldowns without copying DNS parents into alerts.
        scope = hashlib.sha256(json.dumps(hit.scope, separators=(",", ":")).encode()).hexdigest()
        evidence[0].update(rule_confidence=confidence, review=review, scope_id=scope)
    return hits


# Minimum increases guard against treating small differences in quiet traffic as significant.
_AXES = {"packet_count": 128, "byte_count": 524288, "unique_destination_count": 8,
         "unique_port_count": 12, "outbound_packets": 64, "inbound_packets": 64}


class _Forest:
    """A deterministic host-local forest, with disjoint historical training and calibration."""

    def __init__(self) -> None:
        try:
            from sklearn.ensemble import IsolationForest
        except ImportError:
            raise DetectionError("Install the project's scikit-learn dependency for anomaly detection.") from None
        self.estimator = IsolationForest
        self.pending: deque[tuple[int, tuple]] = deque()
        self.reference: deque[tuple[int, tuple]] = deque(maxlen=256)
        self.added = 0
        self.model = None
        self.cutoff = 0.0
        self.maxima: list[float] = []
        self.ref_end = 0
        self.ref_count = 0
        self.first: Event | None = None
        self._scores: dict[int, float] = {}

    def _fit(self) -> None:
        self._scores.clear()
        reference = list(self.reference)
        holdout = max(16, len(reference) // 4)
        train = [values for _, values in reference[:-holdout]]
        calibration = [values for _, values in reference[-holdout:]]
        self.added = 0
        if len(set(train)) < 8:
            self.model = None
            return
        self.model = self.estimator(n_estimators=64, max_samples=min(128, len(train)),
                                    contamination="auto", random_state=19, n_jobs=1)
        self.model.fit(train)
        scores = sorted(-float(v) for v in self.model.score_samples(calibration))
        self.cutoff = max(0.60, scores[math.ceil(0.95 * len(scores)) - 1])
        self.maxima = [max(col) for col in zip(*(v for _, v in reference))]
        self.ref_end = reference[-1][0]
        self.ref_count = len(reference)

    @staticmethod
    def _values(event: Event) -> tuple | None:
        """Extract eligible numeric model inputs without changing streaming state."""
        values = tuple(event.network.get(key) for key in _AXES)
        if all(type(v) in (int, float) and math.isfinite(v) and 0 <= v <= 1e30 for v in values):
            return values
        return None

    def _score(self, e: Event, values: tuple, events: list[Event] | None, index: int) -> float:
        """Vectorize inference for this frozen model only. Refit discards unused scores."""
        if e.fid not in self._scores:
            inputs = {e.fid: values}
            if events is not None:
                for candidate in events[index + 1:index + 64]:
                    if candidate.host != e.host:
                        break
                    vector = self._values(candidate)
                    if vector is not None:
                        inputs[candidate.fid] = vector
            scores = self.model.score_samples(list(inputs.values()))
            self._scores = {fid: -float(score) for fid, score in zip(inputs, scores, strict=True)}
        return self._scores.pop(e.fid)

    def assess(self, e: Event, rule_hit: bool, stats: DetectionStats,
               events: list[Event] | None = None, index: int = 0) -> Finding | None:
        """Score later windows and require two disjoint, materially elevated outliers."""
        while self.pending and self.pending[0][0] < e.start:
            self.reference.append(self.pending.popleft())
            self.added += 1
        if len(self.reference) >= 64 and self.added >= 64:
            self._fit()
        values = self._values(e)
        if values is None:
            self.first = None
            return None
        elevated = {}
        score = 0.0
        if self.model is not None:
            stats.model_scored += 1
            score = self._score(e, values, events, index)
            for (name, margin), value, maximum in zip(_AXES.items(), values, self.maxima):
                if value > max(maximum * 1.5, maximum + margin):
                    elevated[name] = (value, maximum)
        if score <= self.cutoff or len(elevated) < 2:
            self.first = None
            if not rule_hit:
                self.pending.append((e.end, values))
            return None
        previous = self.first
        if previous is None or e.end - previous.end > 4 * max(1, e.end - e.start):
            self.first = e
            return None
        if previous.end > e.start:
            return None
        self.first = e
        metrics = {}
        for name, (value, maximum) in elevated.items():
            metrics[name] = value
            metrics[name + "_reference_max"] = maximum
        return _finding("isolation_forest", e, (), [previous,e], isolation_score=score,
                        calibrated_cutoff=self.cutoff, reference_vectors=self.ref_count,
                        reference_end_ms=self.ref_end, previous_outlier_vector=previous.fid, **metrics)


def run_detection(database_path: Path | str, *, rules: bool = True, anomaly: bool = True) -> DetectionStats:
    """Replay enabled engines and atomically persist their evidence-backed decisions."""
    if not (rules or anomaly):
        raise DetectionError("Enable a detection engine in settings.")
    stats = DetectionStats()
    desired = {}
    enabled = set(POLICIES) - {"isolation_forest"} if rules else set()
    if anomaly:
        enabled.add("isolation_forest")
    try:
        with connect(database_path) as db:
            # End the read transaction before fitting trees or scoring so other writers can commit.
            with db:
                db.execute("BEGIN")
                revision = db.execute("PRAGMA data_version").fetchone()[0]
                events = _events(db)
            events_by_vector = {event.fid: event for event in events}
            if rules:
                slow = SlowScans(db, max((e.end for e in events), default=0), live=False)
            host = None
            history: deque[Event] = deque()
            last_alert = {}
            forest = None
            probes = None
            for index, event in enumerate(events):
                if event.host != host:
                    host = event.host
                    history.clear()
                    last_alert.clear()
                    forest = _Forest() if anomaly else None
                    probes = _ProbeWindow()
                while history and history[0].end < min(event.start, event.end - _history_ms()):
                    history.popleft()
                history.append(event)
                if probes is not None:
                    probes.advance(event)
                hits = _rules_with_slow_scan(event, history, probes, slow) if rules else []
                if forest is not None:
                    extra = forest.assess(event, bool(hits), stats, events, index)
                    if extra is not None:
                        hits.append(extra)
                for hit in hits:
                    last = last_alert.get(hit.scope)
                    if last is None or event.end - last[0] >= _rule_cooldown_ms(hit.alert.detector):
                        desired[(event.fid, hit.alert.detector)] = hit.alert
                        last_alert[hit.scope] = (event.end, event.fid, hit.alert)
                    elif _grew(last[2].score, last[2].evidence, hit.alert):
                        # The same attack kept growing inside the cooldown. Raise the existing alert.
                        stronger = _escalate(last[2], hit.alert)
                        desired[(last[1], hit.alert.detector)] = stronger
                        last_alert[hit.scope] = (last[0], last[1], stronger)
                stats.vectors += 1
            stats.active = len(desired)
            db.commit()
            with write_transaction(db):
                db.execute("BEGIN IMMEDIATE")
                if db.execute("PRAGMA data_version").fetchone()[0] != revision:
                    raise DetectionError("Telemetry changed during detection. Replay after collection stops.")
                existing = {}
                for row in db.execute("""SELECT a.*,
                        json_extract(a.evidence_json,'$[0].detector') AS detector
                        FROM alerts a
                        WHERE json_extract(a.evidence_json,'$[0].source')='netsentry.detect.v1'
                        AND json_extract(a.evidence_json,'$[0].state')='active'"""):
                    existing[row["feature_vector_id"], row["detector"]] = row
                known_keys = {
                    (row["feature_vector_id"], row["detector"])
                    for row in db.execute("""SELECT feature_vector_id,
                        json_extract(evidence_json,'$[0].detector') AS detector FROM alerts
                        WHERE json_extract(evidence_json,'$[0].source')='netsentry.detect.v1'""")
                }
                for key, alert in desired.items():
                    old = existing.get(key)
                    if old is not None:
                        evidence, assessment = split_risk_evidence(json.loads(old["evidence_json"]))
                        old_score = assessment["detector_input"]["score"] if assessment else old["risk_score"]
                        _log_alert_updated(alert.detector, old_score, alert.score, evidence, alert.evidence)
                stats.inserted, stats.updated, stats.unchanged, stats.withdrawn = reconcile_detection_alerts(
                    db, desired, enabled)
                for key in set(desired) - known_keys:
                    alert = desired[key]
                    event = events_by_vector.get(key[0])
                    stored = db.execute(
                        """SELECT id FROM alerts WHERE feature_vector_id=?
                           AND json_extract(evidence_json,'$[0].detector')=? ORDER BY id DESC LIMIT 1""",
                        key,
                    ).fetchone()
                    if event is not None and stored is not None:
                        _store_alert_context(db, event, alert, stored["id"])
    except DetectionError as exc:
        LOG.error("%s", exc)
        raise
    except (sqlite3.Error, ValueError, ArithmeticError, TypeError, AttributeError) as exc:
        LOG.error("Detection replay failed (%s)", type(exc).__name__)
        raise DetectionError("Could not evaluate the saved feature vectors.") from None
    return stats


_REPEAT_LOOKUP = """SELECT a.id,a.feature_vector_id,a.risk_score,a.evidence_json,
                        f.window_end_ms FROM alerts a
                        JOIN feature_vectors f ON f.id=a.feature_vector_id
                        JOIN correlated_events c ON c.id=f.correlated_event_id
                        JOIN network_events n ON n.id=c.network_event_id
                        WHERE json_extract(a.evidence_json,'$[0].detector')=?
                        AND json_extract(a.evidence_json,'$[0].source')='netsentry.detect.v1'
                        AND json_extract(a.evidence_json,'$[0].state')='active'
                        AND n.host_id=? AND n.interface=? AND {scope}
                        AND ABS(json_extract(a.evidence_json,'$[0].window_end_ms')-?)<?
                        ORDER BY a.id DESC"""
_REPEAT_ALERT_SQL = _REPEAT_LOOKUP.format(scope="n.src_ip=? AND n.dst_ip=?")
_SCOPED_REPEAT_SQL = _REPEAT_LOOKUP.format(
    scope="""(json_extract(a.evidence_json,'$[0].scope_id')=? OR
        (json_extract(a.evidence_json,'$[0].scope_id') IS NULL AND n.src_ip=? AND n.dst_ip=?))""")
_NO_REPEAT_CACHE_ENTRY = object()


def _repeat_alert(db: sqlite3.Connection,
                  cache: dict[tuple, sqlite3.Row | dict[str, Any] | None], key: tuple,
                  event: Event, alert: DetectionAlert) -> sqlite3.Row | dict[str, Any] | None:
    """Reuse an eligible same-scope repeat row, otherwise run the original lookup."""
    cooldown_ms = _rule_cooldown_ms(alert.detector)
    repeat = cache.get(key, _NO_REPEAT_CACHE_ENTRY)
    if (repeat is not _NO_REPEAT_CACHE_ENTRY and repeat is not None
            and abs(repeat["window_end_ms"] - event.end) < cooldown_ms):
        return repeat
    repeat = db.execute(_SCOPED_REPEAT_SQL, (
        alert.detector, event.host, event.iface, alert.evidence[0]["scope_id"],
        event.src, event.dst, event.end, cooldown_ms
    )).fetchone()
    cache[key] = repeat
    return repeat


def _store_alert_context(db: sqlite3.Connection, event: Event, alert: DetectionAlert,
                         alert_id: int) -> None:
    """Persist the alert's session stage and inference-only v2 forecast without disrupting alerts."""
    try:
        session_key = append_alert(db, event.src, event.end, alert.detector, alert.score, alert_id)
        session = get_session_from_db(db, event.src, event.end)
        vector = db.execute("SELECT features_json FROM feature_vectors WHERE id=?", (event.fid,)).fetchone()
        if vector is None:
            raise ValueError(f"Missing feature vector {event.fid} for alert {alert_id}")
        result = forecast_v2.predict(session, json.loads(vector["features_json"]))
        db.execute(
            """INSERT INTO forecasts_v2
               (alert_id,session_key,issued_at_ms,status,escalation_probability,
                next_steps_json,confidence,model_version) VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(alert_id) DO UPDATE SET
                 session_key=excluded.session_key,issued_at_ms=excluded.issued_at_ms,status=excluded.status,
                 escalation_probability=excluded.escalation_probability,next_steps_json=excluded.next_steps_json,
                 confidence=excluded.confidence,model_version=excluded.model_version""",
            (alert_id, session_key, event.end, result.status, result.escalation_probability,
             json.dumps(result.next_steps, allow_nan=False), result.confidence, result.model_version),
        )
    except Exception:
        LOG.exception("Could not store session or Forecast v2 context for alert %d", alert_id)


def run_live_detection(database_path: Path | str, since_ms: int) -> int:
    """Insert new rule alerts and escalate active matches within their scope and cooldown."""
    try:
        with connect(database_path) as db:
            events = _events(db, since_ms - _history_ms())
            slow = SlowScans(db, max((e.end for e in events), default=0), live=True)
            history: dict[str, deque[Event]] = {}
            probes: dict[str, _ProbeWindow] = {}
            found: list[tuple[Event, DetectionAlert]] = []
            for event in events:
                recent = history.setdefault(event.host, deque())
                probe_window = probes.setdefault(event.host, _ProbeWindow())
                while recent and recent[0].end < min(event.start, event.end - _history_ms()):
                    recent.popleft()
                recent.append(event)
                probe_window.advance(event)
                if event.end >= since_ms:
                    found.extend((event, hit.alert) for hit in
                                 _rules_with_slow_scan(event, recent, probe_window, slow))
            if not found:
                return 0
            inserted = 0
            escalations = {}
            repeat_cache = {}
            db.commit()
            with write_transaction(db):
                db.execute("BEGIN IMMEDIATE")
                for event, alert in found:
                    cache_key = (event.host, alert.evidence[0]["scope_id"])
                    repeat = _repeat_alert(db, repeat_cache, cache_key, event, alert)
                    if repeat is None:
                        # An empty enabled set means existing alerts are never withdrawn.
                        new_count = reconcile_detection_alerts(
                            db, {(event.fid, alert.detector): alert}, set())[0]
                        inserted += new_count
                        if new_count:
                            stored = db.execute(
                                """SELECT id FROM alerts WHERE feature_vector_id=?
                                   AND json_extract(evidence_json,'$[0].detector')=? ORDER BY id DESC LIMIT 1""",
                                (event.fid, alert.detector),
                            ).fetchone()
                            if stored is not None:
                                _store_alert_context(db, event, alert, stored["id"])
                                repeat_cache[cache_key] = {
                                    "id": stored["id"], "feature_vector_id": event.fid,
                                    "risk_score": alert.score, "window_end_ms": event.end,
                                    "evidence_json": json.dumps(alert.evidence, allow_nan=False),
                                }
                        continue
                    measurements, assessment = split_risk_evidence(json.loads(repeat["evidence_json"]))
                    measurements[0] = dict(measurements[0], window_end_ms=repeat["window_end_ms"])
                    stored = assessment["detector_input"]["score"] if assessment else repeat["risk_score"]
                    if _grew(stored, measurements, alert):
                        # The attack is still growing. Raise the score and measurements of the existing alert.
                        stronger = _escalate(DetectionAlert(repeat["feature_vector_id"], alert.detector, alert.title,
                                                            stored, alert.explanation, measurements), alert)
                        first = escalations.get(repeat["id"])
                        if first is None:
                            first = (stored, measurements)
                        else:
                            first = first[:2]
                        escalations[repeat["id"]] = (*first, stronger)
                        evidence_json = json.dumps(stronger.evidence, allow_nan=False, sort_keys=True,
                                                   separators=(",", ":"))
                        db.execute("""UPDATE alerts SET risk_score=?,severity=?,explanation=?,evidence_json=?
                                      WHERE id=?""",
                                   (stronger.score, severity_for(stronger.score),
                                    stronger.explanation, evidence_json, repeat["id"]))
                        cached = dict(repeat)
                        cached["risk_score"] = stronger.score
                        cached["evidence_json"] = evidence_json
                        repeat_cache[cache_key] = cached
            for old_score, old_evidence, stronger in escalations.values():
                _log_alert_updated(stronger.detector, old_score, stronger.score, old_evidence, stronger.evidence)
            return inserted
    except (sqlite3.Error, ValueError, ArithmeticError, TypeError, AttributeError) as exc:
        LOG.warning("Live detection pass deferred (%s)", type(exc).__name__)
        raise DetectionError("Live detection pass failed.") from None
