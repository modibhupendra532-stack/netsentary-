"""Minute-local connection patterns for anomaly scoring. Only counts leave the accumulator."""

import math
import sqlite3
from collections import Counter, defaultdict, deque
from statistics import median

from .learning import MINUTE

NAMES = ("short_tcp_ports", "short_tcp_peers", "short_tcp_repeats")


class Contacts:
    """Track short TCP contacts by initiating pair and service, without retaining identities."""

    def __init__(self) -> None:
        self.ports = defaultdict(set)
        self.peers = defaultdict(set)
        self.repeats = Counter()
        self.observed = set()
        self.services = defaultdict(set)

    def add(self, src: str, dst: str, port: int, packets: int) -> None:
        """Keep long contacts for linkage only. Only short ones contribute to breadth."""
        if port and packets > 0:
            self.observed.add((src, dst))
        if port and 0 < packets <= 4:
            self.ports[src, dst].add(port)
            self.peers[src, port].add(dst)
            self.repeats[src, dst, port] += 1

    def observe(self, src: str, dst: str, protocol: str, port: int | None, packets: int,
                size: int | None = None) -> None:
        """Keep IP-pair continuity across protocols without inferring TCP ports for other traffic."""
        if packets > 0:
            self.observed.add((src, dst))
            if protocol == "TCP" and port:
                self.add(src, dst, port, packets)
                if 0 < port < 1024 and packets <= 8 and size is not None and 0 <= size <= 1024:
                    self.services[src, dst].add(port)

    def counts(self) -> tuple[int, int, int]:
        """Return the largest distinct fan-outs and repeated contacts during this minute."""
        return (max(map(len, self.ports.values()), default=0),
                max(map(len, self.peers.values()), default=0), max(self.repeats.values(), default=0))

    def breadth(self) -> dict:
        """For each directed pair, find the largest k services with at least k contacts each."""
        result = {}
        for pair, ports in self.ports.items():
            if len(ports) < 2:
                continue
            counts = sorted((self.repeats[pair[0], pair[1], port] for port in ports), reverse=True)
            result[pair] = max(k for k, n in enumerate(counts, 1) if n >= k)
        return result

    def features(self, *, include_services: bool = False) -> tuple:
        """Only aggregate numbers are used for fitting and persistence."""
        base = (*self.counts(), max(self.breadth().values(), default=0))
        return (*base, max(map(len,self.services.values()),default=0)) if include_services else base


class PairHistory:
    """Bound association to a direct signal. A linked observation cannot extend the window."""

    def __init__(self) -> None:
        self.recent = deque()
        self.anchors = {}
        self.last = None

    def step(self, at: int, session: int, group: Contacts, limits: dict) -> list:
        """Return transient pair, observation minute, anchor minute and relationship."""
        if self.last != (at-MINUTE, session):
            self.recent.clear()
            self.anchors.clear()
        self.last = (at, session)
        while self.recent and self.recent[0][0] < at-5*MINUTE:
            self.recent.popleft()
        self.anchors = {p:t for p,t in self.anchors.items() if t >= at-30*MINUTE}
        strong = {pair for pair, h in group.breadth().items()
                  if h > limits["repeated_breadth"] or
                  math.log1p(len(group.ports[pair])) > limits["short_tcp_ports"][1]}
        if "compact_services" in limits:
            strong.update(pair for pair, ports in group.services.items()
                          if len(ports) > limits["compact_services"])
        events = []
        for pair in group.observed:
            if pair in strong:
                if pair not in self.anchors:
                    for minute, seen in self.recent:
                        if pair in seen:
                            events.append((pair, minute, at, "prior"))
                self.anchors[pair] = at
                events.append((pair, at, at, "direct"))
            elif pair in self.anchors:
                events.append((pair, at, self.anchors[pair], "followup"))
        self.recent.append((at, group.observed))
        return events


def collect(db: sqlite3.Connection, minute: int, expected: int) -> Contacts | None:
    """Reject incomplete raw history. Replies cannot initiate a new contact."""
    contacts = Contacts()
    count = 0
    for row in db.execute("""SELECT protocol,src_ip,dst_ip,dst_port,packet_count,reply_count,byte_count
            FROM network_events WHERE last_seen_ms>=? AND last_seen_ms<?""", (minute, minute+MINUTE)):
        count += 1
        if row[4] > row[5]:
            contacts.observe(row[1], row[2], row[0], row[3], row[4], row[6])
    return contacts if count == expected else None


def read(db: sqlite3.Connection, minute: int, expected: int) -> tuple | None:
    """Historical three-axis interface for existing models."""
    group = collect(db, minute, expected)
    return group.counts() if group is not None else None


def fit(train: list[tuple], validation: list[tuple]) -> dict:
    """Learn one-sided robust log-distance limits with a separate validation floor."""
    if len(train) < 32 or len(validation) < 16:
        raise ValueError("Insufficient contact history")
    limits = {}
    for i, key in enumerate(NAMES):
        values = [math.log1p(r[i]) for r in train]
        center = median(values)
        scale = max(0.35, 1.4826*median(abs(x-center) for x in values))
        # Calibrate against the maximum seen in normal validation for each axis.
        upper = max(center+5*scale, max(math.log1p(r[i]) for r in validation))
        limits[key] = [center, upper]
    if all(len(row) >= 4 for row in train+validation):
        limits["repeated_breadth"] = max(2, max(row[3] for row in train+validation))
        limits["breadth_center"] = median(row[3] for row in train)
    if all(len(row) >= 5 for row in train+validation):
        limits["compact_services"] = max(3, max(row[4] for row in train+validation))
        limits["service_center"] = median(row[4] for row in train)
    return limits


def peak(model: dict, counts: tuple) -> tuple[float, str, int, float]:
    """Measure upper-tail deviation relative to the learned distance to the limit."""
    result = []
    for key, count in zip(NAMES, counts):
        center, upper = model[key]
        result.append(((math.log1p(count)-center)/(upper-center), key, count, round(math.expm1(center), 1)))
    if "repeated_breadth" in model and len(counts) >= 4:
        limit = model["repeated_breadth"]
        result.append((counts[3]/limit, "repeated_breadth", counts[3], model["breadth_center"]))
    if "compact_services" in model and len(counts) >= 5:
        result.append((counts[4]/model["compact_services"], "compact_services", counts[4], model["service_center"]))
    return max(result)
