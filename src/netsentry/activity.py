"""Minute-local connection patterns for anomaly scoring. Only counts leave the accumulator."""

import math
import sqlite3
from collections import Counter, defaultdict
from statistics import median

from .learning import MINUTE

NAMES = ("short_tcp_ports", "short_tcp_peers", "short_tcp_repeats")


class Contacts:
    """Track short TCP contacts by initiating pair and service, without retaining identities."""

    def __init__(self) -> None:
        self.ports = defaultdict(set)
        self.peers = defaultdict(set)
        self.repeats = Counter()

    def add(self, src: str, dst: str, port: int, packets: int) -> None:
        """Ignore long transfers and absent service ports."""
        if port and 0 < packets <= 4:
            self.ports[src, dst].add(port)
            self.peers[src, port].add(dst)
            self.repeats[src, dst, port] += 1

    def counts(self) -> tuple[int, int, int]:
        """Return the largest distinct fan-outs and repeated contacts during this minute."""
        return (max(map(len, self.ports.values()), default=0),
                max(map(len, self.peers.values()), default=0), max(self.repeats.values(), default=0))


def read(db: sqlite3.Connection, minute: int, expected: int) -> tuple | None:
    """Reject incomplete raw history. Replies cannot initiate a new contact."""
    contacts = Contacts()
    count = 0
    for row in db.execute("""SELECT protocol,src_ip,dst_ip,dst_port,packet_count,reply_count
            FROM network_events WHERE last_seen_ms>=? AND last_seen_ms<?""", (minute, minute+MINUTE)):
        count += 1
        if row[0] == "TCP" and row[4] > row[5]:
            contacts.add(row[1], row[2], row[3], row[4])
    return contacts.counts() if count == expected else None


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
    return limits


def peak(model: dict, counts: tuple) -> tuple[float, str, int, float]:
    """Measure upper-tail deviation relative to the learned distance to the limit."""
    result = []
    for key, count in zip(NAMES, counts):
        center, upper = model[key]
        result.append(((math.log1p(count)-center)/(upper-center), key, count, round(math.expm1(center), 1)))
    return max(result)
