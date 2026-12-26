"""One ordered pass per active endpoint pair for the long-window TCP rule."""

from collections import Counter, deque
from dataclasses import dataclass, field
from itertools import islice
import sqlite3
from typing import TYPE_CHECKING

from . import tuning

if TYPE_CHECKING:
    from .detect import Event


# Older captures have no reply counts. Match the exact reverse opening before
# accepting a SYN+ACK bucket as a possible completed connect. Never infer intent
# from a service port or count ACK-only data as a new connection.
_CANDIDATES = """
    SELECT n.last_seen_ms,n.id,n.dst_port
    FROM network_events n INDEXED BY ix_network_scan_source_target_time
    WHERE n.host_id=? AND n.interface=? AND n.direction=?
      AND n.src_ip=? AND n.dst_ip=? AND n.protocol='TCP'
      AND n.last_seen_ms>? AND n.last_seen_ms<=?
      AND n.src_port>0 AND n.dst_port>0 AND (n.tcp_flags & 2)!=0
      AND n.reply_count<n.packet_count
      AND ((n.tcp_flags & 16)=0 OR NOT EXISTS (
          SELECT 1 FROM network_events r INDEXED BY ix_network_scan_source_target_time
          WHERE r.host_id=n.host_id AND r.interface=n.interface
            AND r.src_ip=n.dst_ip AND r.dst_ip=n.src_ip AND r.protocol='TCP'
            AND r.src_port=n.dst_port AND r.dst_port=n.src_port
            AND r.direction!=n.direction AND (r.tcp_flags & 2)!=0
            AND r.reply_count<r.packet_count
            AND r.first_seen_ms BETWEEN n.first_seen_ms-60000 AND n.first_seen_ms-1
            AND r.last_seen_ms BETWEEN n.first_seen_ms-60000 AND n.first_seen_ms+60000
      ))
    ORDER BY n.last_seen_ms,n.id
"""


@dataclass
class _Window:
    pending: deque
    active: deque = field(default_factory=deque)
    ports: Counter = field(default_factory=Counter)

    def discard(self, row: tuple) -> None:
        """Maintain the distinct count when a flow expires or joins a fast scan."""
        port = row[2]
        self.ports[port] -= 1
        if not self.ports[port]:
            del self.ports[port]


class SlowScans:
    """Read older unvectorized history once and advance only up to each current anchor."""

    def __init__(self, db: sqlite3.Connection, last_ms: int, *, live: bool) -> None:
        self.db = db
        self.last_ms = last_ms
        self.windows: dict[tuple, _Window] = {}
        self.saved: dict[tuple, list[tuple[int, int]]] = {}
        if live:
            for row in db.execute("""
                SELECT n.host_id,n.interface,n.direction,n.src_ip,n.dst_ip,f.window_start_ms,
                       COALESCE(json_extract(a.evidence_json,'$[0].latest_window_ms'),f.window_end_ms)
                FROM alerts a JOIN feature_vectors f ON f.id=a.feature_vector_id
                JOIN correlated_events c ON c.id=f.correlated_event_id
                JOIN network_events n ON n.id=c.network_event_id
                WHERE json_extract(a.evidence_json,'$[0].detector')='port_scan'
                  AND json_extract(a.evidence_json,'$[0].state')='active'
                ORDER BY f.window_start_ms
            """):
                self.saved.setdefault(tuple(row[:5]), []).append(tuple(row[5:]))

    def _load(self, key: tuple, start: int) -> _Window:
        """Exclude previously reported fast scans on this host, interface and direction only."""
        intervals = deque(self.saved.get(key, ()))
        pending = deque()
        for row in self.db.execute(_CANDIDATES, (*key, start, self.last_ms)):
            while intervals and intervals[0][1] < row[0]:
                intervals.popleft()
            if not intervals or row[0] <= intervals[0][0]:
                pending.append(tuple(row))
        return _Window(pending)

    def advance(self, event: "Event", fast: bool) -> tuple[int, int, list[int]] | None:
        """Return counts and up to sixteen contributing IDs for a qualifying new attempt."""
        if (event.protocol != "TCP" or event.direction not in ("inbound", "outbound")
                or not event.port or not event.sport or not event.flags & 2 or event.reply_only):
            return None
        limits = tuning.current["slow_scan"]
        start = event.end - int(limits["window_seconds"] * 1000)
        key = event.host, event.iface, event.direction, event.src, event.dst
        if key not in self.windows:
            self.windows[key] = self._load(key, start)
        window = self.windows[key]
        while window.active and window.active[0][0] <= start:
            window.discard(window.active.popleft())
        while window.pending and window.pending[0][:2] <= (event.end, event.flow):
            row = window.pending.popleft()
            if row[0] > start:
                window.active.append(row)
                window.ports[row[2]] += 1
        if fast:
            while window.active and window.active[-1][0] > event.start:
                window.discard(window.active.pop())
            return None
        if (len(window.ports) < limits["min_distinct_ports"] or not window.active
                or window.active[-1][1] != event.flow):
            return None
        ids = [row[1] for row in islice(reversed(window.active), 16)]
        return len(window.ports), len(window.active), ids[::-1]
