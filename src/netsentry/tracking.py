"""Bounded, per-interface transport history for live metadata only."""

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from uuid import uuid4

if TYPE_CHECKING:
    from .storage import Observation

FIN, SYN, RST, ACK = 1, 2, 4, 16
MASK = 0xFFFFFFFF
Endpoint = tuple[str, int]
Key = tuple[str, Endpoint, Endpoint]


@dataclass(slots=True)
class Session:
    """The first endpoint is the first observed sender. An opening SYN indicates TCP intent."""

    protocol: str
    first: Endpoint
    peer: Endpoint
    direction: str
    first_ms: int
    last_ms: int
    state: str
    session_id: str = field(default_factory=lambda: uuid4().hex)
    forward: int = 0
    reverse: int = 0
    retransmits: int = 0
    handshake: bool = False
    end_reason: str | None = None
    # Sequence numbers and recent ranges are transient and never reach SQLite.
    syn_seq: int | None = None
    client_next: int | None = None
    server_next: int | None = None
    fins: int = 0
    recent: deque = field(default_factory=lambda: deque(maxlen=32))

    @property
    def idle_ms(self) -> int:
        """Retain incomplete attempts briefly and allow established connections to idle."""
        if self.state == "established":
            return 300_000
        if self.end_reason:
            return 5_000
        return 30_000

    def values(self, host: str, interface: str) -> tuple:
        """Explicit allowlist of persistent fields. UDP roles are always inferred."""
        role = "first_seen" if self.protocol == "UDP" else "syn" if self.syn_seq is not None else "unknown"
        return (self.session_id, host, interface, self.protocol, *self.first, *self.peer,
                self.direction, role, self.first_ms, self.last_ms, self.forward, self.reverse,
                self.state, self.handshake, self.retransmits, self.end_reason)

    def observe(self, item: "Observation", reverse: bool) -> bool:
        """Return true only for a response supported by the observed transport exchange."""
        self.first_ms = min(self.first_ms, item.timestamp_ms)
        self.last_ms = max(self.last_ms, item.timestamp_ms)
        self.reverse += int(reverse)
        self.forward += int(not reverse)
        if self.protocol == "UDP":
            if reverse:
                self.state = "bidirectional"
            return reverse

        flags, seq = item.tcp_flags or 0, item.tcp_seq
        syn, ack = bool(flags & SYN), bool(flags & ACK)
        if seq is not None and (item.tcp_length or flags & (SYN | FIN)):
            segment = (reverse, seq, item.tcp_length, flags & (SYN | FIN))
            if segment in self.recent:
                self.retransmits += 1
            else:
                self.recent.append(segment)
        matched_ack = reverse and ack and self.client_next is not None and item.tcp_ack == self.client_next
        if self.end_reason:
            return self.end_reason == "fin" and reverse and self.handshake and ack and not syn
        if flags & RST:
            response = (matched_ack or (reverse and self.handshake)) and not syn
            self.state, self.end_reason = "reset", "rst"
            return response
        if syn:
            if seq is None or flags & FIN:
                return False
            next_seq = (seq + 1 + item.tcp_length) & MASK
            if not reverse and not ack:
                self.syn_seq, self.client_next = seq, next_seq
                if self.state == "partial":
                    self.state = "syn_sent"
            elif matched_ack:
                if self.state == "syn_sent":
                    self.server_next, self.state = next_seq, "syn_ack"
                return self.server_next == next_seq
            return False
        if (not reverse and self.state == "syn_ack" and ack and seq == self.client_next
                and item.tcp_ack == self.server_next):
            self.handshake, self.state = True, "established"
        if flags & FIN:
            self.fins |= 2 if reverse else 1
            self.state = "closing"
            if self.fins == 3:
                self.state, self.end_reason = "closed", "fin"
        return reverse and self.handshake and ack


class ConnectionTracker:
    """Maintain independent timeout queues so expiry costs scale with expired sessions."""

    def __init__(self, capacity: int = 16384) -> None:
        if capacity < 1:
            raise ValueError("Connection capacity must be positive")
        self.capacity = capacity
        self.active: dict[Key, Session] = {}
        self.queues: dict[int, OrderedDict[Key, int]] = {}
        self.changed: dict[str, Session] = {}
        self.clock = 0

    def _finish(self, key: Key, reason: str) -> None:
        session = self.active.pop(key)
        del self.queues[session.idle_ms][key]
        if session.end_reason is None:
            session.end_reason = reason
            self.changed[session.session_id] = session

    def expire(self, now_ms: int) -> None:
        """Expire idle tuples without extending their observed duration."""
        self.clock = max(self.clock, now_ms)
        for idle, queue in self.queues.items():
            while queue:
                key = next(iter(queue))
                if queue[key] + idle > self.clock:
                    break
                self._finish(key, "timeout")

    def finish(self, reason: str) -> None:
        """End observation on a disconnect or shutdown without inventing a TCP close."""
        for key in list(self.active):
            self._finish(key, reason)

    def observe(self, item: "Observation") -> bool:
        """Advance one tuple. Ignore fragments without ports and unsupported protocols."""
        self.expire(item.timestamp_ms)
        if item.protocol not in ("TCP", "UDP") or item.src_port is None or item.dst_port is None:
            return False
        src, dst = (item.src_ip, item.src_port), (item.dst_ip, item.dst_port)
        key = item.protocol, min(src, dst), max(src, dst)
        session = self.active.get(key)
        opening = item.protocol == "TCP" and (item.tcp_flags or 0) & (SYN | ACK | RST | FIN) == SYN
        if session and opening and (session.end_reason or session.first != src
                                    or session.syn_seq != item.tcp_seq or session.fins):
            self._finish(key, "reused")
            session = None
        if session is None:
            if len(self.active) >= self.capacity:
                oldest = min((next(iter(q.items())) for q in self.queues.values() if q),
                             key=lambda entry: entry[1])
                self._finish(oldest[0], "evicted")
            state = "one_way" if item.protocol == "UDP" else "partial"
            session = Session(item.protocol, src, dst, item.direction, item.timestamp_ms,
                              item.timestamp_ms, state)
            self.active[key] = session
        else:
            del self.queues[session.idle_ms][key]
        reply = session.observe(item, src != session.first)
        self.queues.setdefault(session.idle_ms, OrderedDict())[key] = self.clock
        self.changed[session.session_id] = session
        return reply

    def updates(self) -> list[Session]:
        """Drain the current batch once. The writer reuses this list on database retries."""
        changes = list(self.changed.values())
        self.changed.clear()
        return changes
