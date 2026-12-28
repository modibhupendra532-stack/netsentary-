"""Reassemble byte coverage, never packet bodies. One instance per monitored interface."""

from collections import Counter, OrderedDict
from dataclasses import dataclass, field


@dataclass
class Ranges:
    """Half-open, sorted, non-overlapping spans in relative sequence space."""

    touched: int
    origin: int = 0
    final: int | None = None
    spans: list[tuple[int, int]] = field(default_factory=list)
    syn: bool = False
    metadata: dict = field(default_factory=dict)

    def insert(self, start: int, end: int) -> int:
        """Merge adjacent ranges and return the number of already observed bytes."""
        if end <= start:
            raise ValueError("Empty span")
        result = []
        left, right, overlap = start, end, 0
        for a, b in self.spans:
            if b < left or right < a:
                result.append((a, b))
            else:
                overlap += max(0, min(end, b)-max(start, a))
                left, right = min(left, a), max(right, b)
        result.append((left, right))
        result.sort()
        self.spans = result
        return overlap


class Reassembly:
    """Bounded per-direction TCP and IP fragment metadata with separate expiry clocks."""

    def __init__(self, capacity: int = 8192) -> None:
        if not 1 <= capacity <= 65536:
            raise ValueError("Invalid reassembly capacity")
        self.capacity = capacity
        self.tcp = OrderedDict()
        self.fragments = OrderedDict()
        self.stats = Counter()
        self.clock = 0

    def _take(self, table: OrderedDict, key: tuple, now: int, ttl: int) -> Ranges | None:
        self.clock = max(now, self.clock)
        while table and next(iter(table.values())).touched <= self.clock-ttl:
            table.popitem(last=False)
            self.stats["expired"] += 1
        old = table.pop(key, None)
        if len(table) >= self.capacity:
            table.popitem(last=False)
            self.stats["evicted"] += 1
        return old

    def segment(self, key: tuple, now: int, seq: int, flags: int, length: int) -> dict:
        """Track out-of-order arrivals and wraparound, discarding state on termination."""
        syn = bool(flags & 2)
        if not syn and not length and not flags & 5:
            return {}
        base = (seq+int(syn)) & 0xffffffff
        item = self._take(self.tcp, key, now, 120000)
        if item is None or (syn and (not item.syn or item.origin & 0xffffffff != base)):
            item = Ranges(self.clock, base, syn=syn)
        item.touched = self.clock
        result = {}
        if length:
            # Unwrap against the high watermark, keeping negative midstream offsets valid.
            high = item.spans[-1][1] if item.spans else 0
            start = high+((base-item.origin-high+2**31) % 2**32)-2**31
            if syn and start != 0:
                start = 0
            overlap = item.insert(start, start+length)
            if len(item.spans) > 64:
                self.stats["range_limit"] += 1
                return {"stream_limited": True}
            first, end = item.spans[0]
            gapped = len(item.spans) > 1 or (item.syn and first != 0)
            result = dict(tcp_overlap=overlap, tcp_gap=gapped, tcp_contiguous=(
                0 if item.syn and first != 0 else end-first), tcp_midstream=not item.syn)
            self.stats["tcp_unique_bytes"] += length-overlap
            self.stats["tcp_overlap_bytes"] += overlap
            self.stats["tcp_gapped_segments"] += int(gapped)
        if not flags & 5:
            self.tcp[key] = item
        return result

    def fragment(self, key: tuple, now: int, offset: int, length: int, more: bool,
                 metadata: dict | None = None) -> dict:
        """Reject overlapping and contradictory fragment sets instead of guessing content."""
        item = self._take(self.fragments, key, now, 30000) or Ranges(self.clock)
        end = offset+length
        if (offset < 0 or offset % 8 or length <= 0 or end > 65535 or (more and length % 8)
                or (item.final is not None and (not more or end >= item.final))
                or (not more and item.spans and item.spans[-1][1] >= end)):
            self.stats["invalid_fragments"] += 1
            return {"fragment_invalid": True}
        if item.insert(offset, end):
            self.stats["overlapping_fragments"] += 1
            return {"fragment_overlap": True}
        if len(item.spans) > 64:
            self.stats["range_limit"] += 1
            return {"fragment_limited": True}
        if offset == 0 and metadata:
            item.metadata = {k: metadata[k] for k in ("transport","src_port","dst_port") if k in metadata}
        if not more:
            item.final = end
        if item.final is not None and item.spans == [(0, item.final)]:
            self.stats["ip_completed"] += 1
            return dict(fragment_complete=True, fragment_bytes=item.final, **item.metadata)
        item.touched = self.clock
        self.fragments[key] = item
        return {"fragment_pending": True}
