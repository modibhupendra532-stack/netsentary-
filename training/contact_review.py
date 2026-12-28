"""Directional review of CIC exporter records. Never infer payload length from live wire bytes."""

from collections import defaultdict
from dataclasses import dataclass, field

from netsentry import activity, learning


@dataclass
class Bucket:
    """Group same-minute fragments only. Keep original record counts for the volume model."""

    flows: dict = field(default_factory=lambda: defaultdict(list))
    other: set = field(default_factory=set)

    def observe(self, fields: tuple) -> None:
        """Use validated metadata only, before labels or outcomes are available."""
        _, src, sport, dst, port, proto, direction, packets, size, syn, duration = fields
        if proto != "6":
            self.other.add((src, dst))
            return
        self.flows[src, int(sport), dst, int(port)].append(
            (int(packets), int(size), int(syn), int(duration)//1000, direction))

    def resolve(self) -> tuple[activity.Contacts, set]:
        """Suppress probable service responses and empty fragments of substantial transfers."""
        group = activity.Contacts()
        group.observed.update(self.other)
        stalled = set()
        for (src, sport, dst, port), records in self.flows.items():
            opposite = self.flows.get((dst, port, src, sport), ())
            transfer = any(n > 4 and size for n, size, *_ in records)
            for packets, size, syn, ms, direction in records:
                if (0 < sport < 1024 <= port and packets <= 4 and
                        (opposite or (not syn and not size and not ms))):
                    continue
                if transfer and not size and not syn and packets <= 4:
                    continue
                group.observe(src, dst, "TCP", port, packets, size)
                if (direction == "inbound" and 0 < port < 1024 <= sport and 1 < packets <= 4
                        and ms >= 1000 and not size and not transfer and opposite
                        and all(not b and n <= 4 and di == "outbound" for n, b, _, _, di in opposite)):
                    stalled.add((src, dst))
        return group, stalled


class Review:
    """Use same-bucket evidence for triage and past observations for linkage. Never backdate."""

    def __init__(self) -> None:
        self.history = activity.PairHistory()
        self.last = None
        self.seen = set()

    def step(self, at: int, session: int, bucket: Bucket, limits: dict, volume: bool) -> tuple[bool, bool]:
        """Return context decision and an independent first-contact review indicator."""
        if self.last != (at-learning.MINUTE, session):
            self.seen.clear()
        self.last = at, session
        group, stalled = bucket.resolve()
        first = bool(stalled-self.seen)
        self.seen.update(group.observed)
        links = self.history.step(at, session, group, limits)
        direct = volume or activity.peak(limits, group.features(include_services=True))[0] > 1
        return direct or any(link[3] == "followup" for link in links), first
