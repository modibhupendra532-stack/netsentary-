"""Deterministic, offline flow summaries. No collector, database or model dependencies."""

from random import Random
from typing import NamedTuple

MINUTE, MIB = 60_000, 1 << 20
WEEK = 7 * 1440
SEEDS = {"train": range(100, 120), "evaluation": range(900, 910)}
SCENARIOS = ("browsing", "streaming", "download", "backup", "scan", "authentication",
             "gradual_upload", "beaconing", "multi_stage", "return_to_normal")
SOURCES = {"synthetic": "SIMULATION · Synthetic", "lab": "REPLAY · Kali lab recordings",
           "cicids2017": "REPLAY · CIC-IDS2017"}


class Flow(NamedTuple):
    """One directional summary. Peer and application are synthetic local aliases."""

    first_seen_ms: int
    last_seen_ms: int
    peer: int
    application: int
    direction: str
    protocol: str
    src_port: int
    dst_port: int
    packet_count: int
    byte_count: int
    syn_count: int
    ack_count: int


def session(scenario: str, split: str, seed: int) -> tuple[list[Flow], dict]:
    """Return ordered metadata and separate half-open UTC coverage and event intervals."""
    if (scenario not in SCENARIOS or split not in SEEDS or type(seed) is not int
            or seed not in SEEDS[split]):
        raise ValueError("Unsupported demo scenario or seed family")
    unseen = split == "evaluation"
    rng = Random(f"{scenario}/{seed}")
    # Independent permutation so changing identity never changes a count or timestamp.
    peers = Random(f"aliases/{split}/{scenario}/{seed}").sample(range(100, 2**31), 26)
    draw = rng.randint
    index = (tuple(SEEDS["train"]) + tuple(SEEDS["evaluation"])).index(seed)
    slot = index * len(SCENARIOS) + SCENARIOS.index(scenario)
    start = 1_577_836_800_000 + slot * (WEEK + 1440) * MINUTE
    length = WEEK if scenario == "gradual_upload" else draw(45, 90)
    onset = draw(15, min(35, length - 20))
    rows: list[Flow] = []
    events = []

    def add(m: int, peer: int, size: int, *, incoming: bool = False, service: int = 443,
            app: int = 1, offset: int | None = None, opening: bool = False) -> None:
        """Keep timestamps inside a single minute and ports consistent with direction."""
        at = start + m * MINUTE + (draw(0, 54_999) if offset is None else offset)
        packets = max(1, (size + 1399) // 1400, min(size // 64, draw(3, 9)))
        ephemeral = 20_000 + len(rows) % 40_000
        direction = "inbound" if incoming else "outbound"
        ports = (service, ephemeral) if incoming and not opening else (ephemeral, service)
        syn = int(opening or not incoming)
        duration = 0 if packets == 1 else min(draw(50, 4900), MINUTE - 1 - at % MINUTE)
        rows.append(Flow(at, at + duration, peers[peer - 1], app, direction, "TCP", *ports,
                         packets, size, syn, packets - syn))

    def mark(risk: str, first: int) -> None:
        """Annotate intended activity independently of any detection result."""
        group = rows[first:]
        events.append(dict(risk=risk, start_ms=min(r.first_seen_ms for r in group),
                           end_ms=max(r.last_seen_ms for r in group) + 1))

    # Unseen sessions have busy/quiet runs instead of independent uniform minutes.
    busy, change = False, 0
    for m in range(length):
        if m == change:
            busy = not busy
            change += draw(1, 5)
        count = (draw(15, 40) if busy else 0) if unseen else draw(3, 12)
        if length == WEEK:
            count = int(busy or not unseen)
        for _ in range(count):
            add(m, draw(1, 20), draw(300, 50_000), incoming=rng.random() < .55)

    if scenario == "streaming":
        rate = draw(2, 5)
        for m in range(onset, length - 5):
            size = (draw(6, 15) * MIB if m % 3 == 0 else draw(512, 4096)) if unseen else rate * MIB
            add(m, 21, size, incoming=True, app=2)
    elif scenario in ("download", "backup"):
        down = scenario == "download"
        parts = draw(2, 5) if unseen else 1
        total = (draw(50, 200) if down else draw(10, 30)) * MIB
        for i in range(parts):
            add(onset + 3*i, 22, total // parts + int(i < total % parts), incoming=down, app=3)
    elif scenario == "gradual_upload":
        first = len(rows)
        base = draw(1, 4) * MIB
        for day in range(7):
            hours = sorted(rng.sample(range(24), draw(6, 12))) if unseen else range(24)
            for hour in hours:
                size = base * (day + 1 if unseen else 1)
                add(day*1440 + hour*60 + draw(0, 59), 23, size, app=3)
        mark("data_exfiltration", first)
    elif scenario == "beaconing":
        first = len(rows)
        period = draw(15, 45) * 1000
        cycles = 15 * MINUTE // period
        missing = set(rng.sample(range(cycles), draw((cycles + 9)//10, cycles*3//10))) if unseen else set()
        for i in range(cycles):
            if i not in missing:
                elapsed = i * period + (i * draw(10, 100) if unseen else 0)
                minute, offset = divmod(elapsed, MINUTE)
                add(onset + minute, 24, draw(256, 700), app=4, offset=offset)
        mark("c2_beaconing", first)
    elif scenario == "return_to_normal":
        tail = draw(20, 40) if unseen else 15
        for i in range(-3, tail):
            retries = 10 if i < 0 else (tail - i) // 4 if unseen else 0
            for _ in range(retries):
                add(length - tail + i, 26, 600, incoming=True, service=22, opening=True)
    elif scenario in ("scan", "authentication", "multi_stage"):
        # Some onsets have no precursor. The return-to-normal workload also has retries.
        if rng.random() < .5:
            for m in range(onset - draw(2, 6), onset):
                for _ in range(draw(2, 6)):
                    add(m, 25, draw(300, 700), incoming=True, service=443, opening=True)
        if unseen:
            for _ in range(draw(2, 5)):
                add(onset - 3, 26, 600, incoming=True, service=22, opening=True)
        delay = (draw(2, 12) if unseen else 5) if scenario == "multi_stage" else 0
        if scenario in ("scan", "multi_stage"):
            for peak in range(draw(2, min(4, delay or 4)) if unseen else 1):
                first = len(rows)
                for service in rng.sample(range(1024, 8192), draw(12, 42)):
                    add(onset + peak, 25, 60, incoming=True, service=service, opening=True)
                mark("port_scan", first)
        if scenario in ("multi_stage", "authentication"):
            for peak in range(draw(2, 5) if unseen else 1):
                first = len(rows)
                for _ in range(draw(8, 30)):
                    add(onset + delay + peak, 25, draw(200, 1000), incoming=True, service=22, opening=True)
                mark("brute_force", first)
    rows.sort(key=lambda row: row.last_seen_ms)
    return rows, dict(source=SOURCES["synthetic"], scenario=scenario, split=split, seed=seed,
                      start_ms=start, end_ms=start + length * MINUTE,
                      events=sorted(events, key=lambda event: event["start_ms"]))
