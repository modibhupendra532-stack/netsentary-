"""Reproduce a live pass over a synthetic 1,000-port SYN scan."""

import argparse
import cProfile
import pstats
import tempfile
from dataclasses import asdict
from pathlib import Path
from threading import Event, Thread
from time import perf_counter, sleep

import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from netsentry.correlate import correlate_events
from netsentry.database import connect, initialize_database
from netsentry.detect import run_live_detection
from netsentry.features import build_feature_vectors
from netsentry.storage import Observation, store_observations


START_MS = 1_800_000_000_000
SINCE_MS = START_MS - 15_000


def build_database(path: Path) -> None:
    """Create one minute of SYN scan traffic plus deterministic background flows."""
    initialize_database(path)
    scan = [
        Observation(START_MS + index * 50, "10.0.0.9", 40_000, "10.0.0.5",
                    10_000 + index, "TCP", 60, "inbound", 2)
        for index in range(1_000)
    ]
    background = [
        Observation(START_MS + index * 400, f"10.0.1.{index % 20 + 1}", 45_000 + index,
                    "10.0.0.5", 443 + index % 4, "TCP", 300 + index % 1_000,
                    "inbound" if index % 2 else "outbound", 16)
        for index in range(100)
    ]
    with connect(path) as db:
        store_observations(db, "bench-host", "eth0", scan + background)


def run_stage(name, stage, profile: bool) -> float:
    """Time one pipeline stage and optionally print its cumulative profile."""
    profiler = cProfile.Profile() if profile else None
    started = perf_counter()
    if profiler is not None:
        profiler.enable()
    stage()
    if profiler is not None:
        profiler.disable()
    elapsed = perf_counter() - started
    print(f"{name:10s} {elapsed:8.3f} s")
    if profiler is not None:
        print(f"\n{name} profile (top 25 by cumulative time):")
        pstats.Stats(profiler).strip_dirs().sort_stats("cumulative").print_stats(25)
    return elapsed


def benchmark(profile: bool = False) -> None:
    """Run correlate, live features and live detection against a temporary database."""
    with tempfile.TemporaryDirectory(prefix="netsentry-live-bench-") as directory:
        path = Path(directory) / "bench.db"
        build_database(path)
        run_stage("correlate", lambda: correlate_events(path, 5, since_ms=SINCE_MS), profile)
        run_stage("features", lambda: build_feature_vectors(
            path, correlation_seconds=5, since_ms=SINCE_MS), profile)
        run_stage("detect", lambda: run_live_detection(path, SINCE_MS), profile)


def benchmark_queue(count: int, rate: int, capacity: int | None = None) -> dict:
    """Exercise the configured live FIFO or an explicit hard limit, without sending traffic."""
    from scapy.layers.inet import IP, UDP
    from netsentry.capture import CaptureStats, _Inbox, _write_flows
    from netsentry.settings import load_settings

    if capacity is None:
        capacity = load_settings().capture.queue_limit
    if count <= 0 or rate < 0 or capacity <= 0:
        raise ValueError("Count and capacity must be positive, and rate cannot be negative")
    with tempfile.TemporaryDirectory(prefix="netsentry-queue-") as directory:
        path = Path(directory) / "queue.db"
        initialize_database(path)
        stats = CaptureStats()
        inbox = _Inbox(capacity, {"192.0.2.1"}, stats)
        done, failed = Event(), Event()
        writer = Thread(target=_write_flows, args=(inbox, path, "bench", "offline", done, failed))
        packet = IP(bytes(IP(src="192.0.2.1", dst="192.0.2.2") / UDP(sport=40000, dport=123)))
        writer.start()
        start, high_water = perf_counter(), 0
        try:
            for i in range(count):
                if rate:
                    delay = start + i / rate - perf_counter()
                    if delay > 0:
                        sleep(delay)
                packet.time = (START_MS + i) / 1000
                packet[UDP].sport = 40000 + i % 1000
                inbox.receive(packet)
                high_water = max(high_water, inbox.queue.qsize())
            feed_seconds = perf_counter() - start
        finally:
            done.set()
            writer.join()
        elapsed = perf_counter() - start
        with connect(path, read_only=True) as db:
            stored, size = db.execute("""SELECT COALESCE(SUM(packet_count),0), COALESCE(SUM(byte_count),0)
                                        FROM network_events""").fetchone()
            tracked = db.execute("""SELECT COALESCE(SUM(forward_packets+reverse_packets),0)
                                    FROM connection_sessions""").fetchone()[0]
            totals = db.execute("SELECT SUM(packet_count),SUM(byte_count) FROM traffic_totals").fetchone()
        if (failed.is_set() or stored != stats.stored_packets
                or tracked != stored or size != stored * len(packet.original)
                or (totals[0] or 0, totals[1] or 0) != (stored, size)
                or stored + stats.queue_drops + stats.malformed_packets != count):
            raise RuntimeError("Queue counters do not match persisted packets")
        return {**asdict(stats), "capacity": capacity, "peak_sampled": high_water,
                "tracked_packets": tracked, "feed_seconds": feed_seconds, "drain_seconds": elapsed - feed_seconds,
                "elapsed_seconds": elapsed, "stored_per_second": stored / elapsed}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", action="store_true", help="print cProfile top-25 tables per stage")
    parser.add_argument("--queue", type=int, help="benchmark this many offline callback packets")
    parser.add_argument("--rate", type=int, default=1000, help="packets per second, 0 for an unpaced burst")
    parser.add_argument("--capacity", type=int, help="override the configured total queue limit for comparison")
    args = parser.parse_args()
    if args.queue is None:
        benchmark(args.profile)
    else:
        print(benchmark_queue(args.queue, args.rate, args.capacity))
