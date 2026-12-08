"""Reproduce a live pass over a synthetic 1,000-port SYN scan."""

import argparse
import cProfile
import pstats
import tempfile
from pathlib import Path
from time import perf_counter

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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", action="store_true", help="print cProfile top-25 tables per stage")
    benchmark(parser.parse_args().profile)
