"""Finite, offline pipeline measurements in temporary databases. No network transmission."""

from collections import deque
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from netsentry import detect
from netsentry.database import connect
from scripts import bench_live

from .research_metrics import distribution


def detection() -> dict:
    """Measure first causal rule match and wall-clock analysis cost on the existing fixture."""
    with TemporaryDirectory(prefix="netsentry-research-") as directory:
        path = Path(directory)/"replay.db"
        bench_live.build_database(path)
        start = perf_counter()
        bench_live.correlate_events(path, 5, since_ms=bench_live.SINCE_MS)
        bench_live.build_feature_vectors(path, correlation_seconds=5, since_ms=bench_live.SINCE_MS)
        inserted = bench_live.run_live_detection(path, bench_live.SINCE_MS)
        wall = (perf_counter()-start)*1000
        with connect(path, read_only=True) as db:
            events = detect._events(db)
        # Escalation may replace the first persisted alert. Replay prefixes for the first crossing.
        history, probes = deque(), detect._ProbeWindow()
        packets = 0
        for e in events:
            history.append(e)
            probes.advance(e)
            packets += e.packets
            if any(h.alert.detector == "port_scan" for h in detect._rules(e, history, probes)):
                if not inserted:
                    raise ValueError("Rule crossing missing from persisted replay")
                return dict(matched=True, events=len(events), batch_ms=wall, packets_at_match=packets,
                            first_match_ms=e.end-bench_live.START_MS)
        return dict(matched=False, events=len(events), batch_ms=wall, packets_at_match=None, first_match_ms=None)


def queue(rates: tuple = (1000, 5000, 10000), seconds: int = 5, repeats: int = 2) -> dict:
    """Require complete accounting, no loss and drain within 5% of the offered interval."""
    if not rates or min(rates) < 1 or seconds < 1 or repeats < 1:
        raise ValueError("Invalid queue trial parameters")
    points = []
    for rate in rates:
        trials = [bench_live.benchmark_queue(rate*seconds, rate) for _ in range(repeats)]
        passed = all(t["stored_packets"] == rate*seconds and t["elapsed_seconds"] <= seconds*1.05
                     and t["queue_drops"] == t["malformed_packets"] == 0 for t in trials)
        points.append(dict(offered_pps=rate, passed=passed, packets=rate*seconds*repeats,
                           capacity=trials[0]["capacity"], peak=max(t["peak_sampled"] for t in trials),
                           dropped=sum(t["queue_drops"] for t in trials),
                           malformed=sum(t["malformed_packets"] for t in trials),
                           stored=sum(t["stored_packets"] for t in trials),
                           stored_pps=distribution([t["stored_per_second"] for t in trials]),
                           drain_seconds=distribution([t["drain_seconds"] for t in trials])))
    return dict(seconds=seconds, repeats=repeats, trials=points,
                highest_passed_pps=max((p["offered_pps"] for p in points if p["passed"]), default=None))
