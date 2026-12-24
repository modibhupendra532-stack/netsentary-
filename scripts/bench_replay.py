"""Benchmark correlation through risk on a disposable SQLite backup. No traffic is sent."""

import argparse
import hashlib
import json
import logging
import sqlite3
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from netsentry import tuning
from netsentry.correlate import correlate_events
from netsentry.database import connect, initialize_database, storage_usage
from netsentry.detect import run_detection
from netsentry.features import build_feature_vectors
from netsentry.risk import run_risk_scoring
from netsentry.settings import load_settings
from scripts.run_forecast_pipeline import _copy_database

LOG = logging.getLogger(__name__)


def _digest(db: sqlite3.Connection, query: str) -> str:
    """Hash ordered results. Exclude nondeterministic recording times and session UUIDs."""
    digest = hashlib.sha256()
    for row in db.execute(query):
        digest.update(json.dumps(tuple(row), separators=(",", ":")).encode() + b"\n")
    return digest.hexdigest()


def _check(path: Path) -> dict:
    """Verify the disposable copy and return aggregate results without disclosing telemetry."""
    with connect(path) as db:
        if db.execute("PRAGMA quick_check").fetchone()[0] != "ok" or db.execute(
                "PRAGMA foreign_key_check").fetchone() is not None:
            raise RuntimeError("SQLite integrity or foreign key check failed")
        stale = db.execute("""SELECT COUNT(*) FROM feature_vectors f JOIN correlated_events c
            ON c.id=f.correlated_event_id JOIN network_events n ON n.id=c.network_event_id
            WHERE f.window_end_ms<>n.last_seen_ms OR c.observed_at_ms<>n.last_seen_ms""").fetchone()[0]
        if stale:
            raise RuntimeError(f"Rebuilt snapshot still contains {stale} stale vectors")
        return {
            "stale": stale,
            "correlation_sha256": _digest(db, "SELECT * FROM correlated_events ORDER BY id"),
            "features_sha256": _digest(db, "SELECT * FROM feature_vectors ORDER BY id"),
            "alerts_sha256": _digest(db, """SELECT id,feature_vector_id,primary_forecast_id,title,
                explanation,severity,risk_score,evidence_json FROM alerts ORDER BY id"""),
        }


def benchmark(source: Path, config: Path | None = None) -> dict:
    """Run the configured detection engines on a copy and measure the complete processing pass."""
    settings = load_settings(config)
    before = dict(tuning.current)
    process = psutil.Process()
    stages = {}

    def stage(name: str, call: Callable) -> None:
        started, cpu = time.perf_counter(), time.process_time()
        result = call()
        elapsed, used = time.perf_counter() - started, time.process_time() - cpu
        memory = process.memory_info()
        stages[name] = {
            "seconds": elapsed, "cpu_seconds": used, "rss_bytes": memory.rss,
            "process_peak_bytes": getattr(memory, "peak_wset", None),
            "counts": asdict(result) if result is not None else {},
        }
        LOG.info("%s completed in %.3f s", name, elapsed)

    with tempfile.TemporaryDirectory(prefix="netsentry-replay-") as directory:
        path = Path(directory) / "replay.db"
        _copy_database(source, path)
        try:
            tuning.configure(settings.detection.thresholds)
            seconds = settings.correlation.window_seconds
            initial_bytes = path.stat().st_size
            stage("migration", lambda: initialize_database(path))
            with connect(path) as observer:
                rows = observer.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]
                stage("correlation", lambda: correlate_events(path, seconds))
                stage("features", lambda: build_feature_vectors(path, correlation_seconds=seconds))
                stage("detection", lambda: run_detection(path, rules=settings.detection.rules_enabled,
                                                         anomaly=settings.detection.anomaly_model_enabled))
                stage("risk", lambda: run_risk_scoring(path, settings.risk.weights))
                sizes = storage_usage(path)
                busy, frames, copied = observer.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
            elapsed = sum(stages[name]["seconds"] for name in ("correlation", "features", "detection", "risk"))
            return {"stages": stages, "flows": rows, "flows_per_second": rows / elapsed,
                    "initial_database_bytes": initial_bytes, "before_checkpoint": sizes,
                    "checkpoint": {"busy": busy, "frames": frames, "copied": copied},
                    "final_database_bytes": path.stat().st_size, "verification": _check(path)}
        finally:
            tuning.configure(before)


def main() -> int:
    """Print aggregate benchmark results to stdout."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True, help="input SQLite database, opened read-only")
    parser.add_argument("--config", type=Path)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        print(json.dumps(benchmark(args.db, args.config), indent=2))
    except (OSError, sqlite3.Error, RuntimeError, ValueError) as exc:
        LOG.error("Benchmark failed (%s): %s", type(exc).__name__, exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
