"""Measure analysis-stage timing and process resource use on an isolated DB copy."""

import argparse
import math
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

import psutil
from netsentry.correlate import correlate_events
from netsentry.detect import run_detection
from netsentry.features import build_feature_vectors
from netsentry.forecast import run_forecasting
from scripts.run_forecast_pipeline import _copy_database

METRICS = (
    "detect_ms", "features_ms", "forecast_ms", "cpu_percent_before",
    "cpu_percent_after", "rss_mb_before", "rss_mb_after",
)


def _summary(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"mean": None, "p95": None, "max": None}
    ordered = sorted(values)
    p95_index = max(0, math.ceil(.95 * len(ordered)) - 1)
    return {
        "mean": statistics.fmean(ordered),
        "p95": ordered[p95_index],
        "max": ordered[-1],
    }


def _markdown(results: dict) -> str:
    lines = ["# NetSentry Live Analysis Measurement",
             "Measurements use a consistent SQLite copy; no database rows are emitted.", "",
             "| Metric | Mean | P95 | Max |", "|---|---:|---:|---:|"]
    for key in METRICS:
        summary = results[key]
        cells = ["-" if summary[name] is None else f"{summary[name]:.3f}"
                 for name in ("mean", "p95", "max")]
        lines.append(f"| {key} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"


def measure_live(database_path: Path, out_dir: Path, *, passes: int = 3,
                 sequence_length: int = 20, correlation_seconds: int = 5,
                 window_seconds: int = 60) -> Path:
    """Measure feature, detection and forecast stages without writing the source DB."""
    if type(passes) is not int or passes < 1:
        raise ValueError("passes must be a positive integer")
    out_dir.mkdir(parents=True, exist_ok=True)
    copied_db = out_dir / "measurement-copy.db"
    _copy_database(database_path, copied_db)
    correlate_events(copied_db, correlation_seconds)
    model_dir = out_dir / "models"
    process = psutil.Process()
    samples = {key: [] for key in METRICS}

    for _ in range(passes):
        cpu_before = process.cpu_percent(interval=0.05)
        rss_before = process.memory_info().rss / (1024 * 1024)
        started = time.perf_counter()
        feature_started = time.perf_counter()
        build_feature_vectors(copied_db, window_seconds=window_seconds,
                              correlation_seconds=correlation_seconds)
        samples["features_ms"].append((time.perf_counter() - feature_started) * 1000)
        detect_started = time.perf_counter()
        run_detection(copied_db)
        samples["detect_ms"].append((time.perf_counter() - detect_started) * 1000)
        forecast_started = time.perf_counter()
        run_forecasting(copied_db, sequence_length=sequence_length, live=True,
                        model_dir=model_dir, retrain_minutes=60)
        samples["forecast_ms"].append((time.perf_counter() - forecast_started) * 1000)
        elapsed = max(time.perf_counter() - started, 1e-9)
        cpu_after = process.cpu_percent(interval=0.05)
        rss_after = process.memory_info().rss / (1024 * 1024)
        samples["cpu_percent_before"].append(cpu_before)
        samples["cpu_percent_after"].append(cpu_after)
        samples["rss_mb_before"].append(rss_before)
        samples["rss_mb_after"].append(rss_after)
        if elapsed <= 0:
            raise RuntimeError("Invalid measurement interval")

    results = {key: _summary(values) for key, values in samples.items()}
    report_path = out_dir / "measurements.md"
    report_path.write_text(_markdown(results), encoding="utf-8")
    print(f"Measurement report: {report_path}")
    print(f"Database copy: {copied_db}")
    return report_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--passes", type=int, default=3)
    parser.add_argument("--sequence-length", type=int, default=20)
    parser.add_argument("--correlation-seconds", type=int, default=5)
    parser.add_argument("--window-seconds", type=int, default=60)
    args = parser.parse_args()
    if args.passes < 1:
        parser.error("--passes must be a positive integer")
    measure_live(args.db, args.out, passes=args.passes,
                 sequence_length=args.sequence_length,
                 correlation_seconds=args.correlation_seconds,
                 window_seconds=args.window_seconds)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
