"""Copy a telemetry DB and run the complete offline forecast evaluation pipeline."""

import argparse
import json
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from netsentry.correlate import correlate_events
from netsentry.detect import run_detection
from netsentry.features import build_feature_vectors
from netsentry.forecast import chronological_recording_split, load_recordings
from netsentry.settings import load_settings
from netsentry import tuning
from training.make_recordings import (DEFAULT_SCENARIO_MAP, RecordingConversionError,
                                      _field, _read_object, convert_recordings)
from training.run_evaluation import DEFAULT_HORIZONS, evaluate_horizons, parse_horizons


def _copy_database(source_path: Path, destination_path: Path) -> None:
    """Use SQLite backup from a read-only source connection to create a consistent copy."""
    if not source_path.is_file():
        raise FileNotFoundError(f"Database file not found: {source_path}")
    destination_path.parent.mkdir(parents=True, exist_ok=True)
    source = sqlite3.connect(f"file:{source_path.resolve().as_posix()}?mode=ro", uri=True)
    destination = sqlite3.connect(destination_path)
    try:
        source.backup(destination)
    finally:
        destination.close()
        source.close()


def _run_scenario_counts(metadata_dir: Path, ground_truth_dir: Path,
                         scenario_field: str, outcome_field: str,
                         success_value: str, scenario_map_path: Path | None) -> str:
    """Summarize paired run outcomes by scenario without copying run metadata to the report."""
    mapping = dict(DEFAULT_SCENARIO_MAP)
    if scenario_map_path is not None:
        mapping.update(_read_object(scenario_map_path))
    counts: Counter[tuple[str, bool]] = Counter()
    for metadata_path in sorted(metadata_dir.glob("*.json")):
        truth_path = ground_truth_dir / metadata_path.name
        if not truth_path.is_file():
            continue
        truth = _read_object(truth_path)
        try:
            scenario = _field(truth, scenario_field)
            outcome = _field(truth, outcome_field)
        except KeyError:
            continue
        if isinstance(scenario, str):
            counts[(scenario, str(outcome).casefold() == success_value.casefold())] += 1
    lines = ["| Scenario | Mapped risk | Successful runs | Ignored unsuccessful runs |",
             "|---|---|---:|---:|"]
    for scenario in sorted({name for name, _ in counts}):
        lines.append(
            f"| {scenario} | {mapping.get(scenario, 'unmapped')} | "
            f"{counts[(scenario, True)]} | {counts[(scenario, False)]} |")
    if len(lines) == 2:
        lines.append("| No paired run metadata | - | 0 | 0 |")
    return "\n".join(lines)


def _format_split_times(labels_path: Path) -> str:
    recordings = load_recordings(labels_path)
    lines = ["| Host | Training cutoff (UTC) | Test start (UTC) | Training recordings | Test recordings |",
             "|---|---|---|---:|---:|"]
    for host in sorted({recording.host for recording in recordings}):
        host_recordings = [recording for recording in recordings if recording.host == host]
        train, test, cutoff, test_start = chronological_recording_split(host_recordings)
        cutoff_text = datetime.fromtimestamp(cutoff / 1000, timezone.utc).isoformat()
        test_text = datetime.fromtimestamp(test_start / 1000, timezone.utc).isoformat()
        lines.append(f"| {host} | {cutoff_text} | {test_text} | {len(train)} | {len(test)} |")
    return "\n".join(lines)


def _insufficient_report(rows: list[dict]) -> str:
    missing = [row for row in rows if row["status"] != "evaluated"]
    if not missing:
        return "No risk/horizon/ablation row had insufficient data."
    lines = ["| Host | Risk | Horizon (s) | Rule state | Why |",
             "|---|---|---:|---|---|"]
    for row in missing:
        lines.append(f"| {row['host']} | {row['risk']} | {row['horizon_s']} | "
                     f"{row['rule_state']} | {row['reason']} |")
    return "\n".join(lines)


def run_pipeline(database_path: Path, metadata_dir: Path, ground_truth_dir: Path,
                 host_id: str, out_dir: Path, *, clock_offset_s: float = 0,
                 horizons: list[int] | None = None,
                 default_duration_s: int = 900,
                 time_field: str = "created_at",
                 scenario_field: str = "scenario",
                 outcome_field: str = "outcome",
                 duration_field: str = "duration_s",
                 success_value: str = "success",
                 scenario_map_path: Path | None = None,
                 recall_target: float | None = None,
                 config_path: Path | None = None) -> Path:
    """Run conversion and chronological model evaluation against an isolated DB copy."""
    out_dir.mkdir(parents=True, exist_ok=True)
    copied_db = out_dir / "telemetry-copy.db"
    labels_path = out_dir / "recordings.json"
    _copy_database(database_path, copied_db)
    settings = load_settings(config_path)
    tuning.configure(settings.detection.thresholds)
    correlation_seconds = settings.correlation.window_seconds
    correlate_events(copied_db, correlation_seconds)
    build_feature_vectors(copied_db, correlation_seconds=correlation_seconds)
    run_detection(copied_db, rules=settings.detection.rules_enabled,
                  anomaly=settings.detection.anomaly_model_enabled)
    convert_recordings(
        metadata_dir, ground_truth_dir, host_id,
        clock_offset_s=clock_offset_s,
        default_duration_s=default_duration_s,
        out=labels_path,
        time_field=time_field,
        scenario_field=scenario_field,
        outcome_field=outcome_field,
        duration_field=duration_field,
        success_value=success_value,
        scenario_map_path=scenario_map_path,
    )
    selected_horizons = horizons or [int(value) for value in DEFAULT_HORIZONS.split(",")]
    rows = evaluate_horizons(copied_db, labels_path, out_dir,
                             selected_horizons, with_rule_state=True,
                             recall_target=recall_target)
    scenario_table = _run_scenario_counts(
        metadata_dir, ground_truth_dir, scenario_field, outcome_field,
        success_value, scenario_map_path)
    split_table = _format_split_times(labels_path)
    evaluation_table = (out_dir / "evaluation.md").read_text(encoding="utf-8")
    report = "\n\n".join((
        "# NetSentry Forecast Evaluation Report",
        "## Runs per scenario\n\n" + scenario_table,
        "## Chronological train/test split\n\n" + split_table,
        "## Risks with insufficient data\n\n" + _insufficient_report(rows),
        "## Evaluation tables\n\n" + evaluation_table,
        "## Lead-time and baselines\n\n"
        "The evaluation table reports F1 against always-negative, training-positive-rate, "
        "always-positive, and causal persistence baselines. Lead-time fields use a threshold "
        "selected on the training split only; positive lead time means the warning preceded "
        "the rule alert or event-time fallback.",
        "## Limitations\n\n"
        "Lab-only measurements; small N may make estimates unstable; this run evaluates a "
        "single host; attacks are limited to what the supplied generator produces. Synthetic "
        "data is test-only and does not support real-world accuracy claims.",
    )) + "\n"
    report_path = out_dir / "REPORT.md"
    report_path.write_text(report, encoding="utf-8")
    print(f"Report: {report_path}")
    print(f"Database copy: {copied_db}")
    return report_path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--metadata-dir", required=True, type=Path)
    parser.add_argument("--ground-truth-dir", required=True, type=Path)
    parser.add_argument("--host-id", required=True)
    parser.add_argument("--clock-offset-s", type=float, default=0)
    parser.add_argument("--default-duration-s", type=int, default=900)
    parser.add_argument("--time-field", default="created_at")
    parser.add_argument("--scenario-field", default="scenario")
    parser.add_argument("--outcome-field", default="outcome")
    parser.add_argument("--duration-field", default="duration_s")
    parser.add_argument("--success-value", default="success")
    parser.add_argument("--scenario-map", type=Path)
    parser.add_argument("--config", type=Path,
                        help="NetSentry configuration for correlation window and detection thresholds")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--horizons", type=parse_horizons, default=parse_horizons(DEFAULT_HORIZONS))
    parser.add_argument("--recall-target", type=float,
                        help="choose the highest-precision training threshold meeting this recall (0-1)")
    args = parser.parse_args()
    try:
        run_pipeline(
            args.db, args.metadata_dir, args.ground_truth_dir, args.host_id,
            args.out, clock_offset_s=args.clock_offset_s,
            horizons=args.horizons, default_duration_s=args.default_duration_s,
            time_field=args.time_field, scenario_field=args.scenario_field,
            outcome_field=args.outcome_field, duration_field=args.duration_field,
            success_value=args.success_value, scenario_map_path=args.scenario_map,
            recall_target=args.recall_target, config_path=args.config,
        )
    except (OSError, sqlite3.Error, RecordingConversionError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
