"""Copy a telemetry DB and run the complete offline forecast evaluation pipeline."""

import argparse
import csv
import json
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from statistics import median, pstdev

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from netsentry.correlate import correlate_events
from netsentry.detect import run_detection
from netsentry.features import build_feature_vectors
from netsentry.forecast import POLICIES, chronological_recording_split, load_recordings
from netsentry.settings import load_settings
from netsentry import tuning
from training.make_recordings import (DEFAULT_SCENARIO_MAP, RecordingConversionError,
                                      _field, _read_object, convert_recordings)
from training.run_evaluation import (DEFAULT_HORIZONS, TABLE_FIELDS, evaluate_horizons,
                                     markdown_table, parse_horizons)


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


def _schedule_check(recordings) -> str:
    """Report within-session event-gap variability without exposing event timestamps."""
    lines = [
        "| Host | Session | Events | Gap min (s) | Gap median (s) | "
        "Gap max (s) | Gap CV (std/mean) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    nearly_periodic = False
    for index, recording in enumerate(recordings, start=1):
        event_times = sorted(
            at for risk_events in recording.times.values() for at in risk_events)
        gaps_s = [(right - left) / 1000 for left, right in zip(event_times, event_times[1:])]
        if gaps_s:
            mean_gap = sum(gaps_s) / len(gaps_s)
            cv = pstdev(gaps_s) / mean_gap if mean_gap else None
            cv_text = f"{cv:.3f}" if cv is not None else "-"
            lines.append(
                f"| {recording.host} | {index} | {len(event_times)} | "
                f"{min(gaps_s):.3f} | {median(gaps_s):.3f} | {max(gaps_s):.3f} | "
                f"{cv_text} |")
            if cv is not None and cv < 0.2:
                nearly_periodic = True
        else:
            lines.append(f"| {recording.host} | {index} | 0 | - | - | - | - |")
    if nearly_periodic:
        lines.extend((
            "",
            "WARNING: events are nearly periodic; forecast results can reflect "
            "the schedule, not a pre-attack signal",
        ))
    return "\n".join(lines)


def _negative_windows_check(rows: list[dict], recordings) -> str:
    """Show negative labels by risk/horizon and flag zero-negative evaluations."""
    lines = [
        "| Host | Risk | Horizon (s) | Train negatives | Test negatives | Total | Note |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for row in rows:
        if row["rule_state"] != "without":
            continue
        train_negative = row["train_negative"]
        test_negative = row["test_negative"]
        if train_negative is None or test_negative is None:
            lines.append(
                f"| {row['host']} | {row['risk']} | {row['horizon_s']} | - | - | - | "
                f"{row['reason']} |")
            continue
        total = train_negative + test_negative
        note = ""
        if total == 0:
            risk_events = sorted(
                at for recording in recordings
                for at in recording.times.get(row["risk"], ()))
            event_gaps = [(right - left) / 1000
                          for left, right in zip(risk_events, risk_events[1:])]
            if event_gaps and row["horizon_s"] > median(event_gaps):
                note = ("Not evaluable: zero negative windows because the horizon exceeds "
                        "the median event spacing.")
            else:
                note = ("Not evaluable: zero negative windows; labeled telemetry coverage "
                        "contains no negatives.")
        lines.append(
            f"| {row['host']} | {row['risk']} | {row['horizon_s']} | "
            f"{train_negative} | {test_negative} | {total} | {note} |")
    if len(lines) == 2:
        lines.append("| - | - | - | - | - | - | No evaluation rows |")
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


def _unavailable_rows(host_id: str, horizons: list[int], session_count: int) -> list[dict]:
    reason = f"requires at least 2 sessions; found {session_count}"
    return [{
        "host": host_id, "risk": risk, "horizon_s": horizon, "rule_state": mode,
        "train_pos": None, "test_pos": None, "train_negative": None,
        "train_abstained": None, "test_negative": None, "test_abstained": None,
        "precision": None, "recall": None, "f1": None, "f1_always_negative": None,
        "f1_training_rate": None, "f1_always_positive": None,
        "f1_time_since_last_event": None, "f1_elapsed_at_least": None,
        "f1_persistence": None,
        "brier_model": None, "brier_always_negative": None,
        "brier_training_rate": None, "brier_persistence": None,
        "threshold": None, "n_events": None, "n_early": None, "n_late": None,
        "n_missed": None, "median_lead_time_early_s": None,
        "false_warnings_per_hour": None, "n_continuous_warned": None,
        "n_continuous_missed": None, "median_continuous_lead_time_s": None,
        "false_warning_minutes_per_hour": None,
        "verdict": "insufficient data", "warning": reason, "status": "insufficient data",
        "support": 0, "reason": reason,
    } for horizon in horizons for mode in ("without", "with") for risk in POLICIES]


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
                 config_path: Path | None = None,
                 session_gap_s: int = 1800,
                 pre_event_s: int = 900,
                 post_event_s: int = 900,
                 one_recording_per_run: bool = False,
                 cooldown_s: int = 120) -> Path:
    """Run conversion and chronological model evaluation against an isolated DB copy."""
    out_dir.mkdir(parents=True, exist_ok=True)
    copied_db = out_dir / "telemetry-copy.db"
    labels_path = out_dir / "recordings.json"
    selected_horizons = horizons or [int(value) for value in DEFAULT_HORIZONS.split(",")]
    if type(post_event_s) is not int or post_event_s < max(selected_horizons):
        raise ValueError("--post-event-s must be at least the largest --horizons value")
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
        session_gap_s=session_gap_s,
        pre_event_s=pre_event_s,
        post_event_s=post_event_s,
        one_recording_per_run=one_recording_per_run,
        out=labels_path,
        time_field=time_field,
        scenario_field=scenario_field,
        outcome_field=outcome_field,
        duration_field=duration_field,
        success_value=success_value,
        scenario_map_path=scenario_map_path,
    )
    sessions = load_recordings(labels_path)
    if len(sessions) >= 2:
        rows = evaluate_horizons(copied_db, labels_path, out_dir,
                                 selected_horizons, with_rule_state=True,
                                 recall_target=recall_target, cooldown_s=cooldown_s)
        session_warning = None
    else:
        rows = _unavailable_rows(host_id, selected_horizons, len(sessions))
        (out_dir / "results.json").write_text(
            json.dumps(rows, indent=2, sort_keys=True), encoding="utf-8")
        with (out_dir / "evaluation.csv").open("w", newline="", encoding="utf-8") as csv_file:
            writer = csv.DictWriter(csv_file, fieldnames=TABLE_FIELDS, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
        (out_dir / "evaluation.md").write_text(markdown_table(rows) + "\n", encoding="utf-8")
        session_warning = (
            f"At least 2 sessions are required for chronological evaluation; "
            f"the converter produced {len(sessions)}. Window counts are unavailable "
            "because no train/test split can be made.")
    scenario_table = _run_scenario_counts(
        metadata_dir, ground_truth_dir, scenario_field, outcome_field,
        success_value, scenario_map_path)
    split_table = (
        f"Detected sessions: {len(sessions)}; minimum required: 2.\n\n"
        + _format_split_times(labels_path) if len(sessions) >= 2 else session_warning
    )
    evaluation_table = (out_dir / "evaluation.md").read_text(encoding="utf-8")
    schedule_table = _schedule_check(sessions)
    count_rows = [row for row in rows if row["rule_state"] == "without"]
    count_table = (
        "| Host | Risk | Horizon (s) | Train + | Train - | Train abstained | "
        "Test + | Test - | Test abstained |\n|---|---|---:|---:|---:|---:|---:|---:|---:|\n"
        + "\n".join(
            f"| {row['host']} | {row['risk']} | {row['horizon_s']} | "
            f"{row['train_pos'] if row['train_pos'] is not None else '-'} | "
            f"{row['train_negative'] if row['train_negative'] is not None else '-'} | "
            f"{row['train_abstained'] if row['train_abstained'] is not None else '-'} | "
            f"{row['test_pos'] if row['test_pos'] is not None else '-'} | "
            f"{row['test_negative'] if row['test_negative'] is not None else '-'} | "
            f"{row['test_abstained'] if row['test_abstained'] is not None else '-'} |"
            for row in count_rows
        )
    )
    warning_lines = [
        f"- {row['risk']} at {row['horizon_s']}s ({row['rule_state']}): {row['warning']}"
        for row in rows if row.get("warning")
    ]
    report = "\n\n".join((
        "# NetSentry Forecast Evaluation Report",
        "## Runs per scenario\n\n" + scenario_table,
        "## Chronological train/test split\n\n" + split_table,
        "## Schedule check\n\n"
        "Inter-event gaps are calculated within each converted session.\n\n"
        + schedule_table,
        "## Negative windows by horizon\n\n"
        + _negative_windows_check(rows, sessions),
        "## Window counts by risk and horizon\n\n"
        "Counts are positive / negative / abstained windows on the chronological split.\n\n"
        + count_table,
        "## Data warnings\n\n" + ("\n".join(warning_lines) if warning_lines
                                    else "No positive-count or class-balance warning."),
        "## Risks with insufficient data\n\n" + _insufficient_report(rows),
        "## Evaluation tables\n\n" + evaluation_table,
        "## Lead-time and baselines\n\n"
        "The evaluation table reports F1 against always-negative, training-positive-rate, "
        "always-positive, train-fitted time-since-last-event, and causal persistence baselines. "
        "The one-sided elapsed-at-least baseline uses a threshold fitted on training recordings "
        "only. "
        "Brier scores are reported for the model, always-negative, training-rate and persistence "
        "baselines; lower is better. "
        "Lead-time fields use a threshold "
        "selected on the training split only; median_lead_time_early_s includes only warnings "
        "inside the bounded early window. The existing n_events, n_early, n_late, n_missed, "
        "median_lead_time_early_s and false_warnings_per_hour fields are onset-based (legacy). "
        "The n_continuous_warned, n_continuous_missed and median_continuous_lead_time_s fields "
        "measure warning runs active immediately before each event; lead times are bounded by "
        "the horizon. false_warning_minutes_per_hour reports false warning duration. "
        "Warnings after the cooldown are false alarms.",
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
    parser.add_argument("--session-gap-s", type=int, default=1800)
    parser.add_argument("--pre-event-s", type=int, default=900)
    parser.add_argument("--post-event-s", type=int, default=900)
    parser.add_argument("--one-recording-per-run", action="store_true")
    parser.add_argument("--cooldown-s", type=int, default=120,
                        help="rule-alert cooldown used for lead-time attribution")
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
            session_gap_s=args.session_gap_s, pre_event_s=args.pre_event_s,
            post_event_s=args.post_event_s,
            one_recording_per_run=args.one_recording_per_run,
            cooldown_s=args.cooldown_s,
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
