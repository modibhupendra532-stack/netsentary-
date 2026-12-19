"""Convert per-run Attack Generator metadata and ground truth into NetSentry labels."""

import argparse
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))

from netsentry.forecast import POLICIES, load_recordings


DEFAULT_SCENARIO_MAP = {
    "port-scan": "port_scan",
    "c2-beacon": "c2_beaconing",
    "dns-tunneling": "dns_tunneling",
    "data-exfiltration": "data_exfiltration",
    "lateral-movement": "lateral_movement",
    "brute-force": "brute_force",
    "dns-check": None,
}


class RecordingConversionError(ValueError):
    """Generator files could not be converted without guessing at labels."""


def _read_object(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise RecordingConversionError(f"Cannot read JSON input {path}: {type(exc).__name__}") from exc
    if not isinstance(value, dict):
        raise RecordingConversionError(f"Expected a JSON object in {path}")
    return value


def _field(value: dict, field_name: str):
    current = value
    for component in field_name.split("."):
        if not isinstance(current, dict) or component not in current:
            raise KeyError(field_name)
        current = current[component]
    return current


def _utc_ms(value, field_name: str) -> int:
    if not isinstance(value, str) or not value.strip():
        raise RecordingConversionError(f"Field {field_name!r} must contain an ISO-8601 UTC timestamp")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise RecordingConversionError(f"Field {field_name!r} is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return int(parsed.astimezone(timezone.utc).timestamp() * 1000)


def _scenario_map(path: Path | None) -> dict[str, str | None]:
    if path is None:
        return dict(DEFAULT_SCENARIO_MAP)
    raw = _read_object(path)
    if any(not isinstance(key, str)
           or (value is not None and (not isinstance(value, str) or value not in POLICIES))
           for key, value in raw.items()):
        raise RecordingConversionError(
            "Scenario map values must be null or a supported NetSentry risk name")
    mapping = dict(DEFAULT_SCENARIO_MAP)
    mapping.update(raw)
    return mapping


def _run_files(directory: Path, label: str) -> dict[str, Path]:
    if not directory.is_dir():
        raise RecordingConversionError(f"{label} directory does not exist: {directory}")
    paths = sorted(directory.glob("*.json"))
    if not paths:
        raise RecordingConversionError(f"No JSON files found in {label} directory: {directory}")
    return {path.stem: path for path in paths}


def convert_recordings(metadata_dir: Path | str, ground_truth_dir: Path | str,
                       host_id: str, *, clock_offset_s: float = 0,
                       default_duration_s: int = 900,
                       session_gap_s: int = 1800,
                       pre_event_s: int = 900,
                       post_event_s: int = 900,
                       one_recording_per_run: bool = False,
                       out: Path | str | None = None,
                       time_field: str = "created_at",
                       scenario_field: str = "scenario",
                       outcome_field: str = "outcome",
                       duration_field: str = "duration_s",
                       success_value: str = "success",
                       scenario_map_path: Path | str | None = None) -> list[dict]:
    """Convert UUID-named JSON pairs; created_at is the event time and duration is pre-event coverage."""
    if not host_id.strip():
        raise RecordingConversionError("host_id must not be empty")
    if not math.isfinite(clock_offset_s):
        raise RecordingConversionError("clock_offset_s must be finite")
    if type(default_duration_s) is not int or default_duration_s <= 0:
        raise RecordingConversionError("default_duration_s must be a positive integer")
    if type(session_gap_s) is not int or session_gap_s < 0:
        raise RecordingConversionError("session_gap_s must be a non-negative integer")
    if type(pre_event_s) is not int or pre_event_s < 0:
        raise RecordingConversionError("pre_event_s must be a non-negative integer")
    if type(post_event_s) is not int or post_event_s < 0:
        raise RecordingConversionError("post_event_s must be a non-negative integer")
    mapping = _scenario_map(Path(scenario_map_path) if scenario_map_path is not None else None)
    metadata_files = _run_files(Path(metadata_dir), "metadata")
    ground_truth_files = _run_files(Path(ground_truth_dir), "ground-truth")
    if metadata_files.keys() != ground_truth_files.keys():
        missing_ground_truth = sorted(metadata_files.keys() - ground_truth_files.keys())
        missing_metadata = sorted(ground_truth_files.keys() - metadata_files.keys())
        raise RecordingConversionError(
            f"Run UUID files must match; missing ground truth={missing_ground_truth}, "
            f"missing metadata={missing_metadata}")

    recordings = []
    for run_id, metadata_path in metadata_files.items():
        metadata = _read_object(metadata_path)
        ground_truth = _read_object(ground_truth_files[run_id])
        try:
            timestamp_raw = _field(metadata, time_field)
            scenario = _field(ground_truth, scenario_field)
            outcome = _field(ground_truth, outcome_field)
        except KeyError as exc:
            print(
                f"Skipping run {run_id}: missing field {exc.args[0]!r}; "
                "configure the matching --time-field, --scenario-field, or --outcome-field.",
                file=sys.stderr,
            )
            continue
        if not isinstance(scenario, str):
            raise RecordingConversionError(
                f"Ground-truth field {scenario_field!r} for run {run_id} must be a string")
        if str(outcome).casefold() != success_value.casefold():
            continue
        if scenario not in mapping:
            raise RecordingConversionError(
                f"Unknown scenario {scenario!r} in run {run_id}; provide --scenario-map")
        event_at = _utc_ms(timestamp_raw, time_field) - round(clock_offset_s * 1000)
        try:
            duration_s = _field(metadata, duration_field)
        except KeyError:
            duration_s = default_duration_s
            print(
                f"Run {run_id} is missing metadata field {duration_field!r}; "
                f"using --default-duration-s {default_duration_s}.",
                file=sys.stderr,
            )
        if (type(duration_s) not in (int, float) or not math.isfinite(duration_s)
                or duration_s <= 0):
            raise RecordingConversionError(
                f"Metadata field {duration_field!r} for run {run_id} must be positive seconds")
        risk = mapping[scenario]
        recordings.append({
            "host_id": host_id,
            "event_at": event_at,
            "duration_ms": round(duration_s * 1000),
            "risk": risk,
        })

    recordings.sort(key=lambda item: (item["host_id"], item["event_at"]))
    if one_recording_per_run:
        recordings = [{
            "host_id": run["host_id"],
            "start_ms": run["event_at"] - run["duration_ms"],
            "end_ms": run["event_at"],
            "observed_risks": sorted(POLICIES) if run["risk"] is None else [run["risk"]],
            "events": ([{"at_ms": run["event_at"], "risk": run["risk"]}]
                       if run["risk"] is not None else []),
        } for run in recordings]
    else:
        sessions = []
        for run in recordings:
            if (not sessions or sessions[-1]["host_id"] != run["host_id"]
                    or run["event_at"] - sessions[-1]["last_event_at"] > session_gap_s * 1000):
                sessions.append({
                    "host_id": run["host_id"],
                    "first_event_at": run["event_at"],
                    "last_event_at": run["event_at"],
                    "risks": set(),
                    "events": [],
                    "all_runs_are_none": True,
                })
            session = sessions[-1]
            session["last_event_at"] = run["event_at"]
            session["all_runs_are_none"] &= run["risk"] is None
            if run["risk"] is not None:
                session["risks"].add(run["risk"])
                session["events"].append({"at_ms": run["event_at"], "risk": run["risk"]})
        recordings = [{
            "host_id": session["host_id"],
            "start_ms": session["first_event_at"] - pre_event_s * 1000,
            "end_ms": session["last_event_at"] + post_event_s * 1000,
            "observed_risks": (sorted(POLICIES) if session["all_runs_are_none"]
                               else sorted(session["risks"])),
            "events": session["events"],
        } for session in sessions]

    recordings.sort(key=lambda item: (item["host_id"], item["start_ms"], item["end_ms"]))
    for previous, current in zip(recordings, recordings[1:]):
        if previous["host_id"] == current["host_id"] and current["start_ms"] <= previous["end_ms"]:
            raise RecordingConversionError(
                f"Recording intervals overlap for host {host_id!r}: "
                f"{previous['start_ms']}..{previous['end_ms']} and "
                f"{current['start_ms']}..{current['end_ms']}")

    if out is not None:
        output_path = Path(out)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(json.dumps({"recordings": recordings}, indent=2),
                               encoding="utf-8")
    return recordings


def window_count_summary(database_path: Path | str, labels_path: Path | str,
                         horizons: list[int]) -> list[dict]:
    """Count positive, negative and abstained feature windows by split, risk and horizon."""
    from training.build_dataset import build_dataset

    recordings = load_recordings(Path(labels_path))
    hosts = sorted({recording.host for recording in recordings})
    rows = []
    for horizon in horizons:
        for host in hosts:
            dataset = build_dataset(database_path, labels_path, horizon_seconds=horizon,
                                    host_id=host)
            for risk, split in dataset.items():
                rows.append({
                    "host": host,
                    "risk": risk,
                    "horizon_s": horizon,
                    "train": dict(split["train_window_counts"]),
                    "test": dict(split["test_window_counts"]),
                })
    return rows


def _print_window_count_summary(rows: list[dict]) -> None:
    print("Window counts by risk and horizon (positive / negative / abstained):")
    for row in rows:
        train = row["train"]
        test = row["test"]
        print(
            f"{row['host']} {row['risk']} {row['horizon_s']}s | "
            f"train {train['positive']}/{train['negative']}/{train['abstained']} | "
            f"test {test['positive']}/{test['negative']}/{test['abstained']}")
        if train["positive"] < 16 or train["positive"] == 0 or train["negative"] == 0:
            print(f"WARNING: {row['risk']} at {row['horizon_s']}s has insufficient "
                  "training positives or a missing training class.")
        if test["positive"] == 0 or test["negative"] == 0:
            print(f"WARNING: {row['risk']} at {row['horizon_s']}s has a missing test class.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata-dir", required=True, type=Path)
    parser.add_argument("--ground-truth-dir", required=True, type=Path)
    parser.add_argument("--host-id", required=True)
    parser.add_argument("--clock-offset-s", type=float, default=0,
                        help="Kali time minus Windows time (default: 0)")
    parser.add_argument("--default-duration-s", type=int, default=900)
    parser.add_argument("--session-gap-s", type=int, default=1800)
    parser.add_argument("--pre-event-s", type=int, default=900)
    parser.add_argument("--post-event-s", type=int, default=900)
    parser.add_argument("--one-recording-per-run", action="store_true",
                        help="use legacy per-run recording intervals instead of grouping sessions")
    parser.add_argument("--db", type=Path,
                        help="telemetry database for per-risk/horizon train/test window counts")
    parser.add_argument("--horizons", default="60,300,600,900",
                        help="comma-separated horizons in seconds for --db window counts")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--time-field", default="created_at")
    parser.add_argument("--scenario-field", default="scenario")
    parser.add_argument("--outcome-field", default="outcome")
    parser.add_argument("--duration-field", default="duration_s")
    parser.add_argument("--success-value", default="success")
    parser.add_argument("--scenario-map", type=Path,
                        help="JSON object mapping generator scenario names to risk names or null")
    args = parser.parse_args()
    try:
        horizons = [int(value.strip()) for value in args.horizons.split(",")]
        if not horizons or any(value <= 0 for value in horizons):
            raise ValueError
    except ValueError:
        parser.error("--horizons must be comma-separated positive seconds")
    if args.db is not None and args.post_event_s < max(horizons):
        parser.error("--post-event-s must be at least the largest --horizons value")
    try:
        recordings = convert_recordings(
            args.metadata_dir, args.ground_truth_dir, args.host_id,
            clock_offset_s=args.clock_offset_s,
            default_duration_s=args.default_duration_s,
            session_gap_s=args.session_gap_s,
            pre_event_s=args.pre_event_s,
            post_event_s=args.post_event_s,
            one_recording_per_run=args.one_recording_per_run,
            out=args.out,
            time_field=args.time_field,
            scenario_field=args.scenario_field,
            outcome_field=args.outcome_field,
            duration_field=args.duration_field,
            success_value=args.success_value,
            scenario_map_path=args.scenario_map,
        )
    except RecordingConversionError as exc:
        parser.error(str(exc))
    print(f"Converted sessions: {len(recordings)}")
    if args.db is not None:
        try:
            if len(recordings) < 2:
                print("WARNING: At least 2 sessions are required for chronological evaluation; "
                      "window split counts are unavailable.")
            else:
                _print_window_count_summary(window_count_summary(args.db, args.out, horizons))
        except ValueError:
            parser.error("--horizons must be comma-separated positive seconds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
