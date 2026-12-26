"""Approximate, offline evaluation of NetSentry rules on CIC-IDS2017 flow metadata."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import math
import sqlite3
import sys
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Iterator

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from netsentry import tuning
from netsentry.correlate import CorrelationStats, correlate_events
from netsentry.database import connect, initialize_database
from netsentry.detect import DetectionStats, run_detection
from netsentry.features import FeatureStats, build_feature_vectors
from netsentry.settings import SettingsError, load_settings


LOG = logging.getLogger("netsentry.cicids_evaluation")
INPUT_CSV = Path(r"C:\datasets\analysis_out\flows_normalized.csv")
DEFAULT_WORK_DB = Path(r"C:\datasets\eval\cicids_eval_strict.db")
REPORT_DIR = Path(r"C:\datasets\eval")
MONITORED_IP = "192.168.10.50"
HOST_ID = "cic-victim"
INTERFACE = "cic"
BENIGN_GROUPS = {"", "benign", "normal", "normal_traffic"}
STAGE_TABLE = "eval_input_rows"
LABEL_TABLE = "eval_labels"

NORMALIZED_COLUMNS = {
    "ts_epoch_ms", "src_ip", "src_port", "dst_ip", "dst_port", "protocol",
    "packets", "bytes", "syn_count", "flow_duration_us", "label_group",
    "source_file", "source_line", "bad_duration",
}

_INSERT_FLOW = """
INSERT INTO network_events (
    host_id, interface, first_seen_ms, last_seen_ms, src_ip, src_port, dst_ip, dst_port,
    protocol, packet_count, byte_count, direction, tcp_flags, syn_count
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT DO UPDATE SET
    first_seen_ms=MIN(first_seen_ms, excluded.first_seen_ms),
    last_seen_ms=MAX(last_seen_ms, excluded.last_seen_ms),
    packet_count=packet_count+excluded.packet_count,
    byte_count=byte_count+excluded.byte_count,
    tcp_flags=COALESCE(tcp_flags, 0) | COALESCE(excluded.tcp_flags, 0),
    syn_count=COALESCE(syn_count, 0) + COALESCE(excluded.syn_count, 0)
"""


class EvaluationError(RuntimeError):
    """The offline evaluation input or output could not be processed safely."""


@dataclass(frozen=True)
class NormalizedFlow:
    """One validated, host-filtered row from the normalized flow CSV."""

    timestamp_ms: int
    src_ip: str
    src_port: int | None
    dst_ip: str
    dst_port: int | None
    protocol: str
    packets: int
    byte_count: int
    syn_count: int
    duration_us: int
    label_group: str


@dataclass(frozen=True)
class RunStats:
    """Counts for normalized input handling."""

    rows_read: int
    rows_used: int
    rows_skipped_bad_duration: int
    rows_skipped_other_hosts: int


@dataclass(frozen=True)
class Burst:
    """One run of attack minutes whose consecutive gaps are no more than five minutes."""

    start_minute: int
    end_minute: int


def _integer(value: str | None, field: str, *, optional: bool = False) -> int | None:
    """Parse an integral CSV value without silently accepting NaN or fractional values."""
    if value is None or not value.strip():
        if optional:
            return None
        raise EvaluationError(f"Missing integer value in {field}.")
    try:
        numeric = float(value)
    except ValueError:
        raise EvaluationError(f"Invalid integer value in {field}.") from None
    if not math.isfinite(numeric) or not numeric.is_integer():
        raise EvaluationError(f"Invalid integer value in {field}.")
    return int(numeric)


def _parse_flow(row: dict[str, str]) -> NormalizedFlow:
    """Validate the normalized row fields consumed by this evaluation."""
    src_ip, dst_ip = row["src_ip"].strip(), row["dst_ip"].strip()
    if not src_ip or not dst_ip:
        raise EvaluationError("A monitored flow has a missing endpoint IP.")

    src_port = _integer(row["src_port"], "src_port", optional=True)
    dst_port = _integer(row["dst_port"], "dst_port", optional=True)
    for field, port in (("src_port", src_port), ("dst_port", dst_port)):
        if port is not None and not 0 <= port <= 65535:
            raise EvaluationError(f"Invalid port value in {field}.")

    protocol_value = row["protocol"].strip().upper()
    protocol = {"6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPV6"}.get(
        protocol_value, protocol_value
    )
    if not protocol:
        raise EvaluationError("A monitored flow has a missing protocol.")

    return NormalizedFlow(
        timestamp_ms=_integer(row["ts_epoch_ms"], "ts_epoch_ms"),
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=protocol,
        packets=_nonnegative(_integer(row["packets"], "packets"), "packets"),
        byte_count=_nonnegative(_integer(row["bytes"], "bytes"), "bytes"),
        syn_count=_nonnegative(_integer(row["syn_count"], "syn_count"), "syn_count"),
        duration_us=_integer(row["flow_duration_us"], "flow_duration_us"),
        label_group=row["label_group"].strip().casefold(),
    )


def _nonnegative(value: int | None, field: str) -> int:
    if value is None or value < 0:
        raise EvaluationError(f"Invalid negative value in {field}.")
    return value


def _create_evaluation_tables(db: sqlite3.Connection) -> None:
    """Create temporary evaluation metadata tables inside the isolated work database."""
    db.execute(f"""
        CREATE TABLE {STAGE_TABLE} (
            ts_epoch_ms INTEGER NOT NULL,
            src_ip TEXT NOT NULL,
            src_port INTEGER,
            dst_ip TEXT NOT NULL,
            dst_port INTEGER,
            protocol TEXT NOT NULL,
            packets INTEGER NOT NULL,
            byte_count INTEGER NOT NULL,
            syn_count INTEGER NOT NULL,
            flow_duration_us INTEGER NOT NULL,
            label_group TEXT NOT NULL,
            source_file TEXT NOT NULL,
            source_line INTEGER NOT NULL
        )
    """)
    db.execute(f"CREATE INDEX ix_{STAGE_TABLE}_source ON {STAGE_TABLE}(source_file, source_line)")
    db.execute(f"""
        CREATE TABLE {LABEL_TABLE} (
            minute_epoch INTEGER NOT NULL,
            label_group TEXT NOT NULL
        )
    """)
    db.execute(f"CREATE INDEX ix_{LABEL_TABLE}_minute ON {LABEL_TABLE}(minute_epoch)")
    db.execute("""CREATE TABLE eval_run (
        id INTEGER PRIMARY KEY CHECK(id=1), mode TEXT NOT NULL, stage TEXT NOT NULL,
        rows_read INTEGER, buckets INTEGER, vectors INTEGER, active_alerts INTEGER,
        report_sha256 TEXT, thresholds_json TEXT NOT NULL)""")


def _stage_input(input_csv: Path, db: sqlite3.Connection, max_rows: int | None) -> RunStats:
    """Read the normalized CSV once, keeping only valid flows involving the monitored host."""
    total = used = bad_duration = other_hosts = 0
    try:
        with input_csv.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.DictReader(handle)
            if reader.fieldnames is None:
                raise EvaluationError("The normalized CSV has no header.")
            missing = NORMALIZED_COLUMNS - set(reader.fieldnames)
            if missing:
                raise EvaluationError("Normalized CSV is missing required columns: "
                                      + ", ".join(sorted(missing)))
            for row in reader:
                if max_rows is not None and total >= max_rows:
                    break
                total += 1
                bad = _integer(row["bad_duration"], "bad_duration")
                if bad == 1:
                    bad_duration += 1
                    continue
                if row["src_ip"].strip() != MONITORED_IP and row["dst_ip"].strip() != MONITORED_IP:
                    other_hosts += 1
                    continue

                flow = _parse_flow(row)
                source_file = row["source_file"].strip()
                source_line = _integer(row["source_line"], "source_line")
                if not source_file or source_line is None or source_line < 2:
                    raise EvaluationError("A monitored flow has invalid source_file/source_line metadata.")
                db.execute(f"""
                    INSERT INTO {STAGE_TABLE} (
                        ts_epoch_ms, src_ip, src_port, dst_ip, dst_port, protocol, packets,
                        byte_count, syn_count, flow_duration_us, label_group, source_file, source_line
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    flow.timestamp_ms, flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port,
                    flow.protocol, flow.packets, flow.byte_count, flow.syn_count, flow.duration_us,
                    flow.label_group, source_file, source_line,
                ))
                used += 1
    except (OSError, UnicodeError, csv.Error) as exc:
        raise EvaluationError(f"Could not read normalized CSV: {exc}") from exc
    if total == 0:
        raise EvaluationError("The normalized CSV contains no data rows.")
    return RunStats(total, used, bad_duration, other_hosts)


def _resolve_source_file(source_file: str, input_csv: Path) -> Path:
    """Resolve the read-only CIC source CSV named by the normalized input."""
    candidate = Path(source_file).expanduser()
    if candidate.is_absolute():
        candidates = [candidate]
    else:
        dataset_root = input_csv.resolve().parent.parent
        candidates = [
            input_csv.resolve().parent / candidate,
            dataset_root / candidate,
            dataset_root / "cicids2017" / "TrafficLabelling" / candidate,
        ]
    for path in candidates:
        resolved = path.resolve()
        if resolved.is_file() and resolved.suffix.casefold() == ".csv":
            return resolved
    raise EvaluationError(f"Cannot locate original source CSV {source_file!r}.")


def _ack_counts(source_csv: Path, source_lines: Iterable[int]) -> Iterator[int]:
    """Yield ACK flag counts at original CSV physical line numbers (header is line 1)."""
    try:
        with source_csv.open("r", encoding="utf-8-sig", newline="") as handle:
            reader = csv.reader(handle)
            header = next(reader, None)
            if header is None:
                raise EvaluationError(f"Original source CSV is empty: {source_csv}")
            names = [name.strip() for name in header]
            try:
                ack_index = names.index("ACK Flag Count")
            except ValueError:
                raise EvaluationError(f"Original source CSV has no 'ACK Flag Count': {source_csv}") from None

            for source_line in source_lines:
                if source_line < reader.line_num + 1:
                    raise EvaluationError(f"Source line {source_line} is out of order in {source_csv.name}.")
                source_row = None
                while reader.line_num < source_line:
                    source_row = next(reader, None)
                    if source_row is None:
                        raise EvaluationError(f"Source line {source_line} is missing from {source_csv.name}.")
                if source_row is None or ack_index >= len(source_row):
                    raise EvaluationError(f"Source line {source_line} has no ACK flag value in {source_csv.name}.")
                ack_count = _integer(source_row[ack_index], "ACK Flag Count")
                if ack_count is None or ack_count < 0:
                    raise EvaluationError(f"Invalid ACK Flag Count at {source_csv.name}:{source_line}.")
                yield ack_count
    except (OSError, UnicodeError, csv.Error) as exc:
        raise EvaluationError(f"Could not read original source CSV {source_csv}: {exc}") from exc


def _tcp_flags(
    protocol: str,
    syn_count: int,
    packets: int,
    byte_count: int,
    ack_count: int,
    flag_mode: str = "strict",
) -> int:
    """Map available counts to flags without consulting labels."""
    if flag_mode not in {"strict", "inferred"}:
        raise ValueError("flag_mode must be strict or inferred")
    syn = syn_count > 0
    if flag_mode == "inferred" and protocol == "TCP" and packets <= 4 and byte_count <= 512:
        syn = True
    return (2 if syn else 0) | (16 if ack_count > 0 else 0)


def _insert_flow(
    db: sqlite3.Connection,
    flow: NormalizedFlow,
    ack_count: int,
    *,
    flag_mode: str = "strict",
) -> None:
    """Map one normalized flow into NetSentry's network-event schema and retain its label minute."""
    direction = "inbound" if flow.dst_ip == MONITORED_IP else "outbound"
    first_seen_ms = flow.timestamp_ms
    last_seen_ms = first_seen_ms + max(0, flow.duration_us // 1000)
    flags = _tcp_flags(
        flow.protocol, flow.syn_count, flow.packets, flow.byte_count, ack_count, flag_mode
    )
    db.execute(_INSERT_FLOW, (
        HOST_ID, INTERFACE, first_seen_ms, last_seen_ms, flow.src_ip, flow.src_port,
        flow.dst_ip, flow.dst_port, flow.protocol, flow.packets, flow.byte_count,
        direction, flags, flow.syn_count,
    ))
    db.execute(
        f"INSERT INTO {LABEL_TABLE}(minute_epoch, label_group) VALUES (?, ?)",
        (flow.timestamp_ms // 60_000, flow.label_group),
    )


def _ingest_source_files(
    input_csv: Path,
    db: sqlite3.Connection,
    progress: Callable[[str], None] = print,
    *,
    flag_mode: str = "strict",
) -> int:
    """Process each source CSV in order, reading ACK counts without modifying source files."""
    sources = db.execute(
        f"SELECT source_file, COUNT(*) AS flow_count FROM {STAGE_TABLE} "
        "GROUP BY source_file ORDER BY source_file"
    ).fetchall()
    inserted_rows = 0
    for index, source in enumerate(sources, start=1):
        source_csv = _resolve_source_file(source["source_file"], input_csv)
        progress(f"Source file {index}/{len(sources)}: {source_csv.name} ({source['flow_count']} flows)")
        with db:
            ack_iter = _ack_counts(
                source_csv,
                (row["source_line"] for row in db.execute(
                    f"SELECT source_line FROM {STAGE_TABLE} WHERE source_file=? ORDER BY source_line",
                    (source["source_file"],),
                )),
            )
            source_rows = db.execute(
                f"SELECT * FROM {STAGE_TABLE} WHERE source_file=? ORDER BY source_line",
                (source["source_file"],),
            )
            for row in source_rows:
                try:
                    ack_count = next(ack_iter)
                except StopIteration:
                    raise EvaluationError(
                        f"Source line mapping ended early for {source_csv.name}."
                    ) from None
                flow = NormalizedFlow(
                    timestamp_ms=row["ts_epoch_ms"], src_ip=row["src_ip"], src_port=row["src_port"],
                    dst_ip=row["dst_ip"], dst_port=row["dst_port"], protocol=row["protocol"],
                    packets=row["packets"], byte_count=row["byte_count"], syn_count=row["syn_count"],
                    duration_us=row["flow_duration_us"], label_group=row["label_group"],
                )
                _insert_flow(db, flow, ack_count, flag_mode=flag_mode)
                inserted_rows += 1
            try:
                next(ack_iter)
            except StopIteration:
                pass
            else:
                raise EvaluationError(f"Unexpected extra source lines in {source_csv.name}.")
    db.execute(f"DROP TABLE {STAGE_TABLE}")
    return inserted_rows


def run_rules_pipeline(
    database_path: Path,
    *,
    correlation_seconds: int = 5,
    thresholds: dict | None = None,
    progress: Callable[[str], None] | None = None,
) -> tuple[CorrelationStats, FeatureStats, DetectionStats]:
    """Correlate, build feature vectors, and replay NetSentry rules with anomaly detection disabled."""
    previous = tuning.current.copy()
    try:
        tuning.configure(thresholds)
        correlation_stats = correlate_events(database_path, correlation_seconds)
        if progress:
            progress("features")
        feature_stats = build_feature_vectors(database_path, correlation_seconds=correlation_seconds)
        if progress:
            progress("detection")
        detection_stats = run_detection(database_path, rules=True, anomaly=False)
        return correlation_stats, feature_stats, detection_stats
    finally:
        tuning.configure(previous)


def _attack_group(label_group: str) -> bool:
    return label_group.casefold() not in BENIGN_GROUPS


def _make_bursts(minutes: Iterable[int]) -> list[Burst]:
    ordered = sorted(set(minutes))
    if not ordered:
        return []
    bursts: list[Burst] = []
    start = previous = ordered[0]
    for minute in ordered[1:]:
        if minute - previous > 5:
            bursts.append(Burst(start, previous))
            start = minute
        previous = minute
    bursts.append(Burst(start, previous))
    return bursts


def _load_evaluation_data(database_path: Path) -> tuple[dict[str, set[int]], set[int], set[int], list[dict]]:
    """Read label minutes and active detector alerts from the isolated evaluation database."""
    labels: dict[str, set[int]] = defaultdict(set)
    observed_minutes: set[int] = set()
    with connect(database_path, read_only=True) as db:
        for row in db.execute(f"SELECT minute_epoch, label_group FROM {LABEL_TABLE}"):
            observed_minutes.add(row["minute_epoch"])
            labels[row["label_group"]].add(row["minute_epoch"])
        alerts = []
        for row in db.execute("""
            SELECT f.window_end_ms AS event_time_ms, a.evidence_json
            FROM alerts a JOIN feature_vectors f ON f.id=a.feature_vector_id
            ORDER BY f.window_end_ms, a.id
        """):
            evidence = json.loads(row["evidence_json"])
            if not isinstance(evidence, list) or not evidence or not isinstance(evidence[0], dict):
                continue
            header = evidence[0]
            if header.get("state") != "active" or not header.get("detector"):
                continue
            alerts.append({
                "minute": row["event_time_ms"] // 60_000,
                "detector": header["detector"],
                "event_time_ms": row["event_time_ms"],
            })
    attack_minutes = {
        minute
        for group, minutes in labels.items()
        if _attack_group(group)
        for minute in minutes
    }
    return dict(labels), observed_minutes, attack_minutes, alerts


def _alert_near_attack(minute: int, attack_minutes: set[int]) -> bool:
    return any(candidate in attack_minutes for candidate in (minute - 1, minute, minute + 1))


def _evaluate(
    labels: dict[str, set[int]],
    observed_minutes: set[int],
    attack_minutes: set[int],
    alerts: list[dict],
) -> tuple[list[dict], list[dict], int]:
    """Calculate per-group bursts, target detector recall, latency, and benign false alarms."""
    groups = {
        group: _make_bursts(minutes)
        for group, minutes in labels.items()
        if _attack_group(group)
    }
    burst_rows: list[dict] = []
    for group, bursts in sorted(groups.items()):
        detector_alerts = [alert for alert in alerts if alert["detector"] == group]
        for number, burst in enumerate(bursts, start=1):
            eligible = [
                alert for alert in detector_alerts
                if burst.start_minute - 1 <= alert["minute"] <= burst.end_minute + 1
            ]
            first = min(eligible, key=lambda alert: alert["minute"]) if eligible else None
            other_detectors = sorted({
                alert["detector"]
                for alert in alerts
                if alert["detector"] != group
                and burst.start_minute - 1 <= alert["minute"] <= burst.end_minute + 1
            })
            burst_rows.append({
                "label_group": group,
                "burst_index": number,
                "start_minute": burst.start_minute,
                "end_minute": burst.end_minute,
                "burst_type": (
                    "single-minute burst"
                    if burst.start_minute == burst.end_minute
                    else "multi-minute burst"
                ),
                "detected": first is not None,
                "minutes_to_first_alert": first["minute"] - burst.start_minute if first else None,
                "other_detectors": ", ".join(other_detectors),
            })

    benign_minutes = observed_minutes - attack_minutes
    benign_hours = len(benign_minutes) / 60
    detector_rows: list[dict] = []
    detector_names = {"port_scan", "brute_force"}
    detector_names.update(alert["detector"] for alert in alerts)
    for detector in sorted(detector_names):
        target_bursts = [row for row in burst_rows if row["label_group"] == detector]
        multi_minute_bursts = [
            row for row in target_bursts if row["burst_type"] != "single-minute burst"
        ]
        false_alarms = sum(
            alert["detector"] == detector and not _alert_near_attack(alert["minute"], attack_minutes)
            for alert in alerts
        )
        detected = sum(row["detected"] for row in target_bursts)
        detected_multi_minute = sum(row["detected"] for row in multi_minute_bursts)
        detector_alerts = [alert for alert in alerts if alert["detector"] == detector]
        inside_bursts = sum(
            any(
                burst.start_minute <= alert["minute"] <= burst.end_minute
                for bursts in groups.values()
                for burst in bursts
            )
            for alert in detector_alerts
        )
        detector_rows.append({
            "detector": detector,
            "bursts": len(target_bursts),
            "detected_bursts": detected,
            "detection_rate_pct": 100 * detected / len(target_bursts) if target_bursts else None,
            "multi_minute_bursts": len(multi_minute_bursts),
            "detected_multi_minute_bursts": detected_multi_minute,
            "detection_rate_excluding_single_minute_pct": (
                100 * detected_multi_minute / len(multi_minute_bursts)
                if multi_minute_bursts else None
            ),
            "total_alerts": len(detector_alerts),
            "alerts_inside_attack_bursts": inside_bursts,
            "alerts_outside_attack_bursts": len(detector_alerts) - inside_bursts,
            "false_alarms": false_alarms,
            "benign_minutes": len(benign_minutes),
            "false_alarms_per_benign_hour": false_alarms / benign_hours if benign_hours else None,
        })
    return burst_rows, detector_rows, len(benign_minutes)


def _new_report_paths(report_dir: Path, flag_mode: str) -> tuple[Path, Path]:
    """Reject a partial or complete report pair before evaluating a new database."""
    markdown = report_dir / f"report_{flag_mode}.md"
    csv_file = report_dir / f"report_{flag_mode}.csv"
    for path in (markdown, csv_file):
        if path.exists() or path.is_symlink():
            raise EvaluationError(f"Report already exists. Preserve it before rerunning: {path}")
    return markdown, csv_file


def _write_reports(
    report_dir: Path,
    database_path: Path,
    run_stats: RunStats,
    burst_rows: list[dict],
    detector_rows: list[dict],
    benign_minutes: int,
    labels: dict[str, set[int]],
    flag_mode: str,
    input_csv: Path | None = None,
) -> tuple[Path, Path]:
    """Write a Markdown summary and a row-oriented CSV report."""
    report_dir.mkdir(parents=True, exist_ok=True)
    markdown_path, csv_path = _new_report_paths(report_dir, flag_mode)
    network_events = 0
    with connect(database_path, read_only=True) as db:
        network_events = db.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]

    group_bursts = {
        group: _make_bursts(minutes)
        for group, minutes in labels.items()
        if _attack_group(group)
    }
    skipped = run_stats.rows_skipped_bad_duration + run_stats.rows_skipped_other_hosts
    lines = [
        f"# CIC-IDS2017 NetSentry rules evaluation (approximate; flag mode: {flag_mode})",
        "",
        "This is an offline, label-based external check of NetSentry's own rule detectors. "
        "It does not use the documented UNB attack time windows.",
        "",
        "## Input and conversion",
        "",
        f"- Normalized CSV (read-only): `{input_csv or INPUT_CSV}`",
        f"- Work database: `{database_path}`",
        f"- Rows read: {run_stats.rows_read}",
        f"- Rows used for the monitored host: {run_stats.rows_used}",
        f"- Rows skipped for `bad_duration = 1`: {run_stats.rows_skipped_bad_duration}",
        f"- Rows skipped for other hosts: {run_stats.rows_skipped_other_hosts}",
        f"- Total skipped rows: {skipped}",
        f"- NetSentry network-event rows after its per-minute flow aggregation: {network_events}",
        "- `protocol` values 6, 17, 1, and 58 map to TCP, UDP, ICMP, and ICMPV6.",
        "- Direction refers to the initiating tuple. Forward and backward counters remain combined.",
        "- SYN bit 2 is set when normalized `syn_count > 0`; ACK bit 16 is set when the original "
        "source row's `ACK Flag Count > 0`. This count-to-bit mapping is approximate.",
    ]
    if flag_mode == "inferred":
        lines.append(
            "- In inferred mode, SYN was inferred from flow size because CIC-IDS2017 PortScan "
            "flows carry no SYN flags, so the result is approximate."
        )
    lines.extend([
        "- Event end time is `ts_epoch_ms + max(0, flow_duration_us // 1000)`.",
        "",
        "## Attack bursts by label group",
        "",
        "| Label group | Attack minutes | Bursts |",
        "|---|---:|---:|",
    ])
    for group in sorted(group_bursts):
        lines.append(f"| {group} | {len(labels[group])} | {len(group_bursts[group])} |")
    lines.extend([
        "",
        "A burst joins consecutive labelled attack minutes when the gap is at most five minutes. "
        "Alerts within one minute before or after a burst count as detections.",
        "",
        "## Detector results",
        "",
        "| Detector | Alerts total | Inside attack bursts | Outside attack bursts | Bursts | Detected | "
        "Detection rate | Multi-minute bursts | Detected multi-minute | Rate excluding single-minute | "
        "False alarms | Benign hours | False alarms/hour |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for result in detector_rows:
        rate = "n/a" if result["detection_rate_pct"] is None else f'{result["detection_rate_pct"]:.1f}%'
        multi_rate = (
            "n/a" if result["detection_rate_excluding_single_minute_pct"] is None
            else f'{result["detection_rate_excluding_single_minute_pct"]:.1f}%'
        )
        fa_rate = ("n/a" if result["false_alarms_per_benign_hour"] is None
                   else f'{result["false_alarms_per_benign_hour"]:.3f}')
        lines.append(
            f'| {result["detector"]} | {result["total_alerts"]} | '
            f'{result["alerts_inside_attack_bursts"]} | {result["alerts_outside_attack_bursts"]} | '
            f'{result["bursts"]} | {result["detected_bursts"]} | {rate} | '
            f'{result["multi_minute_bursts"]} | {result["detected_multi_minute_bursts"]} | '
            f'{multi_rate} | {result["false_alarms"]} | '
            f'{result["benign_minutes"] / 60:.2f} | {fa_rate} |'
        )
    lines.extend([
        "",
        "False alarms count detector alerts with no attack-labelled flow in the alert minute or either "
        "adjacent minute. Benign hours use distinct observed one-minute bins with no attack-labelled "
        "flow; unobserved gaps are not counted as benign time.",
        "",
        "## Per-burst alert details",
        "",
        "| Label group | Burst | Burst type | Start minute (epoch) | End minute (epoch) | "
        "Detected | Minutes to first alert | Other detectors |",
        "|---|---:|---|---:|---:|---:|---:|---|",
    ])
    for burst in burst_rows:
        latency = "n/a" if burst["minutes_to_first_alert"] is None else str(burst["minutes_to_first_alert"])
        lines.append(
            f'| {burst["label_group"]} | {burst["burst_index"]} | {burst["burst_type"]} | '
            f'{burst["start_minute"]} | {burst["end_minute"]} | {burst["detected"]} | '
            f'{latency} | {burst["other_detectors"] or "none"} |'
        )
    lines.extend([
        "",
        "## Limitations",
        "",
        "- CIC-IDS2017 labels may be noisy or incomplete.",
        "- Evaluation is at one-minute resolution, with a one-minute alert tolerance.",
        "- NAT hides the real attacker IP in some labelled flows.",
        "- TCP flags are approximated from SYN and ACK counts, not packet-level flags.",
        "- Only one monitored host (`192.168.10.50`) is evaluated.",
        "",
    ])
    with markdown_path.open("x", encoding="utf-8") as handle:
        handle.write("\n".join(lines))

    columns = [
        "record_type", "rows_read", "rows_used", "rows_skipped_bad_duration",
        "rows_skipped_other_hosts", "label_group", "detector", "bursts", "detected_bursts",
        "detection_rate_pct", "multi_minute_bursts", "detected_multi_minute_bursts",
        "detection_rate_excluding_single_minute_pct", "total_alerts",
        "alerts_inside_attack_bursts", "alerts_outside_attack_bursts",
        "burst_type", "false_alarms", "benign_minutes",
        "false_alarms_per_benign_hour", "burst_index", "start_minute_epoch",
        "end_minute_epoch", "minutes_to_first_alert", "other_detectors",
    ]
    with csv_path.open("x", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerow({
            "record_type": "input_counts",
            "rows_read": run_stats.rows_read,
            "rows_used": run_stats.rows_used,
            "rows_skipped_bad_duration": run_stats.rows_skipped_bad_duration,
            "rows_skipped_other_hosts": run_stats.rows_skipped_other_hosts,
        })
        for group, bursts in sorted(group_bursts.items()):
            writer.writerow({
                "record_type": "group_bursts",
                "label_group": group,
                "bursts": len(bursts),
                "benign_minutes": benign_minutes,
            })
        for result in detector_rows:
            writer.writerow({"record_type": "detector_summary", **result})
        for burst in burst_rows:
            writer.writerow({
                "record_type": "burst_detail",
                "label_group": burst["label_group"],
                "detector": burst["label_group"],
                "burst_index": burst["burst_index"],
                "burst_type": burst["burst_type"],
                "start_minute_epoch": burst["start_minute"],
                "end_minute_epoch": burst["end_minute"],
                "detected_bursts": int(burst["detected"]),
                "minutes_to_first_alert": burst["minutes_to_first_alert"],
                "other_detectors": burst["other_detectors"],
            })
    return markdown_path, csv_path


def _validate_work_database(work_db: Path, production_db: Path) -> Path:
    """Refuse an existing, in-repository, or production database path before creating anything."""
    resolved = work_db.expanduser().resolve()
    repo = REPO_ROOT.resolve()
    if resolved == repo or repo in resolved.parents:
        raise EvaluationError("The work database path must be outside the repository.")
    if resolved == production_db.expanduser().resolve():
        raise EvaluationError("The work database path cannot equal the configured production database.")
    if any(Path(str(resolved) + suffix).exists() for suffix in ("", "-wal", "-shm", "-journal")):
        raise EvaluationError(f"The work database must be new; it already exists: {resolved}")
    return resolved


def _run(max_rows: int | None, work_db: Path, flag_mode: str,
         report_dir: Path | None = None, input_csv: Path | None = None) -> tuple[Path, Path]:
    """Run once in a new work database with an independently selectable report directory."""
    report_dir = report_dir or REPORT_DIR
    input_csv = input_csv or INPUT_CSV
    settings = load_settings()
    database_path = _validate_work_database(work_db, settings.database.path)
    if not input_csv.is_file():
        raise EvaluationError(f"Normalized input CSV does not exist: {input_csv}")

    _new_report_paths(report_dir, flag_mode)
    initialize_database(database_path)
    with connect(database_path) as db:
        _create_evaluation_tables(db)
        db.execute("INSERT INTO eval_run(id,mode,stage,thresholds_json) VALUES(1,?,'ingestion',?)",
                   (flag_mode, json.dumps(tuning.merged(settings.detection.thresholds), sort_keys=True)))
        db.commit()
        print(f"Reading normalized input (max rows: {max_rows or 'all'})...")
        run_stats = _stage_input(input_csv, db, max_rows)
        print(
            f"Rows read: {run_stats.rows_read}; used: {run_stats.rows_used}; "
            f"bad duration skipped: {run_stats.rows_skipped_bad_duration}; "
            f"other hosts skipped: {run_stats.rows_skipped_other_hosts}"
        )
        processed = _ingest_source_files(input_csv, db, flag_mode=flag_mode)
        if processed != run_stats.rows_used:
            raise EvaluationError("Some staged input rows were not consumed during source processing.")

        buckets = db.execute("SELECT COUNT(*) FROM network_events").fetchone()[0]
        db.execute("UPDATE eval_run SET rows_read=?, buckets=?", (run_stats.rows_read, buckets))

    def progress(stage: str) -> None:
        """An interrupted run must never look like a completed zero-alert result."""
        with connect(database_path) as db:
            db.execute("UPDATE eval_run SET stage=?", (stage,))
        print(f"Starting {stage} on {buckets} buckets", flush=True)

    progress("correlation")
    correlation, features, detection = run_rules_pipeline(
        database_path,
        correlation_seconds=settings.correlation.window_seconds,
        thresholds=settings.detection.thresholds,
        progress=progress,
    )
    print(
        f"Correlation inserted: {correlation.inserted}; feature vectors inserted: {features.inserted}; "
        f"rules-only alerts active: {detection.active}"
    )
    progress("reporting")
    labels, observed_minutes, attack_minutes, alerts = _load_evaluation_data(database_path)
    if (correlation.inserted != buckets or features.inserted != buckets or detection.vectors != buckets
            or detection.active != len(alerts)):
        raise EvaluationError("Incomplete replay or inconsistent persisted alert count.")
    bursts, detector_rows, benign_minutes = _evaluate(
        labels, observed_minutes, attack_minutes, alerts
    )
    markdown_path, csv_path = _write_reports(
        report_dir, database_path, run_stats, bursts, detector_rows,
        benign_minutes, labels, flag_mode, input_csv,
    )
    with connect(database_path) as db:
        db.execute("""UPDATE eval_run SET stage='complete', vectors=?, active_alerts=?, report_sha256=?""",
                   (detection.vectors, len(alerts), hashlib.sha256(csv_path.read_bytes()).hexdigest()))
    print(f"Markdown report: {markdown_path}")
    print(f"CSV report: {csv_path}")
    return markdown_path, csv_path


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. The work DB is created once and is never reused or overwritten."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--flag-mode", choices=("strict", "inferred"), default="strict",
                        help="SYN flag mapping mode (default: strict)")
    parser.add_argument("--work-db", type=Path, default=None,
                        help="new SQLite work database outside the repository")
    parser.add_argument("--report-dir", type=Path, help="directory for new mode-specific reports")
    parser.add_argument("--input", type=Path, help="normalized CSV with original source references")
    parser.add_argument("--max-rows", type=int, default=None,
                        help="optional maximum normalized CSV rows to read (smoke tests)")
    args = parser.parse_args(argv)
    if args.max_rows is not None and args.max_rows <= 0:
        parser.error("--max-rows must be a positive integer.")
    default_work_db = (
        DEFAULT_WORK_DB
        if args.flag_mode == "strict"
        else REPORT_DIR / "cicids_eval_inferred.db"
    )
    work_db = args.work_db or default_work_db

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        _run(args.max_rows, work_db, args.flag_mode, args.report_dir, args.input)
    except (EvaluationError, SettingsError, OSError, sqlite3.Error, RuntimeError, ValueError) as exc:
        LOG.error("Evaluation stopped: %s", exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
