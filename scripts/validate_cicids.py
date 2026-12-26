"""Independently audit the three CIC-IDS2017 exports and two completed rule replays."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import logging
import sqlite3
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation
from functools import lru_cache
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from netsentry.database import connect

LOG = logging.getLogger("netsentry.cicids_audit")
HOST = "192.168.10.50"
FILES = {
    "Tuesday-WorkingHours.pcap_ISCX.csv": (4, 8, 17),
    "Friday-WorkingHours-Morning.pcap_ISCX.csv": (7, 8, 12),
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv": (7, 13, 15),
}
GROUPS = {"BENIGN": "benign", "FTP-Patator": "brute_force", "SSH-Patator": "brute_force",
          "PortScan": "port_scan", "Bot": "c2_beaconing"}
# Inclusive wall-clock minutes from https://www.unb.ca/cic/datasets/ids-2017.html
# Adjacent scheduled intervals are joined. They are never used as detector inputs.
SCHEDULE = {"FTP-Patator": (4, [(560, 620)]), "SSH-Patator": (4, [(840, 900)]),
            "PortScan": (7, [(835, 864), (873, 873), (875, 875), (891, 929)]),
            "Bot": (7, [(602, 662)])}
RAW = ("Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol",
       "Timestamp", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
       "Total Length of Fwd Packets", "Total Length of Bwd Packets", "SYN Flag Count",
       "ACK Flag Count", "FIN Flag Count", "RST Flag Count", "Label")
COLUMNS = ("ts_epoch_ms", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "direction",
           "packets", "bytes", "syn_count", "flow_duration_us", "label_original", "label_group",
           "source_file", "source_line", "bad_duration")


class AuditError(ValueError):
    """The supplied sources or saved evaluation disagree."""


def count(value: str) -> int:
    """Support scientific notation in the original length columns without rounding."""
    try:
        return int(value)
    except ValueError:
        try:
            number = Decimal(value)
        except InvalidOperation:
            raise AuditError("Invalid source counter") from None
        if not number.is_finite() or number != number.to_integral_value() or abs(number) > 2**63 - 1:
            raise AuditError("Invalid source counter")
        return int(number)


def digest(path: Path) -> str:
    """Fingerprint files without embedding any source records."""
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            value.update(chunk)
    return value.hexdigest()


@lru_cache(maxsize=4096)
def session_time(name: str, stamp: str) -> tuple[int, int, int]:
    """Convert the dataset clock using session and date, independent of the OS timezone."""
    day, start, stop = FILES[name]
    dt = datetime.strptime(stamp, "%d/%m/%Y %H:%M")
    if 1 <= dt.hour <= 5:
        dt += timedelta(hours=12)
    if (dt.year, dt.month, dt.day) != (2017, 7, day) or not start <= dt.hour <= stop:
        raise AuditError(f"Unexpected session time in {name}")
    delta = dt - datetime(1970, 1, 1)
    return (delta.days * 86400 + delta.seconds) * 1000, day, dt.hour * 60 + dt.minute


@dataclass(slots=True)
class Bucket:
    """Expected per-minute values reconstructed directly from the source rows."""

    end: int = 0
    packets: int = 0
    size: int = 0
    syn: int = 0
    strict: int = 0
    inferred: int = 0
    rows: int = 0
    label: str = ""
    mixed: bool = False


@dataclass
class Audit:
    """Reference counts independent of the production conversion and evaluation functions."""

    counts: Counter = field(default_factory=Counter)
    raw_labels: Counter = field(default_factory=Counter)
    outside: Counter = field(default_factory=Counter)
    host_labels: Counter = field(default_factory=Counter)
    flags: Counter = field(default_factory=Counter)
    labels: Counter = field(default_factory=Counter)
    buckets: dict[tuple, Bucket] = field(default_factory=dict)
    hashes: dict[str, str] = field(default_factory=dict)

    def check(self, name: str, line: int, raw: list[str], normalized: list[str]) -> None:
        """Validate a physical source line and add the expected contribution to its bucket."""
        src, sport, dst, dport, proto, stamp, duration, fwd, rev, sent, received, syn, ack, fin, rst, label = raw
        ts, day, minute = session_time(name, stamp)
        dur, forward, backward, sent_bytes, back_bytes, syns, acks, fins, resets = map(
            count, (duration, fwd, rev, sent, received, syn, ack, fin, rst))
        if min(forward, backward, sent_bytes, back_bytes, syns, acks, fins, resets) < 0:
            raise AuditError(f"Negative counter at {name}:{line}")
        packets, size = forward + backward, sent_bytes + back_bytes
        group = GROUPS[label]
        local_src, local_dst = src.startswith("192.168.10."), dst.startswith("192.168.10.")
        direction = "internal" if local_src == local_dst else ("outbound" if local_src else "inbound")
        expected = [str(ts), src, sport, dst, dport, proto, direction, str(packets), str(size),
                    str(syns), str(dur), label, group, name, str(line), str(int(dur < 0))]
        if expected != normalized:
            diff = [key for key, a, b in zip(COLUMNS, expected, normalized) if a != b]
            raise AuditError(f"Normalization mismatch at {name}:{line} in {diff}")
        self.counts["rows"] += 1
        self.counts["neither_endpoint_local"] += not local_src and not local_dst
        self.raw_labels[label] += 1
        if label in SCHEDULE:
            target_day, periods = SCHEDULE[label]
            if day != target_day or not any(lo <= minute <= hi for lo, hi in periods):
                self.outside[label] += 1
        if dur < 0:
            self.counts["negative_durations"] += 1
            self.counts["negative_attack_rows"] += group != "benign"
            return
        if HOST not in (src, dst):
            self.counts["other_hosts"] += 1
            return
        self.host_labels[label] += 1
        self.labels[ts // 60000, group] += 1
        self.counts["host_rows"] += 1
        self.counts["bidirectional_rows"] += bool(forward and backward)
        self.counts["reverse_packets"] += backward
        self.counts["reverse_bytes"] += back_bytes
        self.counts["lost_sub_ms"] += dur % 1000 != 0
        self.counts["cross_minute"] += dur >= 60_000_000
        self.counts["fin_or_reset"] += bool(fins or resets)
        self.counts["zero_bytes"] += size == 0
        self.counts["unknown_protocol"] += proto not in ("6", "17")
        self.counts["internal_to_host"] += direction == "internal"
        protocol = {"6": "TCP", "17": "UDP"}.get(proto, proto)
        extra = proto == "6" and syns == 0 and packets <= 4 and size <= 512
        if proto == "6":
            self.flags[group, "tcp"] += 1
            self.flags[group, "recorded_syn"] += syns > 0
            self.flags[group, "estimated_syn"] += extra
            self.flags[group, "ack"] += acks > 0
        key = (ts, src, int(sport), dst, int(dport), protocol)
        bucket = self.buckets.get(key)
        if bucket is None:
            bucket = self.buckets[key] = Bucket(label=group)
        bucket.rows += 1
        bucket.mixed |= bucket.label != group
        bucket.end = max(bucket.end, ts + dur // 1000)
        bucket.packets += packets
        bucket.size += size
        bucket.syn += syns
        bits = 2 * (syns > 0) + 16 * (acks > 0)
        bucket.strict |= bits
        bucket.inferred |= bits | (2 if extra else 0)

    def read(self, normalized: Path, directory: Path) -> None:
        """Check a one-to-one source-line mapping, keeping only one export in memory."""
        self.hashes[normalized.name] = digest(normalized)
        for name in FILES:
            source = directory / name
            self.hashes[name] = digest(source)
            LOG.info("Checking %s", name)
            rows = {}
            with normalized.open(encoding="utf-8-sig", newline="") as stream:
                reader = csv.reader(stream)
                header = next(reader)
                if any(header.count(key) != 1 for key in COLUMNS):
                    raise AuditError("Missing or ambiguous normalized columns")
                indices = [header.index(key) for key in COLUMNS]
                for values in reader:
                    if len(values) != len(header) or values[indices[13]] not in FILES:
                        raise AuditError(f"Invalid normalized record at line {reader.line_num}")
                    if values[indices[13]] != name:
                        continue
                    line = int(values[indices[14]])
                    if line in rows:
                        raise AuditError(f"Duplicate source mapping at {name}:{line}")
                    rows[line] = [values[i] for i in indices]
            with source.open(encoding="utf-8-sig", newline="") as stream:
                reader = csv.reader(stream)
                names = [key.strip() for key in next(reader)]
                if any(names.count(key) != 1 for key in RAW):
                    raise AuditError(f"Missing or ambiguous source columns in {name}")
                indices = [names.index(key) for key in RAW]
                for values in reader:
                    line = reader.line_num
                    if len(values) != len(names) or line not in rows:
                        raise AuditError(f"Missing or malformed record at {name}:{line}")
                    self.check(name, line, [values[i].strip() for i in indices], rows.pop(line))
                if rows or reader.line_num < 2:
                    raise AuditError(f"Incomplete source in {name}")
        if not self.buckets:
            raise AuditError("No monitored events")


    def summary(self) -> dict:
        """Quantify aggregation loss, class support and chronological evaluation limits."""
        days = defaultdict(set)
        for minute, group in self.labels:
            days[group].add((datetime(1970, 1, 1) + timedelta(minutes=minute)).date().isoformat())
        observed = {minute for minute, _ in self.labels}
        return {
            "sha256": self.hashes, "source_rows": dict(self.counts), "labels": dict(self.raw_labels),
            "outside_schedule": dict(self.outside), "monitored_labels": dict(self.host_labels),
            "tcp_flags": {group: {name: self.flags[group, name]
                                   for name in ("tcp", "recorded_syn", "estimated_syn", "ack")}
                          for group in sorted(days)},
            "days_by_group": {group: sorted(dates) for group, dates in days.items()},
            "minutes_with_ten_observed_following_bins": sum(
                all(t + i in observed for i in range(1, 11)) for t in observed),
            "observed_minutes": len(observed), "buckets": len(self.buckets),
            "merged_buckets": sum(b.rows > 1 for b in self.buckets.values()),
            "mixed_label_buckets": sum(b.mixed for b in self.buckets.values()),
            "buckets_with_estimated_syn_only": sum(b.strict != b.inferred for b in self.buckets.values()),
        }

    def verify_db(self, path: Path, mode: str) -> dict:
        """Match every bucket to source evidence and require one current vector per decision."""
        if mode not in {"strict", "inferred"}:
            raise AuditError("Unknown flag mode")
        with connect(path, read_only=True) as db:
            run = db.execute("SELECT * FROM eval_run WHERE id=1").fetchone()
            n = len(self.buckets)
            if (run is None or run["stage"] != "complete" or run["mode"] != mode
                    or run["rows_read"] != self.counts["rows"] or run["buckets"] != n or run["vectors"] != n):
                raise AuditError(f"Incomplete or mismatched {mode} replay")
            if db.execute("PRAGMA foreign_key_check").fetchone() or db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise AuditError(f"Database integrity failure in {mode}")
            labels = {(r[0], r[1]): r[2] for r in db.execute(
                "SELECT minute_epoch,label_group,COUNT(*) FROM eval_labels GROUP BY 1,2")}
            if labels != self.labels:
                raise AuditError(f"Label counts disagree in {mode}")
            pending = set(self.buckets)
            counts = Counter()
            for r in db.execute("""SELECT first_seen_ms,src_ip,src_port,dst_ip,dst_port,protocol,
                    host_id,interface,direction,last_seen_ms,packet_count,byte_count,syn_count,tcp_flags
                    FROM network_events"""):
                key = r[:6]
                if key not in pending:
                    raise AuditError(f"Unexpected or duplicate flow in {mode}")
                pending.remove(key)
                expected = self.buckets[key]
                direction = "outbound" if r[1] == HOST else "inbound"
                flags = expected.strict if mode == "strict" else expected.inferred
                if r[6:] != ("cic-victim", "cic", direction, expected.end, expected.packets,
                             expected.size, expected.syn, flags):
                    raise AuditError(f"Incorrect direction, duration, counts or flags in {mode}")
                counts[direction] += 1
                counts["syn_buckets"] += bool(flags & 2)
                counts["packets"] += expected.packets
                counts["bytes"] += expected.size
            if pending:
                raise AuditError(f"Missing buckets in {mode}")
            total, unique, stale, owners = db.execute("""
                SELECT COUNT(*), COUNT(DISTINCT n.id),
                       SUM(c.observed_at_ms!=n.last_seen_ms OR f.window_end_ms!=n.last_seen_ms
                           OR f.window_start_ms!=n.last_seen_ms-60000), COUNT(c.process_event_id)
                FROM network_events n LEFT JOIN correlated_events c ON n.id=c.network_event_id
                LEFT JOIN feature_vectors f ON c.id=f.correlated_event_id
                WHERE f.id IS NOT NULL""").fetchone()
            if ((total, unique, stale, owners) != (n, n, 0, 0)
                    or db.execute("SELECT COUNT(*) FROM correlated_events").fetchone()[0] != n):
                raise AuditError(f"Incomplete or stale vector coverage in {mode}")
            alerts = defaultdict(list)
            for row in db.execute("""SELECT f.window_end_ms, a.evidence_json FROM alerts a
                    JOIN feature_vectors f ON f.id=a.feature_vector_id ORDER BY f.window_end_ms, a.id"""):
                header = json.loads(row[1])[0]
                if header.get("state") != "active" or header.get("source") != "netsentry.detect.v1":
                    raise AuditError("Unexpected alert origin or status")
                alerts[header["detector"]].append(row[0] // 60000)
            if sum(map(len, alerts.values())) != run["active_alerts"]:
                raise AuditError("Committed alert count changed after replay")
            return {"network": dict(counts), "vectors": total, "evaluation": score(self.labels, alerts),
                    "thresholds": json.loads(run["thresholds_json"]), "report_sha256": run["report_sha256"]}


def score(labels: Counter, alerts: dict[str, list[int]]) -> dict:
    """Score directly from raw labels and saved alert times without calling the replay scorer."""
    by_group = defaultdict(set)
    benign = set()
    attacks = set()
    for minute, group in labels:
        if group == "benign":
            benign.add(minute)
        else:
            attacks.add(minute)
            by_group[group].add(minute)
    benign -= attacks
    guard = {t + delta for t in attacks for delta in (-1, 0, 1)}
    clean = benign - guard
    observed = benign | attacks
    result = {}
    for detector in sorted(set(by_group) | set(alerts) | {"brute_force", "port_scan"}):
        times = alerts.get(detector, [])
        minutes = sorted(by_group[detector])
        boundaries = [i for i in range(1, len(minutes)) if minutes[i] - minutes[i-1] > 5]
        bursts = []
        if minutes:
            for start, stop in zip([0] + boundaries, boundaries + [len(minutes)]):
                lo, hi = minutes[start], minutes[stop - 1]
                delays = [t - lo for t in times if lo - 1 <= t <= hi + 1]
                bursts.append([lo, hi, min(delays) if delays else None])
        false = sum(t in clean for t in times)
        result[detector] = {
            "alerts": len(times), "bursts": bursts, "detected": sum(b[2] is not None for b in bursts),
            "outside_guard": sum(t not in guard for t in times),
            "observed_false_alarms": false, "unobserved_minutes_alerts": sum(t not in observed for t in times),
            "observed_false_alarms_per_hour": 60 * false / len(clean) if clean else None,
        }
    return {"benign_minutes": len(benign), "guarded_benign_minutes": len(clean), "detectors": result}


def verify_report(report: Path, audit: Audit, result: dict) -> None:
    """Reject stale smoke reports, unmatched alert counts and inconsistent burst timing."""
    if digest(report) != result["report_sha256"]:
        raise AuditError("CSV fingerprint differs from the completed run")
    with report.open(encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    inputs = [r for r in rows if r["record_type"] == "input_counts"]
    expected = audit.counts
    if len(inputs) != 1 or [int(inputs[0][field]) for field in (
        "rows_read", "rows_used", "rows_skipped_bad_duration", "rows_skipped_other_hosts"
    )] != [expected[k] for k in ("rows", "host_rows", "negative_durations", "other_hosts")]:
        raise AuditError("Report input counts disagree with the full dataset")
    evaluation = result["evaluation"]
    summaries = [r for r in rows if r["record_type"] == "detector_summary"]
    if Counter(r["detector"] for r in summaries) != Counter(evaluation["detectors"].keys()):
        raise AuditError("Report detector list disagrees with the database")
    for row in summaries:
        detector = row["detector"]
        ref = evaluation["detectors"][detector]
        if [int(row[key]) for key in ("total_alerts", "bursts", "detected_bursts", "false_alarms", "benign_minutes")] != [
                ref["alerts"], len(ref["bursts"]), ref["detected"], ref["outside_guard"], evaluation["benign_minutes"]]:
            raise AuditError(f"Incorrect report totals for {detector}")
        details = [[int(r["start_minute_epoch"]), int(r["end_minute_epoch"]),
                    int(r["minutes_to_first_alert"]) if r["minutes_to_first_alert"] else None]
                   for r in rows if r["record_type"] == "burst_detail" and r["detector"] == detector]
        if details != ref["bursts"]:
            raise AuditError(f"Incorrect burst timing for {detector}")


def main(argv: list[str] | None = None) -> int:
    """Audit both modes in read-only connections and publish only a fully verified comparison."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=Path(r"C:\datasets\analysis_out\flows_normalized.csv"))
    parser.add_argument("--source-dir", type=Path)
    parser.add_argument("--run-dir", type=Path, required=True, help="directory containing strict.db, inferred.db and reports")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    output = args.run_dir / "validation.json"
    try:
        if output.exists() or output.is_symlink():
            raise AuditError("Refusing to replace an existing validation report")
        audit = Audit()
        audit.read(args.input, args.source_dir or args.input.resolve().parent.parent / "cicids2017" / "TrafficLabelling")
        report = audit.summary()
        for mode in ("strict", "inferred"):
            LOG.info("Verifying %s replay", mode)
            result = audit.verify_db(args.run_dir / f"{mode}.db", mode)
            verify_report(args.run_dir / f"report_{mode}.csv", audit, result)
            report[mode] = result
        if report["strict"]["thresholds"] != report["inferred"]["thresholds"]:
            raise AuditError("Detector thresholds differ between runs")
        with output.open("x", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, sort_keys=True, allow_nan=False)
            handle.write("\n")
        LOG.info("Validated %d buckets in each mode. Saved %s", len(audit.buckets), output)
    except (ValueError, OSError, sqlite3.Error, csv.Error, KeyError, TypeError, IndexError, StopIteration) as exc:
        LOG.error("Validation failed (%s) %s", type(exc).__name__, exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
