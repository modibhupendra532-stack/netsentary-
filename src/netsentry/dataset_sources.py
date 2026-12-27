"""Read-only dataset adapters. Only typed per-minute counts and vetted targets leave this module."""

import csv
import hashlib
import json
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from ipaddress import IPv4Address
from pathlib import Path

from . import activity, learning
from .database import connect
from .forecast import HORIZON_MS, load_recordings

MINUTE = learning.MINUTE
DAY = 1440 * MINUTE
KINDS = ("learning", "lab", "historical", "cicids2017")
COLUMNS = ("ts_epoch_ms,src_ip,src_port,dst_ip,dst_port,protocol,direction,packets,bytes,syn_count,"
           "flow_duration_us,label_original,label_group,source_file,source_line,bad_duration").split(",")
FILES = {"Tuesday-WorkingHours.pcap_ISCX.csv": (4, 8, 17),
         "Friday-WorkingHours-Morning.pcap_ISCX.csv": (7, 8, 12),
         "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv": (7, 13, 15)}
LABELS = {"BENIGN": "benign", "FTP-Patator": "brute_force", "SSH-Patator": "brute_force",
          "PortScan": "port_scan", "Bot": "c2_beaconing"}


@dataclass
class Sample:
    """One completed minute. Absent targets have unknown ground truth."""
    minute: int
    group: int
    flows: int = 0
    packets: int = 0
    bytes: int = 0
    targets: dict[str, int] = field(default_factory=dict)
    earliest_ms: int | None = None


@dataclass
class Batch:
    """Source provenance, retained samples and explicit quality counters."""
    source: str
    fingerprint: str
    rows: list[Sample]
    counts: Counter = field(default_factory=Counter)
    labels_hash: str | None = None
    sessions: list[dict] = field(default_factory=list)


def digest(path: Path) -> str:
    """Hash large inputs in bounded chunks."""
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024*1024), b""):
            value.update(block)
    return value.hexdigest()


def _time(stamp: int) -> int:
    """Reject ambiguous seconds, microseconds and invalid epoch values."""
    if type(stamp) is not int or not 946684800000 <= stamp < 4102444800000:
        raise ValueError("Expected epoch milliseconds between 2000 and 2100")
    return stamp // MINUTE * MINUTE


def _learning(path: Path, ledger: Path) -> Batch:
    """Verify origin and current trust, including reviews revoked after an export."""
    batch = Batch("learning", digest(path), [])
    with connect(ledger, read_only=True) as db, path.open(encoding="utf-8") as stream:
        db.execute("BEGIN")
        receipt = db.execute("SELECT minutes FROM learning_exports WHERE sha256=?", (batch.fingerprint,)).fetchone()
        if not receipt:
            raise ValueError("Learning export is missing from the local review ledger")
        for line in stream:
            item = json.loads(line)
            if not isinstance(item, dict) or set(item) != {
                    "minute","flows","packets","bytes","upload","download","matched","peers","ports",
                    "apps","settings_hash","version"} or item["version"] != learning.VERSION:
                raise ValueError("Unsupported learning schema")
            minute = _time(item["minute"])
            if minute != item["minute"] or (batch.rows and minute <= batch.rows[-1].minute):
                raise ValueError("Learning minutes must be unique and ordered")
            current = db.execute(f"""SELECT flows,packets,bytes,settings_hash FROM learning_minutes m
                JOIN learning_sessions s ON m.session=s.id WHERE m.minute=? AND {learning.TRUSTED}""",
                (minute,)).fetchone()
            if not current or tuple(current) != tuple(item[k] for k in current.keys()):
                raise ValueError("Learning data changed or trust was withdrawn")
            batch.rows.append(Sample(minute, minute//DAY, *tuple(current)[:3], {"normal": 1}))
        if receipt[0] != len(batch.rows) or digest(path) != batch.fingerprint:
            raise ValueError("Learning export changed during import")
    batch.counts["input"] = len(batch.rows)
    return batch


def _endpoint(path: Path, labels: Path | None) -> Batch:
    """Project a single host's flow metadata. Never derive negatives from absent annotations."""
    annotation = digest(labels) if labels else None
    records = load_recordings(labels) if labels else []
    if labels and (not records or digest(labels) != annotation):
        raise ValueError("Empty or changing annotation file")
    if labels:
        document = json.loads(labels.read_text(encoding="utf-8-sig"))
        fields = {"host_id", "start_ms", "end_ms", "events", "observed_risks"}
        if set(document) != {"recordings"} or any(
                set(rec) != fields or any(set(event) != {"at_ms", "risk"} for event in rec["events"])
                for rec in document["recordings"]):
            raise ValueError("Unexpected annotation fields")
        for record in records:
            _time(record.start)
            _time(record.end)
    batch = Batch("lab" if labels else "historical", "", [], labels_hash=annotation)
    fingerprint = hashlib.sha256()
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='learning_state'").fetchone():
            raise ValueError("Learning databases require a reviewed export")
        fields = {row["name"] for row in db.execute("PRAGMA table_info(network_events)")}
        if not {"id","host_id","first_seen_ms","last_seen_ms","interface","src_ip","dst_ip","src_port",
                "dst_port","protocol","packet_count","byte_count"} <= fields:
            raise ValueError("Incompatible NetSentry telemetry schema")
        hosts = db.execute("SELECT DISTINCT host_id FROM network_events LIMIT 2").fetchall()
        if len(hosts) != 1 or not hosts[0][0] or any(r.host != hosts[0][0] for r in records):
            raise ValueError("Require one nonempty host matching the annotations")
        for rec in records or [None]:
            bounds = (rec.start, rec.end) if rec else ()
            minutes = {}
            seen = set()
            last = None
            query = """SELECT first_seen_ms,last_seen_ms,packet_count,byte_count,
                interface,src_ip,src_port,dst_ip,dst_port,protocol
                FROM network_events"""
            if rec:
                query += " WHERE last_seen_ms BETWEEN ? AND ?"
            for row in db.execute(query+" ORDER BY last_seen_ms,id", bounds):
                batch.counts["input"] += 1
                first, stamp, packets, size = row[:4]
                minute = _time(stamp)
                if (_time(first) != minute or first > stamp or type(packets) is not int or
                        type(size) is not int or packets < 1 or size < 0):
                    raise ValueError("Invalid endpoint flow interval or count")
                if minute != last:
                    seen.clear()
                    last = minute
                if not all(isinstance(row[i], str) for i in (4,5,7,9)):
                    raise ValueError("Missing endpoint metadata")
                key = tuple(row)
                if key in seen:
                    batch.counts["duplicates"] += 1
                    continue
                seen.add(key)
                fingerprint.update(json.dumps(key, separators=(",", ":")).encode()+b"\n")
                anchor = minute + MINUTE
                if rec and (minute < rec.start or anchor+HORIZON_MS > rec.end):
                    batch.counts["outside_coverage"] += 1
                    continue
                if minute not in minutes:
                    sample = Sample(minute, rec.start if rec else minute//DAY)
                    if rec:
                        sample.targets = {k: rec.target(k, anchor, HORIZON_MS) for k in sorted(rec.times)}
                    minutes[minute] = sample
                sample = minutes[minute]
                sample.flows += 1
                sample.packets += packets
                sample.bytes += size
            if rec and not minutes:
                raise ValueError("Recording lacks eligible telemetry for the forecast horizon")
            batch.rows.extend(minutes.values())
    batch.fingerprint = fingerprint.hexdigest()
    return batch


@lru_cache(maxsize=8192)
def _session(name: str, stamp: int) -> int:
    """Keep the original CIC dataset clock isolated from endpoint UTC."""
    day, first, last = FILES[name]
    dt = datetime.fromtimestamp(_time(stamp)/1000, timezone.utc)
    if (dt.year, dt.month, dt.day) != (2017, 7, day) or not first <= dt.hour <= last:
        raise ValueError("CIC timestamp outside the documented source session")
    return day*24 + first


def _cic(path: Path, contacts: dict[int, activity.Contacts] | None = None,
         evaluation_pairs: dict | None = None, *,
         on_flow: Callable[[int, tuple], None] | None = None) -> Batch:
    """Validate the Part 6 normalized CSV and aggregate activity at flow completion."""
    batch = Batch("cicids2017", digest(path), [])
    minutes = {}
    signatures = {}
    overlap = set()
    address = lru_cache(maxsize=4096)(IPv4Address)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream, strict=True)
        if next(reader, None) != COLUMNS:
            raise ValueError("Expected the exact Part 6 CSV schema, with no additional fields")
        for row in reader:
            batch.counts["input"] += 1
            try:
                ts, src, sport, dst, port, proto, direction, packets, size, syn, dur, label, risk, name, line, bad = row
                if not all(v.isascii() and v.isdecimal() and (v == "0" or v[0] != "0")
                           for v in (ts,sport,port,proto,packets,size,syn,line)):
                    raise ValueError
                stamp, p, b, duration = int(ts), int(packets), int(size), int(dur)
                group = _session(name, stamp)
                address(src)
                address(dst)
                if (int(sport)>65535 or int(port)>65535 or proto not in {"0","6","17"} or
                        direction not in {"inbound","outbound","internal"} or not 0 < p <= 2**53 or
                        b > 2**53 or int(syn)>p or int(line)<2 or str(duration)!=dur or
                        duration > DAY*1000 or bad != str(int(duration<0)) or LABELS[label]!=risk):
                    raise ValueError
                if duration < 0:
                    batch.counts["bad_duration"] += 1
                    continue
            except (KeyError, ValueError, OverflowError):
                raise ValueError(f"Invalid CIC fields or label at line {reader.line_num}") from None
            # Ignore file and line number. Conflicting annotations cannot silently win.
            signature = hashlib.sha256("|".join(row[:11]).encode()).digest()
            previous = signatures.get(signature)
            if previous is not None:
                if previous != label:
                    raise ValueError("Conflicting CIC labels for duplicate metadata")
                batch.counts["duplicates"] += 1
                continue
            signatures[signature] = label
            minute = _time(stamp+duration//1000)
            if on_flow is not None:
                # Only validated, deduplicated metadata. Never expose the target to a predictor.
                on_flow(minute, tuple(row[:11]))
            if contacts is not None:
                if minute not in contacts:
                    contacts[minute] = activity.Contacts()
                contacts[minute].observe(src, dst, "TCP" if proto == "6" else proto, int(port), p, b)
            if evaluation_pairs is not None and risk != "benign":
                evaluation_pairs.setdefault(minute, set()).add((src, dst))
            if minute not in minutes:
                minutes[minute] = Sample(minute, group, targets={k: 0 for k in sorted(set(LABELS.values()))})
            sample = minutes[minute]
            if sample.group != group:
                overlap.add(minute)
            sample.earliest_ms = min(stamp, sample.earliest_ms or stamp)
            sample.flows += 1
            sample.packets += p
            sample.bytes += b
            sample.targets[risk] = 1
            batch.counts["flows_"+("bot_activity" if label == "Bot" else risk)] += 1
    if digest(path) != batch.fingerprint:
        raise ValueError("CIC file changed during import")
    for sample in minutes.values():
        if sample.minute in overlap:
            batch.counts["shared_minute_flows"] += sample.flows
            continue
        if sum(sample.targets.values()) > 1:
            sample.targets["benign"] = 0
        # The original Bot label does not establish periodic beaconing.
        sample.targets["bot_activity"] = sample.targets.pop("c2_beaconing")
        batch.rows.append(sample)
    return batch


def read(source: str, path: Path, *, labels: Path | None = None, ledger: Path | None = None) -> Batch:
    """Validate every row before any registration write."""
    if source not in KINDS or (source == "lab") != (labels is not None):
        raise ValueError("Choose a supported adapter and supply recordings only for lab data")
    if source == "learning":
        if not ledger:
            raise ValueError("Missing local ledger")
        batch = _learning(path, ledger)
    elif source == "cicids2017":
        batch = _cic(path)
    else:
        batch = _endpoint(path, labels)
    batch.rows.sort(key=lambda r: r.minute)
    if not batch.rows:
        raise ValueError("No eligible samples")
    return batch
