"""Offline, source-separated demo decisions. No default Settings or Live storage."""

from collections import defaultdict
from bisect import bisect_left
import csv
from dataclasses import dataclass
from functools import lru_cache
import gzip
from hashlib import sha256
from ipaddress import IPv6Address
import json
import os
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from threading import Lock
from typing import Iterator

from scripts import prepare_demo as prep
from scripts import eval_rules_on_cicids as public
from training import research_forecast as rf
from training.research_metrics import binary, ratio
from . import (anomaly, correlate, dataset_sources, detect, features, forecast, incidents,
               learning, memory, model_registry, risk, slow, truth)
from .database import connect
from .demo_rows import Flow, MINUTE as M, SCENARIOS, SEEDS, SOURCES, WEEK, session
from .storage import ProcessEvent, store_host_events

H = forecast.HORIZON_MS
KINDS = ("port_scan", "brute_force", "c2_beaconing", "data_exfiltration")
_lock = Lock()
EARLY_MS = {"synthetic": 0, "lab": 2_000, "cicids2017": 0}
LATE_MS = M


@dataclass
class Recording:
    """Known minutes only. Positive buckets and independent onsets stay outside inference."""
    source: str
    name: str
    rows: list[Flow]
    minutes: list[int]
    positives: dict[str, set[int]]
    scans: list[int] | None
    intervals: dict[str, list[tuple[int, int]]] | None = None

    @property
    def label(self) -> str:
        return f"{SOURCES[self.source]} · {self.name}"


def bucket(at: int) -> int:
    return at // M * M


def synthetic(name: str, seed: int, split: str = "evaluation") -> Recording:
    """Generate from the exact same recipe as the standalone prepared pairs."""
    rows, meta = session(name, split, seed)
    positives = {k: set() for k in KINDS}
    intervals = {k: [] for k in KINDS}
    scans = []
    for e in meta["events"]:
        intervals[e["risk"]].append((e["start_ms"], e["end_ms"]))
        positives[e["risk"]].update(range(bucket(e["start_ms"]), e["end_ms"], M))
        if e["risk"] == rf.TARGET:
            scans.append(e["start_ms"])
    return Recording("synthetic", name, rows, list(range(meta["start_ms"], meta["end_ms"], M)),
                     positives, scans, intervals)


def lab() -> Iterator[Recording]:
    """Read only the sanitized non-reserved export. Missing minutes break continuity."""
    prep.validate_replay("lab")
    folder = prep._folder("lab")
    records = forecast.load_recordings(folder / "recordings.json")
    if len(records) > 3 or any(r.host != "demo" for r in records):
        raise ValueError("Expected the sanitized lab export")
    with connect(folder / "metadata.sqlite", read_only=True) as db:
        for i, rec in enumerate(records):
            rows = []
            for r in db.execute("""SELECT * FROM network_events WHERE first_seen_ms>=?
                    AND last_seen_ms<=? ORDER BY last_seen_ms,id""", (rec.start, rec.end)):
                remote = r["src_ip"] if r["direction"] == "inbound" else r["dst_ip"]
                if not remote.startswith("p") or not remote[1:].isdecimal():
                    raise ValueError("Expected an artificial alias")
                flags = r["tcp_flags"] or 0
                rows.append(Flow(r["first_seen_ms"], r["last_seen_ms"], int(remote[1:]), 0,
                                 r["direction"], r["protocol"], r["src_port"], r["dst_port"],
                                 r["packet_count"], r["byte_count"], r["syn_count"] or int(bool(flags & 2)),
                                 int(bool(flags & 16))))
            covered = sorted({bucket(f.last_seen_ms) for f in rows
                              if rec.start <= bucket(f.last_seen_ms) <= rec.end - M})
            positives = {k: {bucket(t) for t in times} for k, times in rec.times.items() if k in KINDS}
            intervals = {k: [(t, t+1) for t in rec.times[k]] for k in positives}
            yield Recording("lab", f"Recording {i+1}", rows, covered, positives,
                            list(rec.times[rf.TARGET]) if rf.TARGET in rec.times else None, intervals)


def cic() -> Iterator[Recording]:
    """Merge strict, observed flags by completion minute. Never infer a SYN or bot onset."""
    path = prep._folder("cicids2017") / "flows.csv"
    prep._check(path)
    aliases, flows = {}, {}

    def observe(at: int, fields: tuple) -> None:
        ts, src, sport, dst, port, proto, direction, packets, size, syn, duration = fields
        direction = "inbound" if dst == public.MONITORED_IP else "outbound"
        remote = src if direction == "inbound" else dst
        peer = aliases.setdefault(remote, len(aliases))
        key = at, peer, direction, proto, sport, port
        first, last = max(at, int(ts)), int(ts) + int(duration)//1000
        prior = flows.get(key)
        if prior is None:
            flows[key] = Flow(first, last, peer, 0, direction, {"6":"TCP","17":"UDP","0":"OTHER"}[proto],
                              int(sport), int(port), int(packets), int(size), int(syn), 0)
        else:
            flows[key] = prior._replace(first_seen_ms=min(first, prior.first_seen_ms),
                last_seen_ms=max(last, prior.last_seen_ms), packet_count=prior.packet_count + int(packets),
                byte_count=prior.byte_count + int(size), syn_count=prior.syn_count + int(syn))

    # Keep the same endpoint population as Part 6 for BOTH truth and detector input.
    with TemporaryDirectory(dir=path.parent) as tmp:
        selected = Path(tmp) / "endpoint.csv"
        with path.open(encoding="utf-8-sig", newline="") as src, selected.open(
                "x", encoding="utf-8", newline="") as dst:
            reader, writer = csv.reader(src, strict=True), csv.writer(dst)
            if next(reader, None) != dataset_sources.COLUMNS:
                raise ValueError("Invalid public export")
            writer.writerow(dataset_sources.COLUMNS)
            for row in reader:
                if len(row) != len(dataset_sources.COLUMNS):
                    raise ValueError("Invalid public row")
                if public.MONITORED_IP in (row[1], row[3]):
                    writer.writerow(row)
        batch = dataset_sources._cic(selected, on_flow=observe)
    samples = {s.minute: s for s in batch.rows}
    groups = defaultdict(list)
    for row in flows.values():
        sample = samples.get(bucket(row.last_seen_ms))
        if sample:
            groups[sample.group].append(row)
    if not groups:
        raise ValueError("No covered public minutes")
    for i, group in enumerate(sorted(groups)):
        minutes = sorted(t for t, s in samples.items() if s.group == group)
        labels = {k: {t for t in minutes if samples[t].targets[k]} for k in KINDS[:2]}
        yield Recording("cicids2017", f"Session {i+1}", sorted(groups[group], key=lambda r: r.last_seen_ms),
                        minutes, labels, None)


def inputs(rec: Recording) -> tuple[list[tuple], list[list]]:
    """The only model boundary. Neither aliases nor application, split or truth enter X."""
    totals = {t: [0] * 5 for t in rec.minutes}
    for r in rec.rows:
        counts = totals.get(bucket(r.last_seen_ms))
        if counts is None:
            continue
        counts[0] += 1
        counts[1] += r.packet_count
        counts[2] += r.byte_count if r.direction == "outbound" else 0
        counts[3] += r.byte_count if r.direction == "inbound" else 0
        counts[4] += int(r.syn_count > 0 and not (r.ack_count and r.packet_count == 1))
    counts = [tuple(x) for x in totals.values()]
    masked = [(t, 0, "validation", f, p, up+down, '{"port_scan":0}')
              for t, (f,p,up,down,_) in zip(rec.minutes, counts, strict=True)]
    return counts, [x for _, x, _ in truth._windows(masked, rf.TARGET)[1]]


def targets(rec: Recording) -> dict[int, bool]:
    """Require a complete forward horizon. CIC supplies activity minutes, not verified onsets."""
    if rf.TARGET not in rec.positives:
        return {}
    times = rec.scans if rec.scans is not None else [t+1 for t in rec.positives[rf.TARGET]]
    horizon = H // M
    return {t: any(t+M < event <= t+M+H for event in times)
            for i, t in enumerate(rec.minutes[:-horizon]) if rec.minutes[i+horizon] == t+H}


@lru_cache(maxsize=1)
def fit() -> tuple:
    """Fit once on synthetic training sessions. Normal-only calibration uses disjoint seeds."""
    train, normal = [], [[], [], []]
    for seed in SEEDS["train"]:
        for name in SCENARIOS:
            rec = synthetic(name, seed, "train")
            counts, vectors = inputs(rec)
            y = targets(rec)
            train.extend((rec.minutes[0], x, int(y[t])) for t, x in zip(rec.minutes, vectors) if t in y)
            if not any(rec.positives.values()):
                normal[int(seed >= 114) + int(seed >= 117)].extend(counts)
    member = anomaly._fit(*normal)
    if not member:
        raise ValueError("Insufficient synthetic reference")
    return rf.fit_forest(train), member


def _populate(path: Path, rec: Recording) -> None:
    """Synthetic application observations are local aliases. Replay never invents owners."""
    learning.initialize(path)
    values, samples = [], []
    local = "fd00::1"
    for r in rec.rows:
        incoming = r.direction == "inbound"
        remote = str(IPv6Address((0x3000 << 112) + r.peer))
        src, dst = (remote, local) if incoming else (local, remote)
        flags = 2 * bool(r.syn_count) + 16 * bool(r.ack_count)
        values.append((r.first_seen_ms, r.last_seen_ms, src, r.src_port, dst, r.dst_port, r.protocol,
                       r.direction, r.packet_count, r.byte_count, flags, r.syn_count))
        if r.application and rec.source == "synthetic":
            pid = r.application
            base = ProcessEvent(r.last_seen_ms, pid, rec.minutes[0], process_name=f"app-{pid}")
            samples.extend((base, base._replace(protocol=r.protocol, local_ip=local, remote_ip=remote,
                local_port=r.dst_port if incoming else r.src_port, remote_port=r.src_port if incoming else r.dst_port)))
    with connect(path) as db:
        with db:
            db.executemany("""INSERT INTO network_events(host_id,interface,first_seen_ms,last_seen_ms,
                src_ip,src_port,dst_ip,dst_port,protocol,direction,packet_count,byte_count,tcp_flags,syn_count)
                VALUES('demo','demo',?,?,?,?,?,?,?,?,?,?,?,?)""", values)
        if samples:
            store_host_events(db, "demo", samples)
    correlate.correlate_events(path, 5)
    features.build_feature_vectors(path)


def _rules(path: Path, end: int) -> list[dict]:
    """Run the real detector against disposable tables and an empty model directory."""
    with _lock:
        key = model_registry.MODEL_DIRECTORY_ENV
        previous = os.environ.get(key)
        os.environ[key] = str(path.parent / "empty-models")
        try:
            detect.run_detection(path, anomaly=False)
        finally:
            if previous is None:
                os.environ.pop(key)
            else:
                os.environ[key] = previous
    risk.run_risk_scoring(path, risk.DEFAULT_WEIGHTS)
    events = []
    with connect(path, read_only=True) as db:
        for score, raw, peer in db.execute("""SELECT a.risk_score,a.evidence_json,
              CASE WHEN n.direction='inbound' THEN n.src_ip ELSE n.dst_ip END
              FROM alerts a JOIN feature_vectors f ON f.id=a.feature_vector_id
              JOIN correlated_events c ON c.id=f.correlated_event_id
              JOIN network_events n ON n.id=c.network_event_id ORDER BY f.window_end_ms,a.id"""):
            details = json.loads(raw)
            head = details[0]
            kind, at = head["detector"], head["window_end_ms"]
            # A cooldown can upgrade an earlier alert. Only reveal final risk after it closes.
            ready = min(end, at + detect._rule_cooldown_ms(kind))
            events.append(dict(at=at, ready=ready, kind=kind, score=score,
                peer=sha256(peer.encode()).hexdigest()[:32], support=head["supporting_flow_count"]))
    return events


def _extended(path: Path, minutes: list[int], counts: list[tuple]) -> list[dict]:
    """Advance only completed hours. Preserve the first issue time of a recurring finding."""
    memory.initialize(path)
    seen, events = set(), []
    with connect(path) as db:
        with db:
            db.executemany("""INSERT INTO learning_minutes(minute,session,observed_ms,analyzed,
                flows,packets,bytes,upload,download) VALUES(?,1,60000,1,?,?,?,?,?)""",
                ((t,f,p,u+d,u,d) for t,(f,p,u,d,_) in zip(minutes, counts)))
        for minute in minutes[59::60]:
            end = minute + M
            with db:
                db.execute("UPDATE learning_state SET cursor_ms=?", (end,))
            memory.refresh(path)
            slow.refresh(path)
            for item in slow.report(path, end_ms=end, ml={})["findings"]:
                key = item["kind"], item["subject"]
                if key not in seen:
                    events.append(dict(at=end-1, ready=end, kind=key[0], score=item["score"],
                                       peer=key[1], support=item["active_hours"]))
                    seen.add(key)
    return events


def run(rec: Recording) -> dict:
    """Compute in an isolated per-session database. Return aggregate timeline data only."""
    forest, member = fit()
    counts, vectors = inputs(rec)
    votes = rf.score_forest(forest, vectors)
    anchors = [(0, t+M) for t in rec.minutes]
    calls, warnings = rf.calls(anchors, vectors, votes)
    end = rec.minutes[-1] + M
    with TemporaryDirectory(dir=prep._folder(rec.source)) as scratch:
        path = Path(scratch) / "session.sqlite"
        _populate(path, rec)
        events = _rules(path, end)
        if len(counts) == WEEK:
            events.extend(_extended(path, rec.minutes, counts))
        for i, item in enumerate(sorted(events, key=lambda e: e["ready"])):
            source = "rule" if item["kind"] in detect.POLICIES else "slow"
            if item["kind"] in incidents.STAGE:
                signal = incidents.Signal(source, str(i), item["at"], item["kind"],
                                          round(item["score"]), peer=item["peer"])
                incidents.ingest(path, [signal], item["ready"])
                with connect(path, read_only=True) as db:
                    case = db.execute("""SELECT score,stages FROM incident_cases
                        JOIN incident_events ON case_id=incident_cases.id ORDER BY incident_events.id DESC LIMIT 1""").fetchone()
                    item.update(incident=case[0], stages=case[1])
            item.pop("peer")
    frames = []
    for t, x, p, call, issued in zip(rec.minutes, counts, votes, calls, warnings, strict=True):
        result = anomaly._evidence(member, x)
        frames.append(dict(t=t, counts=list(x), vote=p, call=call, issued=issued,
                           anomaly=result["score"], flagged=result["status"] == "flagged"))
    return dict(label=rec.label, frames=frames, events=events)


def _runs(minutes) -> list[tuple[int, int]]:
    """Maximal consecutive minute runs, with exclusive upper bounds and no gap filling."""
    spans = []
    for t in sorted(minutes):
        if spans and spans[-1][1] == t:
            spans[-1] = spans[-1][0], t + M
        else:
            spans.append((t, t + M))
    return spans


def event_measure(rec: Recording, kind: str, alerts: list[int]) -> tuple[list[int], int, int, int]:
    """Return signed first-alert delays, event count, false notifications and negative ms."""
    if rec.intervals is not None:
        intervals = rec.intervals[kind]
    elif rec.source == "lab" and kind == rf.TARGET and rec.scans is not None:
        intervals = [(t, t+1) for t in rec.scans]
    else:
        # Public truth describes activity minutes, with no independent incident boundaries.
        intervals = _runs(rec.positives[kind])
    covered = set(rec.minutes)
    times = sorted(t for t in alerts if bucket(t) in covered)
    delays, union = [], []
    for start, end in sorted(intervals):
        if end <= start:
            raise ValueError("Empty detection interval")
        left, right = start - EARLY_MS[rec.source], end + LATE_MS
        i = bisect_left(times, left)
        if i < len(times) and times[i] < right:
            delays.append(times[i] - start)
        if union and union[-1][1] >= left:
            union[-1] = union[-1][0], max(union[-1][1], right)
        else:
            union.append((left, right))
    inside = sum(bisect_left(times, b) - bisect_left(times, a) for a, b in union)
    excluded = sum(max(0, min(b, stop) - max(a, start))
                   for start, stop in _runs(covered) for a, b in union)
    return delays, len(intervals), len(times) - inside, len(covered)*M - excluded


def measure(pairs: Iterator[tuple[Recording, dict]]) -> dict:
    """Join truth after inference. Never combine sources or reuse one warning twice."""
    actual, predicted, false = defaultdict(list), defaultdict(list), defaultdict(int)
    delays, totals = defaultdict(list), defaultdict(int)
    unmatched, exposure = defaultdict(int), defaultdict(int)
    lead, total, source = [], 0, None
    for rec, result in pairs:
        if source not in (None, rec.source) or result["label"] != rec.label:
            raise ValueError("Mixed provenance")
        source = rec.source
        fired = defaultdict(list)
        for alert in result["events"]:
            kind = alert["kind"]
            fired["data_exfiltration" if kind == "gradual_upload" else kind].append(alert["at"])
        for kind, positives in rec.positives.items():
            observed, n, errors, ms = event_measure(rec, kind, fired[kind])
            delays[kind].extend(observed)
            totals[kind] += n
            unmatched[kind] += errors
            exposure[kind] += ms
            minutes = [bucket(t) for t in fired[kind]]
            active = set(minutes)
            covered = set(rec.minutes)
            actual[kind].extend(int(t in positives) for t in rec.minutes)
            predicted[kind].extend(t in active for t in rec.minutes)
            false[kind] += sum(t in covered and t not in positives for t in minutes)
        y = targets(rec)
        remaining = sorted(rec.scans or [])
        total += len(remaining)
        for frame in result["frames"]:
            t = frame["t"]
            if t not in y:
                continue
            actual["forecast"].append(y[t])
            predicted["forecast"].append(frame["call"])
            if frame["issued"]:
                false["forecast"] += int(not y[t])
                for event in remaining:
                    if t+M < event <= t+M+H:
                        lead.append((event-t-M)/1000)
                        remaining.remove(event)
                        break
    report = {}
    for kind, labels in actual.items():
        stats = binary(labels, predicted[kind])
        stats.update(false_per_hour=ratio(60*false[kind], labels.count(0)))
        if kind == "forecast" and source != "cicids2017":
            stats.update(warned=len(lead), events=total, median_seconds=median(lead) if lead else None)
        report[kind] = stats
    for kind, values in delays.items():
        report["event."+kind] = dict(detected=len(values), events=totals[kind],
            median_delay_seconds=median(values)/1000 if values else None,
            false_alerts=unmatched[kind], negative_hours=exposure[kind]/3_600_000,
            false_per_hour=ratio(unmatched[kind]*3_600_000, exposure[kind]),
            early_seconds=EARLY_MS[source]/1000, late_seconds=LATE_MS/1000)
    return report


def choices(source: str) -> tuple:
    """Stable public menu names. No external path or identifier is a selector."""
    return {"synthetic": SCENARIOS, "lab": ("Recording 1", "Recording 2", "Recording 3"),
            "cicids2017": ("Session 1", "Session 2", "Session 3")}[source]


def recording(source: str, name: str) -> Recording:
    if name not in choices(source):
        raise ValueError("Unknown selection")
    if source == "synthetic":
        return synthetic(name, SEEDS["evaluation"][0])
    for rec in lab() if source == "lab" else cic():
        if rec.name == name:
            return rec
    raise ValueError("Missing session")


def _cache(source: str, name: str) -> Path:
    index = choices(source).index(name)
    folder = prep._folder(source)
    digest = sha256()
    for module in (Path(__file__), Path(session.__code__.co_filename), Path(rf.__file__)):
        digest.update(module.read_bytes())
    for filename in {"lab": ("metadata.sqlite", "recordings.json"),
                     "cicids2017": ("flows.csv",), "synthetic": ()}[source]:
        file = folder / filename
        prep._check(file)
        digest.update(dataset_sources.digest(file).encode())
    return folder / f"timeline-{index}-{digest.hexdigest()[:16]}.json.gz"


def _save(rec: Recording, result: dict) -> None:
    """Store only aggregate playback state, never fitted objects or peer keys."""
    target = _cache(rec.source, rec.name)
    with TemporaryDirectory(dir=target.parent) as tmp:
        pending = Path(tmp) / "timeline.gz"
        with gzip.open(pending, "wt", encoding="utf-8") as stream:
            json.dump(result, stream, ensure_ascii=False, allow_nan=False)
        pending.replace(target)


def playback(source: str, name: str) -> dict:
    """Load pre-computed decisions or prepare the selection when no cache is present."""
    file = _cache(source, name)
    try:
        prep._check(file)
    except FileNotFoundError:
        rec = recording(source, name)
        result = run(rec)
        _save(rec, result)
        return result
    with gzip.open(file, "rt", encoding="utf-8") as stream:
        result = json.load(stream)
    if result["label"] != f"{SOURCES[source]} · {name}":
        raise ValueError("Wrong timeline source")
    return result


def evaluate(source: str) -> dict:
    """Score all held-out synthetic sessions or one complete staged replay source."""
    def completed() -> Iterator[tuple[Recording, dict]]:
        if source == "synthetic":
            records = (synthetic(name, seed) for seed in SEEDS["evaluation"] for name in SCENARIOS)
        else:
            records = {"lab": lab, "cicids2017": cic}[source]()
        for i, rec in enumerate(records):
            result = run(rec)
            if i < len(choices(source)):
                _save(rec, result)
            yield rec, result
    return measure(completed())


def labelled(source: str, report: dict) -> list[dict]:
    """Keep source and mode adjacent to each exported statistic."""
    return [dict(task=kind if kind.startswith("event.") else "minute."+kind,
                 metric=key, value=f"{SOURCES[source]} · {value if value is not None else 'N/A'}")
            for kind, stats in report.items() for key, value in stats.items()]


def export_evaluation(source: str, report: dict) -> None:
    """Atomically refresh the source-specific summary without exporting individual events."""
    folder = prep._folder(source)
    target = folder / "evaluation.csv"
    try:
        prep._check(target)
    except FileNotFoundError:
        pass
    fields = ("n", "tp", "fp", "tn", "fn", "precision", "recall", "f1", "false_per_hour",
              "abstained", "coverage", "median_seconds", "warned", "events", "detected",
              "median_delay_seconds", "false_alerts", "negative_hours", "early_seconds", "late_seconds")
    with TemporaryDirectory(dir=folder) as tmp:
        pending = Path(tmp) / target.name
        with pending.open("x", encoding="utf-8-sig", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(["source", "level", "task", *fields])
            for task, stats in report.items():
                level = "event" if task.startswith("event.") else "minute"
                tagged = labelled(source, {task: {k: stats.get(k) for k in fields}})
                writer.writerow([SOURCES[source], level, task.removeprefix("event."),
                                 *(r["value"] for r in tagged)])
        pending.replace(target)
