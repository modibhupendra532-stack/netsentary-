"""Aggregate read-only endpoint experiments. Never export subjects, addresses or actions."""

import json
from datetime import datetime
from pathlib import Path
from time import perf_counter

import psutil

from netsentry import activity, anomaly, learning, monitoring_status, prevention, prevention_review, statistical
from netsentry.database import connect
from netsentry.settings import Settings

from .research_metrics import binary, distribution, ratio


def reviewed_minutes(intervals: list) -> set[int]:
    """Parse explicit owner-reviewed half-open ranges, without changing training eligibility."""
    minutes = set()
    for interval in intervals:
        dates = [datetime.fromisoformat(s) for s in interval]
        if any(d.tzinfo is None or d.second or d.microsecond for d in dates):
            raise ValueError("Review requires timezone-aware minute boundaries")
        start, end = (int(d.timestamp()*1000) for d in dates)
        if not 0 < end-start <= 24*learning.HOUR:
            raise ValueError("Review must cover at most one day")
        minutes.update(range(start, end, learning.MINUTE))
    return minutes


def endpoint_models(cfg: Settings, extra: set[int]) -> dict:
    """Compare attribution layers only on reviewed minutes after the active training cutoff."""
    with connect(learning.location(cfg), read_only=True) as db:
        db.execute("BEGIN")
        version = anomaly._active(db)
        if not version:
            return dict(status="no_active_model")
        model = anomaly._load(db, version)
        cutoff = model["minutes"][-1]
        rows = db.execute(f"""SELECT minute,review,flows,matched FROM learning_minutes
            WHERE {learning.GOOD} AND review IN ('normal','pending') AND minute>?""", (cutoff,))
        reviewed = {m: (flows, matched) for m, review, flows, matched in rows if review == "normal" or m in extra}
        if not extra.issubset(reviewed):
            raise ValueError("Review includes unavailable, excluded or pre-cutoff minutes")
        seen = {s: [] for s in anomaly.SCOPES}
        flags = {s: set() for s in seen}
        available = {s: set() for s in seen}
        flags["memory"], available["memory"] = set(), set()
        if reviewed:
            history = statistical._history(db, "network", "all", max(reviewed))
            for at, readings in statistical.replay(history, start=cutoff+learning.MINUTE, freeze=True):
                if at in reviewed and all(v["z"] is not None for v in readings.values()):
                    available["memory"].add(at)
                    if any(v["confidence"] for v in readings.values()):
                        flags["memory"].add(at)
            rows = db.execute("""SELECT a.minute,a.kind,a.subject,a.flows,a.packets,a.upload,a.download,
                a.connections FROM memory_activity a JOIN memory_minutes m USING(minute)
                WHERE m.status='ok' AND a.minute BETWEEN ? AND ? AND a.kind IN (?,?,?)
                ORDER BY a.minute,a.kind,a.subject""", (min(reviewed), max(reviewed), *anomaly.SCOPES))
            for row in rows:
                at, scope, subject = row[:3]
                if at not in reviewed:
                    continue
                member = model["models"][scope].get(subject)
                if not member:
                    seen[scope].append(None)
                    continue
                contacts = None
                if "contacts" in member:
                    group = activity.collect(db, at, row[3])
                    if group is not None:
                        contacts = group.features(include_services=True)
                evidence = anomaly._evidence(member, tuple(row[3:]), contacts)
                hit = evidence["status"] == "flagged"
                seen[scope].append(hit)
                if not evidence["diagnostic"]:
                    available[scope].add(at)
                    if hit:
                        flags[scope].add(at)
    variants = {}
    for name, scopes in (("Network", ("network",)), ("With memory", ("network", "memory")),
                         ("With application", ("network", "application")), ("With process", anomaly.SCOPES)):
        fired = set.union(*(flags[k] for k in scopes))
        known = set.union(*(available[k] for k in scopes))
        variants[name] = binary([0]*len(reviewed), [m in fired if m in known else None for m in reviewed])
    return dict(status="ok", version=version, minutes=len(reviewed), supplemental=len(extra),
                memory_ready=len(available["memory"]), memory_flags=len(flags["memory"]),
                matched_flows=sum(r[1] for r in reviewed.values()), flows=sum(r[0] for r in reviewed.values()),
                models=variants, scopes={k: dict(observed=len(v), scored=len(v)-v.count(None),
                                                 flags=v.count(True), eligible_minutes=len(available[k]))
                                         for k, v in seen.items()})


def actions(path: Path) -> dict:
    """Time consistent audited firewall transitions. No rule is created or removed."""
    if not path.is_file():
        return dict(status="unavailable")
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "actions" not in tables:
            return dict(status="unavailable")
        audit = prevention_review._metrics(db, tables)
        timings = {"application_ms": [], "rollback_ms": [], "restriction_ms": []}
        roots = db.execute("""SELECT id FROM actions WHERE previous_action_id IS NULL
            AND json_extract(details_json,'$.source')=?""", (prevention.SOURCE,))
        for request, in roots:
            if request in audit["inconsistent"]:
                continue
            states = {r["status"]: r["recorded_at_ms"] for r in prevention._history(db, request)}
            for key, start, end in (("application_ms", "applying", "applied"),
                                    ("rollback_ms", "reverting", "rolled_back"),
                                    ("restriction_ms", "applied", "rolled_back")):
                if start in states and end in states:
                    timings[key].append(states[end]-states[start])
        for k in ("inconsistent", "detached", "outstanding"):
            audit[k] = len(audit[k])
        return dict(status="audit_error" if audit["inconsistent"] or audit["detached"] else "ok",
                    **audit, **{k: distribution(v) for k, v in timings.items()})


def _resources(pid: int, birth: float) -> dict:
    """Measure just the live collector. Reject recycled process IDs."""
    try:
        process = psutil.Process(pid)
        if abs(process.create_time()-birth) > .01:
            return dict(status="pid_changed")
        cpu, rss = [], []
        for _ in range(3):
            cpu.append(process.cpu_percent(interval=1))
            rss.append(process.memory_info().rss)
        if not process.is_running():
            return dict(status="exited")
        return dict(status="ok", cpu_one_core_pct=distribution(cpu), rss_bytes=distribution(rss))
    except psutil.Error:
        return dict(status="unavailable")


def performance(cfg: Settings) -> dict:
    """Read capture counters and benchmark increasing indexed ranges in the real learning DB."""
    health = monitoring_status.report(cfg, history=True)
    status = health["learning"]
    path = learning.location(cfg)
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        row = db.execute("""SELECT l.collector_pid,l.birth,h.detail,h.ts,l.started_ms
            FROM learning_state s JOIN learning_sessions l ON l.id=s.session
            JOIN component_heartbeat h ON h.component='capture:'||l.adapter WHERE s.id=1""").fetchone()
        live = {}
        if row and status["status"] == "ok" and row[3] >= row[4]:
            detail = json.loads(row[2])
            live = {k: detail.get(k) for k in ("stored_packets", "received_packets", "queue_drops",
                    "driver_drops", "malformed_packets", "queue_depth", "queue_capacity", "disconnects")}
            live.update(session_ms=row[3]-row[4], heartbeat_ms=row[3])
            if all(type(live[k]) is int for k in ("driver_drops", "queue_drops", "received_packets")):
                dropped = live["driver_drops"]+live["queue_drops"]
                live["drop_fraction"] = ratio(dropped, live["received_packets"]+live["driver_drops"])
        end = db.execute("SELECT MAX(last_seen_ms) FROM network_events").fetchone()[0]
        ranges = []
        for minutes in (10, 60, 1440):
            elapsed = []
            for _ in range(5):
                start = perf_counter()
                count = db.execute("""SELECT COUNT(*) FROM network_events
                    WHERE last_seen_ms>? AND last_seen_ms<=?""", ((end or 0)-minutes*learning.MINUTE, end)).fetchone()[0]
                elapsed.append((perf_counter()-start)*1000)
            ranges.append(dict(minutes=minutes, rows=count, query_ms=distribution(elapsed)))
        runs = [r[0] for r in db.execute(f"""WITH good AS (
            SELECT minute,session,minute-60000*row_number() OVER(PARTITION BY session ORDER BY minute) span
            FROM learning_minutes WHERE {learning.GOOD} AND minute>=? AND minute<?)
            SELECT COUNT(*) FROM good GROUP BY session,span""", (status.get("start_ms"), status.get("end_ms")))]
    resources = _resources(row[0], row[1]) if live else dict(status="unavailable")
    return dict(at_ms=health["at_ms"], learning=status["status"], endpoint=health["endpoint"]["status"],
                observed_ms=status.get("observed_ms"), complete_minutes=status.get("complete_minutes"),
                longest_complete_run=max(runs, default=0), free_bytes=health["free_bytes"],
                learning_bytes=sum(p.stat().st_size for p in (path, Path(str(path)+"-wal")) if p.is_file()),
                capture=live, collector=resources, range_queries=ranges)
