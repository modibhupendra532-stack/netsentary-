"""Read-only decisions from seven days of attributed metadata and Windows audit evidence."""

import logging
import sqlite3
from collections import Counter, defaultdict
from functools import lru_cache
from ipaddress import ip_address, ip_network
from pathlib import Path
from statistics import median

from . import anomaly, learning, memory, statistical, tuning
from .database import connect, write_transaction

LOG = logging.getLogger(__name__)
MINUTE, HOUR, DAY = learning.MINUTE, learning.HOUR, memory.DAY
SPAN = 7*DAY
ADMIN = {22, 135, 139, 445, 3389, 5985, 5986}
INTERNAL = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
SCHEMA = """
CREATE TABLE IF NOT EXISTS slow_minutes(
    minute INTEGER PRIMARY KEY REFERENCES memory_minutes(minute) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS slow_contacts(
    minute INTEGER REFERENCES slow_minutes(minute) ON DELETE CASCADE,
    kind TEXT, subject TEXT, target TEXT, sent INTEGER, received INTEGER, starts INTEGER,
    PRIMARY KEY(minute,kind,subject,target)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS slow_checkpoint(
    id INTEGER PRIMARY KEY CHECK(id=1), minute INTEGER, checked_ms INTEGER, findings INTEGER);
"""


@lru_cache(maxsize=4096)
def _zone(address: str) -> str:
    ip = ip_address(address)
    if ip.is_loopback or ip.is_multicast or ip.is_link_local or ip.is_unspecified:
        return "ignore"
    if any(ip in block for block in INTERNAL):
        return "internal"
    return "external" if ip.is_global else "ignore"


def _contacts(db: sqlite3.Connection, minute: int, salt: bytes, expected: tuple) -> dict | None:
    """Reconcile the original minute before retaining pseudonymous contact counts."""
    rows = db.execute("""SELECT n.src_ip,n.dst_ip,n.dst_port,n.protocol,n.tcp_flags,n.direction,
        n.packet_count,n.byte_count,n.reply_count,p.pid,p.process_start_ms,p.process_name
        FROM network_events n LEFT JOIN correlated_events c ON c.network_event_id=n.id
        LEFT JOIN process_events p ON p.id=c.process_event_id
        WHERE n.last_seen_ms>=? AND n.last_seen_ms<?""", (minute, minute+MINUTE))
    facts = defaultdict(lambda: [0, 0, 0])
    flows = packets = size = 0
    for src, dst, port, proto, flags, direction, count, volume, replies, pid, birth, app in rows:
        flows += 1
        packets += count
        size += volume
        if direction not in ("outbound", "inbound"):
            continue
        outgoing = direction == "outbound"
        remote = dst if outgoing else src
        zone = _zone(remote)
        if zone == "ignore":
            continue
        peer = memory._key(salt, "destination", remote)
        process = memory._key(salt, "process", pid, birth) if pid and birth and app else None
        opening = (proto == "TCP" and port and (flags or 0) & 2 and replies < count
                   and not (flags & 16 and count == 1))
        if opening and count <= 4 and not flags & 16:
            pair = memory._key(salt, "pair_scan", direction, src, dst)
            facts["discovery", pair, str(port)][2] += 1
        if zone == "internal" and outgoing and opening and port in ADMIN and process:
            facts["lateral", process, peer][2] += 1
        if zone == "external":
            transfer = facts["external", peer, ""]
            transfer[0 if outgoing else 1] += volume
            if outgoing and opening and process:
                facts["contact", process, peer][2] += 1
    return facts if (flows, packets, size) == expected else None


def refresh(path: Path) -> int:
    """Incrementally retain only verified summaries. Never fill a missing raw minute with zeros."""
    with connect(path) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='slow_minutes'").fetchone():
            with write_transaction(db):
                db.executescript(SCHEMA)
        end = db.execute("SELECT MAX(minute) FROM memory_minutes").fetchone()[0]
        if end is None:
            return 0
        with write_transaction(db):
            db.execute("DELETE FROM slow_minutes WHERE minute<=?", (end-SPAN,))
        salt = db.execute("SELECT salt FROM memory_settings").fetchone()[0]
        # Raw data normally lasts 25 hours. Older summaries can only come from earlier refreshes.
        pending = db.execute(f"""SELECT minute,flows,packets,bytes FROM learning_minutes
            JOIN memory_minutes USING(minute) LEFT JOIN slow_minutes s USING(minute)
            WHERE s.minute IS NULL AND {learning.GOOD} AND status='ok' AND minute>?
            ORDER BY minute""", (end-25*HOUR,)).fetchall()
        saved = 0
        for row in pending:
            at = row[0]
            facts = _contacts(db, at, salt, tuple(row[1:]))
            if facts is None:
                continue
            with write_transaction(db):
                if db.execute("INSERT OR IGNORE INTO slow_minutes VALUES(?)", (at,)).rowcount:
                    db.executemany("INSERT INTO slow_contacts VALUES(?,?,?,?,?,?,?)",
                                   ((at, *key, *counts) for key, counts in facts.items()))
                    saved += 1
        return saved


def _finding(kind: str, subject: str, times: list[int], base: int, **evidence) -> dict:
    """Bound repetition credit per hour and preserve a compact timeline for investigation."""
    hours = Counter(t//HOUR for t in times)
    days = len({t//DAY for t in times})
    score = min(95, base + min(18, 2*len(hours)) + min(12, 4*(days-1)))
    return dict(kind=kind, subject=subject, first_ms=min(times), last_ms=max(times),
                active_hours=len(hours), days=days, score=score, evidence=evidence,
                timeline=[dict(hour_ms=h*HOUR, observations=hours[h]) for h in sorted(hours)])


def _network(db: sqlite3.Connection, start: int, stop: int, limits: dict) -> list[dict]:
    """Count spread across time, limiting the influence of a single burst or large upload."""
    groups = defaultdict(list)
    for at, kind, subject, target, sent, received, starts in db.execute(f"""
        SELECT minute,kind,subject,target,sent,received,starts FROM slow_contacts
        JOIN learning_minutes USING(minute) JOIN memory_minutes USING(minute)
        WHERE minute>=? AND minute<? AND {learning.GOOD} AND review!='exclude' AND status='ok'
        ORDER BY minute""", (start, stop)):
        key = (kind, subject, target if kind == "contact" else "")
        groups[key].append((at, target, sent, received, starts))
    findings = []
    for (kind, subject, peer), rows in groups.items():
        times = sorted({r[0] for r in rows})
        if len(times) < 4 or times[-1]-times[0] < 2*HOUR:
            continue
        if kind in ("discovery", "lateral"):
            first = {}
            for at, target, *_ in rows:
                first.setdefault(target, at)
            bins = Counter(at//HOUR for at in first.values())
            required = (limits["slow_scan"]["min_distinct_ports"] if kind == "discovery"
                        else limits["lateral_movement"]["min_peers"])
            if len(bins) >= 3 and len(first) >= required and max(bins.values()) <= 0.6*len(first):
                findings.append(_finding("slow_"+kind, subject, list(first.values()), 48,
                                         distinct_targets=len(first)))
        elif kind == "external":
            threshold = limits["data_exfiltration"]["min_bytes"]
            hourly = Counter()
            received = 0
            for at, _, sent, incoming, _ in rows:
                if sent:
                    hourly[at//HOUR] += sent
                received += incoming
            capped = sum(min(n, threshold/4) for n in hourly.values())
            if (len(hourly) >= 6 and capped >= threshold
                    and sum(hourly.values()) >= max(1, received)*limits["data_exfiltration"]["min_upload_ratio"]):
                findings.append(_finding("gradual_upload", subject, [r[0] for r in rows if r[2]],
                                         47, uploaded=sum(hourly.values()), downloaded=received))
        elif kind == "contact" and len(times) >= 6:
            gaps = [b-a for a,b in zip(times, times[1:])]
            interval = median(gaps)
            if interval >= 15*MINUTE and sum(abs(g-interval) <= 0.2*interval for g in gaps) >= 0.8*len(gaps):
                findings.append(_finding("recurring_external", subject, times, 30, peer=peer,
                                         median_interval_minutes=round(interval/MINUTE, 1)))
    return findings


def _processes(db: sqlite3.Connection, start: int, stop: int) -> list[dict]:
    """Compare sustained hourly changes within the same verified process lifetime."""
    hourly = defaultdict(list)
    rows = db.execute(f"""SELECT a.subject, MIN(a.minute),AVG(a.upload),AVG(a.connections)
        FROM memory_activity a JOIN memory_minutes m USING(minute)
        JOIN (SELECT minute FROM learning_minutes WHERE {learning.GOOD} AND review!='exclude') USING(minute)
        WHERE a.kind='process' AND a.minute>=? AND a.minute<? AND m.status='ok'
        GROUP BY a.subject,a.minute/{HOUR} HAVING COUNT(*)>=3 ORDER BY 2""", (start, stop))
    for subject, at, sent, starts in rows:
        hourly[subject].append((at, sent, starts))
    findings = []
    for subject, series in hourly.items():
        if len(series) < 6:
            continue
        for axis, name, floor in ((1,"upload",65536), (2,"connections",5)):
            values = [r[axis] for r in series]
            first, last = median(values[:3]), median(values[-3:])
            rising = sum(b > a for a,b in zip(values, values[1:]))
            if last >= max(floor, 3*first) and rising >= 0.7*(len(values)-1):
                findings.append(_finding("process_trend", subject, [r[0] for r in series], 38,
                                         metric=name, early=round(first, 1), late=round(last, 1)))
    return findings


def _windows(path: Path | None, start: int, stop: int) -> tuple[str, list[dict]]:
    """Use actual audit events. Network exchanges alone never establish a failed login."""
    if not path or not path.is_file():
        return "unavailable", []
    failures, resources, privileges = defaultdict(list), defaultdict(list), defaultdict(list)
    findings = []
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        health = db.execute("SELECT status FROM endpoint_health WHERE source='security'").fetchone()
        rows = db.execute("""SELECT at_ms,category,account,peer,resource,session FROM endpoint_events
            WHERE at_ms>=? AND at_ms<? AND source='security' ORDER BY at_ms,id""", (start, stop))
        for at, category, account, peer, resource, session in rows:
            if category == "failed_logon" and (peer or account):
                failures[("peer",peer) if peer else ("account",account)].append(at)
            if not account:
                continue
            if category in ("logon", "logoff") and session:
                privileges.pop((account,session), None)
            if category in ("privilege_use","local_group_add") and session:
                privileges[account,session].append(at)
            if category in ("resource_access","resource_write") and resource:
                recent = privileges.get((account,session))
                linked = bool(category == "resource_write" and recent and at-recent[-1] <= HOUR)
                resources[account,resource].append((at, linked))
    for (scope,identity), times in failures.items():
        if len(times) >= 8 and len({t//HOUR for t in times}) >= 4 and times[-1]-times[0] >= 3*HOUR:
            findings.append(_finding("slow_authentication", identity, times, 50,
                                     failed_events=len(times), identity_scope=scope))
    for (account, resource), events in resources.items():
        times = [t for t,_ in events]
        if len(times) < 6 or len({t//HOUR for t in times}) < 3 or times[-1]-times[0] < 2*HOUR:
            continue
        writes = [t for t,linked in events if linked]
        findings.append(_finding("repeated_resource", account, times, 36, resource=resource,
                                 observed_accesses=len(times)))
        if len({t//HOUR for t in writes}) >= 2:
            findings.append(_finding("privileged_resource_review", account, writes, 58,
                                     resource=resource, linked_writes=len(writes)))
    return health[0] if health else "unknown", findings


def report(path: Path, endpoint_path: Path | None = None, *, thresholds: dict | None = None,
           end_ms: int | None = None, ml: dict | None = None) -> dict:
    """Investigate up to seven trailing days through an exclusive finalized boundary."""
    if not path.is_file():
        return {"status":"waiting"}
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='slow_contacts'").fetchone():
            return {"status":"waiting"}
        last = db.execute("SELECT MAX(minute) FROM memory_minutes").fetchone()[0]
        if last is None:
            return {"status":"waiting"}
        end = last+MINUTE if end_ms is None else end_ms
        if end <= 0 or end % MINUTE or end > last+MINUTE:
            raise ValueError("Expected an exclusive finalized minute boundary")
        start = end-SPAN
        covered = db.execute(f"""SELECT COUNT(*) FROM slow_minutes JOIN learning_minutes USING(minute)
            JOIN memory_minutes USING(minute) WHERE minute>=? AND minute<? AND {learning.GOOD}
            AND review!='exclude' AND status='ok'""", (start,end)).fetchone()[0]
        checkpoint = db.execute("SELECT checked_ms FROM slow_checkpoint WHERE id=1").fetchone()
        findings = _network(db, start, end, tuning.merged(thresholds))
        findings.extend(_processes(db, start, end))
        # Use statistical evidence only for a matching process lifetime and a contributing hour.
        trends = {}
        for item in findings:
            if item["kind"] not in ("process_trend", "slow_lateral", "recurring_external"):
                continue
            subject = item["subject"]
            if subject not in trends:
                _, signals = statistical._recent(db, "process", subject, end-MINUTE, 1.0)
                trends[subject] = {s["minute_ms"]//HOUR for s in signals if s["change"].endswith("_up")}
            supported = any(t["hour_ms"]//HOUR in trends[subject] for t in item["timeline"])
            item["evidence"]["statistical_support"] = supported
            item["score"] = min(95, item["score"] + 5*supported)
    try:
        security, host = _windows(endpoint_path, start, end)
    except (sqlite3.Error, OSError):
        LOG.warning("Endpoint audit evidence unavailable")
        security, host = "unavailable", []
    # Attribute ML support only to a matching process lifetime and an observed hour.
    if ml is None and end_ms is None and findings:
        ml = anomaly.report(path)
    support = {(f["subject"], f["minute_ms"]//HOUR) for f in (ml or {}).get("flags", [])
               if f["scope"] == "process" and start <= f["minute_ms"] < end}
    repeated = Counter(f["subject"] for f in findings if f["kind"] in ("process_trend","slow_lateral","recurring_external"))
    for item in findings:
        if item["kind"] not in ("process_trend","slow_lateral","recurring_external"):
            continue
        linked = any((item["subject"], t["hour_ms"]//HOUR) in support for t in item["timeline"])
        item["evidence"].update(ml_support=linked, related_patterns=repeated[item["subject"]])
        item["score"] = min(95, item["score"]+8*linked+6*(repeated[item["subject"]]>1))
    findings.extend(host)
    findings.sort(key=lambda r: (-r["score"], -r["last_ms"], r["kind"], r["subject"]))
    return dict(status="ok" if covered == SPAN//MINUTE else "partial", start_ms=start, end_ms=end,
                covered_minutes=covered, security=security, findings=findings,
                worker_ms=checkpoint[0] if checkpoint else None)


def run(path: Path, endpoint_path: Path | None, ml: dict | None) -> dict | None:
    """Advance the retained evidence and record the last successful background evaluation."""
    with connect(path, read_only=True) as db:
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='slow_checkpoint'").fetchone():
            previous = db.execute("SELECT minute FROM slow_checkpoint WHERE id=1").fetchone()
            if previous and previous[0] == db.execute("SELECT MAX(minute) FROM memory_minutes").fetchone()[0]:
                return
    refresh(path)
    result = report(path, endpoint_path, thresholds=tuning.current, ml=ml)
    if "end_ms" not in result:
        return
    with connect(path) as db, write_transaction(db):
        db.execute("INSERT OR REPLACE INTO slow_checkpoint VALUES(1,?,?,?)",
                   (result["end_ms"]-MINUTE, learning.now_ms(), len(result["findings"])))
    LOG.info("Reviewed %d covered minutes for extended activity, %d findings",
             result["covered_minutes"], len(result["findings"]))
    return result
