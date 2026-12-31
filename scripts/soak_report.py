"""Local soak measurements. Read SQLite in RO mode and write only anonymous sample CSVs."""

import argparse
from collections import defaultdict
import csv
from datetime import datetime, timezone
import json
import logging
import math
import os
from pathlib import Path
import sqlite3
import sys
import time

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"src"))
from netsentry import learning, monitoring_status, supervisor
from netsentry.database import connect
from netsentry.settings import Settings, load_settings

M = learning.MINUTE
DAY = 1440*M
FOLDER = ROOT/".soak"
FIELDS = ("utc", "role", "cpu_pct", "rss_bytes", "core_ok", "driver_drops",
          "queue_drops", "primary_bytes", "ledger_bytes")
SCRIPTS = {"scripts/learn.py": "network", "scripts/endpoint.py": "endpoint",
           "scripts/operations.py": "control", "scripts/fleet.py": "fleet",
           "scripts/inspect_network.py": "inspection", "scripts/indicators.py": "review",
           "run_netsentry.py": "pipeline", "src/netsentry/dashboard.py": "console"}
ROLES = set(SCRIPTS.values()) | {"api"}
LOG = logging.getLogger(__name__)


def stamp(ms: int) -> str:
    """UTC timestamp for one scheduled sample boundary."""
    return datetime.fromtimestamp(ms/1000, timezone.utc).strftime("%Y-%m-%dT%H:%MZ")


def minute(value: str) -> int:
    """Require an explicit timezone and a complete minute boundary."""
    at = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if at.tzinfo is None or at.second or at.microsecond:
        raise ValueError("Use offset-aware minute boundaries")
    return int(at.timestamp()*1000)


def coverage(good: set[int], start: int, end: int) -> dict:
    """Count maximal gaps including both edges. Never fill a missing minute."""
    longest = run = total = 0
    gaps = []
    for at in range(start, end, M):
        if at in good:
            total += 1
            run += 1
            longest = max(longest,run)
        else:
            run = 0
            if gaps and gaps[-1][1] == at:
                gaps[-1][1] += M
            else:
                gaps.append([at, at+M])
    return dict(healthy_hours=round(total/60,6), longest_healthy_hours=round(longest/60,6),
                gap_count=len(gaps), gap_minutes=(end-start)//M-total,
                gaps=[dict(start=stamp(a),end=stamp(b),minutes=(b-a)//M) for a,b in gaps])


def _size(path: Path) -> int | None:
    """Measure the database and its WAL together, excluding shared-memory bookkeeping."""
    try:
        size = path.stat().st_size
        try:
            size += Path(str(path)+"-wal").stat().st_size
        except FileNotFoundError:
            pass
        return size
    except OSError:
        return None


def _counters(path: Path, now: int) -> tuple:
    with connect(path,read_only=True) as db:
        row = db.execute("""SELECT s.session, json_extract(h.detail,'$.driver_drops'),
            json_extract(h.detail,'$.queue_drops') FROM learning_state s
            JOIN learning_sessions l ON s.session=l.id
            JOIN component_heartbeat h ON h.component='capture:'||l.adapter
            WHERE s.id=1 AND s.wanted=1 AND h.status='ok' AND h.ts>=l.started_ms
            AND h.ts BETWEEN ? AND ?""",(now-monitoring_status.CAPTURE_TIMEOUT,now)).fetchone()
    return tuple(row) if row else (None,None,None)


def _role(proc: psutil.Process) -> str | None:
    """Classify project entry points in memory. Never retain command lines."""
    if proc.pid == os.getpid() or Path(proc.cwd()).resolve() != ROOT:
        return None
    args = proc.cmdline()[1:]
    if "uvicorn" in args and "netsentry.api:app" in args:
        return "api"
    for arg in args:
        if arg.lower().endswith(".py"):
            script = (ROOT/arg).resolve()
            if script.is_relative_to(ROOT):
                return SCRIPTS.get(script.relative_to(ROOT).as_posix().lower())
    return None


def _resources() -> dict:
    """Use process birth time with PID only internally to prevent reuse across samples."""
    found = {}
    for proc in psutil.process_iter():
        try:
            role = _role(proc)
            if role:
                usage = proc.cpu_times()
                found[(proc.pid,proc.create_time())] = (role,usage.user+usage.system,proc.memory_info().rss)
        except (OSError, psutil.Error, ValueError, RuntimeError):
            continue
    return found


def snapshot(cfg: Settings) -> tuple:
    """Read limited counters and liveness. Missing evidence cannot count as healthy."""
    primary, ledger = cfg.database.path, learning.location(cfg)
    health = monitoring_status.report(cfg)
    ok = (health["learning"]["status"]=="ok" and health["endpoint"]["status"]=="running"
          and not health["alerts"])
    try:
        active = supervisor.status(supervisor.location(cfg))["state"]=="running"
        counters = _counters(ledger,learning.now_ms())
    except (OSError, ValueError, sqlite3.Error):
        LOG.warning("Sample unavailable")
        active, counters = False, (None,None,None)
    return (time.monotonic(), int(active and ok and counters[0] is not None), counters,
            _size(primary), _size(ledger), _resources())


def write_sample(writer: csv.DictWriter, at: int, current: tuple, previous: tuple | None) -> None:
    """Attribute deltas to the interval ending at this sample. Leave reset counters blank."""
    tick, ok, counts, primary, ledger, resources = current
    seconds = tick-previous[0] if previous else 0
    adjacent = previous is not None and 50 <= seconds <= 70
    def delta(index: int) -> int | None:
        if adjacent and counts[0] is not None and counts[0] == previous[2][0]:
            a,b = previous[2][index], counts[index]
            if type(a) is int and type(b) is int and 0 <= a <= b:
                return b-a
        return None
    writer.writerow(dict(utc=stamp(at),role="sample",core_ok=ok,driver_drops=delta(1),
                         queue_drops=delta(2),primary_bytes=primary,ledger_bytes=ledger))
    for key,(role,cpu,rss) in resources.items():
        old = previous[5].get(key) if adjacent else None
        pct = round(100*(cpu-old[1])/seconds,3) if old and old[0]==role and cpu>=old[1] else None
        writer.writerow(dict(utc=stamp(at),role=role,cpu_pct=pct,rss_bytes=rss))


def sample(cfg: Settings, minutes: int) -> None:
    """Take two boundary samples for each interval. Skip missed ticks after suspension."""
    if not 1 <= minutes <= 10080 or FOLDER.is_symlink() or FOLDER.resolve().parent != ROOT:
        raise ValueError("Unsafe sample destination or duration")
    FOLDER.mkdir(exist_ok=True)
    start = ((learning.now_ms()+M-1)//M)*M
    end = start+minutes*M
    print(json.dumps(dict(start=stamp(start),end=stamp(end))),flush=True)
    previous = last = None
    with (FOLDER/f"{start}.csv").open("x",newline="",encoding="utf-8") as out:
        writer = csv.DictWriter(out,fieldnames=FIELDS)
        writer.writeheader()
        target = start
        while target <= end:
            now = learning.now_ms()
            if now < target:
                time.sleep(min(60,(target-now)/1000))
                continue
            if now-target >= M:
                target = now//M*M
                continue
            if now-target > 5000:
                target = (now//M+1)*M
                continue
            current = snapshot(cfg)
            if 0 <= learning.now_ms()-target <= 5000:
                write_sample(writer,target,current,previous if last==target-M else None)
                out.flush()
                last, previous = target, current
            target += M


def _read(start: int, end: int) -> tuple:
    samples, resources = {}, defaultdict(list)
    if FOLDER.is_symlink() or FOLDER.resolve().parent != ROOT:
        raise ValueError("Unsafe sample folder")
    for file in FOLDER.glob("*.csv"):
        if file.is_symlink() or not file.stem.isdecimal() or not file.is_file():
            continue
        with file.open(encoding="utf-8",newline="") as stream:
            reader = csv.DictReader(stream)
            if reader.fieldnames != list(FIELDS):
                raise ValueError("Unexpected CSV")
            for row in reader:
                at,role = minute(row["utc"]),row["role"]
                if not start <= at <= end:
                    continue
                if role=="sample":
                    if at in samples:
                        raise ValueError("Overlapping runs")
                    samples[at] = row
                elif role in ROLES and at>start:
                    resources[role].append(row)
    return samples,resources


def report(cfg: Settings, start: int, end: int) -> dict:
    """Summarize the selected half-open UTC interval with separate sample coverage."""
    if start%M or end%M or not 0 <= start < end <= learning.now_ms() or end-start>31*DAY:
        raise ValueError("Invalid range")
    with connect(learning.location(cfg),read_only=True) as db:
        good = {r[0] for r in db.execute(f"""SELECT minute FROM learning_minutes
               WHERE {learning.GOOD} AND minute>=? AND minute<?""",(start,end))}
    samples,resources = _read(start,end)
    core = {a for a in good if all(samples.get(t,{}).get("core_ok")=="1" for t in (a,a+M))}
    result = dict(start=stamp(start),end=stamp(end),ledger=coverage(good,start,end),
                  core=coverage(core,start,end) if samples else None,
                  samples=len(samples),expected_samples=(end-start)//M+1,resources={},growth=[])
    for field in ("driver_drops","queue_drops"):
        values = [int(row[field]) for at,row in samples.items()
                  if at>start and at-M in samples and row[field]]
        result[field] = dict(observed=sum(values) if values else None,known_minutes=len(values),
                             unknown_minutes=(end-start)//M-len(values))
    for role,rows in resources.items():
        cpu = [float(r["cpu_pct"]) for r in rows if r["cpu_pct"]]
        ram = [int(r["rss_bytes"]) for r in rows if r["rss_bytes"]]
        result["resources"][role] = dict(readings=len(rows),cpu_samples=len(cpu),
            mean_cpu_pct=round(math.fsum(cpu)/len(cpu),3) if cpu else None,
            peak_cpu_pct=max(cpu,default=None),peak_rss_bytes=max(ram,default=None))
    a = start
    while a<end:
        b = min((a//DAY+1)*DAY,end)
        growth = dict(start=stamp(a),end=stamp(b))
        for f in ("primary_bytes","ledger_bytes"):
            first,last = (samples.get(t,{}).get(f) for t in (a,b))
            growth[f] = int(last)-int(first) if first and last else None
        result["growth"].append(growth)
        a = b
    return result


def main(argv: list[str] | None = None) -> int:
    """Expose only aggregate observations and fixed error messages."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action",required=True)
    commands.add_parser("sample").add_argument("--minutes",type=int,required=True)
    summary = commands.add_parser("report")
    summary.add_argument("--start",required=True)
    summary.add_argument("--end",required=True)
    args = parser.parse_args(argv)
    try:
        cfg = load_settings()
        if args.action=="sample":
            sample(cfg,args.minutes)
        else:
            print(json.dumps(report(cfg,minute(args.start),minute(args.end)),indent=2,allow_nan=False))
        return 0
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, csv.Error, OverflowError):
        LOG.error("Check time bounds, sample coverage, permissions and ledger availability.")
        return 1


if __name__=="__main__":
    raise SystemExit(main())
