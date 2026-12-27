"""Run or inspect the isolated passive learning collector on this endpoint."""

import argparse
import hashlib
import json
import logging
import os
import shutil
import socket
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from pathlib import Path
from threading import Event
from time import monotonic

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from netsentry import anomaly, endpoint, forecast_v2, incidents, learning as ledger, memory, slow, tuning
from netsentry.database import connect, write_transaction
from netsentry.learning_rules import analyze, compact
from netsentry.settings import Settings, SettingsError, load_settings
from netsentry.storage import ProcessEvent, store_host_events

LOG = logging.getLogger("netsentry.learning")


def socket_samples() -> list[ProcessEvent]:
    """Only sample active Internet sockets and their verified owners. Omit paths and accounts."""
    at = ledger.now_ms()
    samples = []
    owners = {}
    for conn in psutil.net_connections(kind="inet"):
        if (not conn.pid or not conn.laddr or not conn.raddr or
                conn.status in ("TIME_WAIT", "CLOSED", "CLOSE", "DELETE_TCB")):
            continue
        if conn.pid not in owners:
            owners[conn.pid] = None
            try:
                proc = psutil.Process(conn.pid)
                birth, name = int(proc.create_time()*1000), proc.name()
                if birth < at and proc.is_running():
                    owners[conn.pid] = birth
                    samples.append(ProcessEvent(ledger.now_ms(), conn.pid, birth, process_name=name))
            except (psutil.Error, OSError):
                pass  # Unknown owners remain unattributed.
        samples.append(ProcessEvent(at, conn.pid, owners[conn.pid],
            protocol="TCP" if conn.type == socket.SOCK_STREAM else "UDP",
            local_ip=conn.laddr[0], local_port=conn.laddr[1], remote_ip=conn.raddr[0],
            remote_port=conn.raddr[1], socket_status=conn.status))
    return samples


def claim(path: Path, settings: Settings, *, automatic: bool) -> int | None:
    """Reject duplicate workers and honor a manual pause across restarts."""
    process = psutil.Process()
    fingerprint = hashlib.sha256(json.dumps({
        "learning": asdict(settings.learning), "correlation": settings.correlation.window_seconds,
        "thresholds": tuning.current, "schema": ledger.VERSION}, sort_keys=True).encode()).hexdigest()
    with connect(path) as db, write_transaction(db):
        db.execute("BEGIN IMMEDIATE")
        current = ledger.state(db)
        if automatic and not current["wanted"]:
            return None
        row = db.execute("SELECT * FROM learning_sessions WHERE ended_ms IS NULL").fetchone()
        if row:
            try:
                if psutil.Process(row["collector_pid"]).create_time() == row["birth"]:
                    raise RuntimeError("Collector already running")
            except psutil.NoSuchProcess:
                pass
        return ledger.begin(db, ledger.now_ms(), settings.learning.interface,
                            os.getpid(), process.create_time(), fingerprint)


def sample(path: Path, session: int, started: int, settings: Settings, deadline: int) -> bool:
    """Tick the ledger even on a quiet network, requiring independent capture and host health."""
    config = settings.learning
    problem = None
    try:
        observations = socket_samples()
    except (psutil.Error, OSError):
        observations, problem = [], "host_unavailable"
    with connect(path) as db:
        if observations:
            store_host_events(db, socket.gethostname(), observations)
            try:
                memory.owners(db, observations)
            except sqlite3.Error as exc:
                LOG.warning("Account attribution unavailable (%s)", type(exc).__name__)
        with write_transaction(db):
            db.execute("BEGIN IMMEDIATE")
            current = ledger.state(db)
            if not current["wanted"]:
                return False
            at = ledger.now_ms()
            heartbeat = db.execute("SELECT * FROM component_heartbeat WHERE component=?",
                                   ("capture:"+config.interface,)).fetchone()
            loss = current["loss"]
            if (not heartbeat or heartbeat["status"] != "ok" or heartbeat["ts"] < started
                    or not 0 <= at-heartbeat["ts"] <= 15_000):
                problem = "capture_unavailable"
            else:
                detail = json.loads(heartbeat["detail"])
                loss = sum(detail[k] or 0 for k in ("driver_drops","queue_drops","malformed_packets","disconnects"))
            ledger.record(db, session, at, deadline, problem, loss)
            return True


def finalize(path: Path, cutoff: int, correlation_seconds: int, endpoint_path: Path | None = None,
             primary: Path | None = None) -> None:
    """Run detection before memory. Retry unfinished summaries on the next cycle."""
    analyze(path, cutoff, correlation_seconds)
    try:
        memory.refresh(path)
    except (sqlite3.Error, ValueError, OverflowError) as exc:
        LOG.error("Memory refresh deferred (%s)", type(exc).__name__)
        return
    ml = {}
    try:
        ml = anomaly.report(path, publish=True)
    except (sqlite3.Error, ValueError, OverflowError, KeyError, TypeError, IndexError, OSError) as exc:
        LOG.error("Anomaly scoring deferred (%s)", type(exc).__name__)
    try:
        extended = slow.run(path, endpoint_path, ml)
    except (sqlite3.Error, ValueError, OverflowError, KeyError, TypeError, IndexError, OSError) as exc:
        LOG.error("Extended analysis deferred (%s)", type(exc).__name__)
        return
    try:
        if extended:
            incidents.refresh(path, endpoint_path, primary, ml, extended)
    except (sqlite3.Error, ValueError, OverflowError, KeyError, TypeError, IndexError, OSError) as exc:
        LOG.error("Incident correlation deferred (%s)", type(exc).__name__)
        return
    if extended:
        try:
            forecast_v2.refresh(path)
        except (sqlite3.Error,ValueError,OverflowError,KeyError,TypeError,IndexError,OSError) as exc:
            LOG.error("Session forecast deferred (%s)",type(exc).__name__)


def collect(settings: Settings, *, automatic: bool = False) -> None:
    """Collect network metadata and schedule serialized analysis off the sampling thread."""
    from netsentry.capture import run_capture
    config = settings.learning
    path = ledger.location(settings)
    if automatic and not path.is_file():
        return
    ledger.initialize(path)
    memory.initialize(path)
    tuning.configure(settings.detection.thresholds)
    session = claim(path, settings, automatic=automatic)
    if session is None:
        return
    started = ledger.now_ms()
    stop = Event()
    reason = "interrupted"
    interval = config.sample_seconds
    capture = replace(settings.capture, enabled=True, interface=config.interface)
    LOG.info("Passive learning session %d started on %s", session, config.interface)
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            worker = pool.submit(run_capture, capture, path, stop, network_only=True)
            task = None
            next_analysis = next_compact = 0
            try:
                while True:
                    tick = monotonic()
                    if worker.done():
                        worker.result()
                        raise RuntimeError("Capture stopped unexpectedly")
                    if task and task.done():
                        task.result()
                        task = None
                    if shutil.disk_usage(path.parent).free < config.reserve_mb*1024**2:
                        reason = "disk_reserve"
                        break
                    if not sample(path, session, started, settings, interval*2000+1000):
                        reason = "paused"
                        break
                    now = ledger.now_ms()
                    if task is None and now >= next_analysis:
                        cutoff = now-max(20_000, (settings.correlation.window_seconds+10)*1000)
                        task = pool.submit(finalize, path, cutoff, settings.correlation.window_seconds,
                                           endpoint.location(settings), settings.database.path)
                        next_analysis = now+30_000
                    elif task is None and now >= next_compact:
                        task = pool.submit(compact, path, now)
                        next_compact = now+ledger.HOUR
                    if now-started >= ledger.MINUTE:
                        with connect(path, read_only=True) as db:
                            total = db.execute("SELECT SUM(observed_ms) FROM learning_minutes").fetchone()[0] or 0
                        if total >= config.target_days * 24 * ledger.HOUR:
                            reason = "target_reached"
                            break
                    stop.wait(max(0, interval-(monotonic()-tick)))
            except KeyboardInterrupt:
                reason = "paused"
            finally:
                stop.set()
                stats = worker.result()
                if task:
                    task.result()
                with connect(path) as db:
                    recorded = ledger.state(db)["loss"]
                    final = (stats.driver_drops or 0)+stats.queue_drops+stats.malformed_packets+stats.disconnects
                    if final > recorded:
                        db.execute("UPDATE learning_minutes SET issue='capture_loss' WHERE minute+60000>?",
                                   (ledger.now_ms()-20_000,))
                finalize(path, ledger.now_ms(), settings.correlation.window_seconds, endpoint.location(settings),
                         settings.database.path)
    finally:
        with connect(path) as db, write_transaction(db):
            db.execute("UPDATE learning_sessions SET ended_ms=?,reason=? WHERE id=?",
                       (ledger.now_ms(), reason, session))
            db.execute("""UPDATE learning_state SET reason=?,wanted=CASE WHEN ?='interrupted'
                    THEN wanted ELSE 0 END WHERE session=?""", (reason, reason, session))
        LOG.info("Session %d ended (%s)", session, reason)


def main(argv: list[str] | None = None) -> int:
    """Explicit start/resume runs in the foreground. A worker resumes only if requested."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("start","pause","resume","worker","status","periods","review",
                                            "export","memory","slow","incidents","close-incident","risk"))
    parser.add_argument("--incident-id", type=int)
    parser.add_argument("--history", action="store_true")
    parser.add_argument("--resolution", choices=incidents.CLOSURES)
    parser.add_argument("--scope", choices=memory.SCOPES, default="network")
    parser.add_argument("--subject", help="Application or ledger-local identity from a memory report")
    parser.add_argument("--config", type=Path)
    parser.add_argument("--start-ms", type=int)
    parser.add_argument("--end-ms", type=int)
    parser.add_argument("--verdict", choices=("normal","exclude","pending"))
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        settings = load_settings(args.config)
        path = ledger.location(settings)
        if args.command in ("start","resume","worker"):
            collect(settings, automatic=args.command == "worker")
        elif not path.is_file():
            print("Learning has not started.")
            return 1
        elif args.command == "pause":
            with connect(path) as db:
                db.execute("UPDATE learning_state SET wanted=0")
            print("Pause requested. The collector will drain its queues.")
        elif args.command == "review":
            if None in (args.start_ms, args.end_ms, args.verdict):
                parser.error("Review needs --start-ms, --end-ms and --verdict")
            print("Minutes reviewed", ledger.review(path, args.start_ms, args.end_ms, args.verdict))
        elif args.command == "export":
            print(ledger.export(path))
        elif args.command == "periods":
            print(json.dumps(ledger.periods(path), indent=2))
        elif args.command == "incidents":
            print(json.dumps(incidents.report(path, args.incident_id, history=args.history), indent=2))
        elif args.command == "risk":
            from netsentry import advanced_risk
            print(json.dumps(advanced_risk.report(settings, args.incident_id), indent=2))
        elif args.command == "close-incident":
            if not args.incident_id or not args.resolution:
                parser.error("Closure requires --incident-id and --resolution")
            incidents.close(path, args.incident_id, args.resolution)
            print("Incident closed", args.incident_id)
        elif args.command == "memory":
            print(json.dumps(memory.report(path, args.scope, args.subject), indent=2))
        elif args.command == "slow":
            print(json.dumps(slow.report(path, endpoint.location(settings), end_ms=args.end_ms,
                                         thresholds=settings.detection.thresholds), indent=2))
        else:
            print(json.dumps(ledger.report(path, settings.learning.target_days), indent=2))
    except (ValueError, OSError, sqlite3.Error, RuntimeError, psutil.Error, SettingsError) as exc:
        LOG.error("Learning stopped (%s) %s", type(exc).__name__, exc)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
