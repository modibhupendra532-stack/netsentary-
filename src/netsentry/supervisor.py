"""Current-user supervision for requested passive collectors and daily maintenance."""

from collections import deque
import json
import logging
import os
from pathlib import Path
import signal
import sqlite3
import subprocess
import sys
from threading import Event
import time

import psutil

from . import audit_guard, endpoint, indicators, learning, monitoring_status, recovery
from .database import connect
from .settings import Settings

LOG = logging.getLogger(__name__)
ROOT = Path(__file__).resolve().parents[2]
DAY = 86_400_000
MAX_STARTS = 4
POLL = 10


def location(cfg: Settings) -> Path:
    """Separate operational status from telemetry and credential verifiers."""
    path = cfg.database.path.with_name(cfg.database.path.name+".supervisor.db")
    if path.is_symlink():
        raise ValueError("Unsafe supervisor state")
    return path


def alive(pid: int | None, birth: float | None) -> bool:
    """Refuse to take over a live process or an inaccessible process."""
    if not pid:
        return False
    try:
        return psutil.Process(pid).create_time()==birth
    except psutil.NoSuchProcess:
        return False
    except psutil.AccessDenied:
        return True


def claim(path: Path) -> None:
    """Acquire a singleton lease for this configuration, including after a crash."""
    path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS service(id INTEGER PRIMARY KEY, pid INTEGER, birth REAL,
            stopped INTEGER, heartbeat INTEGER, detail TEXT)""")
        db.execute("CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY, at_ms INTEGER, detail TEXT)")
        row = db.execute("SELECT pid,birth FROM service WHERE id=1").fetchone()
        if row and alive(*row):
            raise RuntimeError("Supervisor already running")
        db.execute("INSERT OR REPLACE INTO service VALUES(1,?,?,0,?,?)",
                   (os.getpid(),psutil.Process().create_time(),learning.now_ms(),'{}'))


def status(path: Path) -> dict:
    """Expose only bounded health transitions and current supervisor state."""
    if not path.is_file():
        return {"state":"not_started"}
    with connect(path,read_only=True) as db:
        row = db.execute("SELECT * FROM service WHERE id=1").fetchone()
        if not row:
            return {"state":"not_started"}
        history = [dict(at_ms=r[0],detail=json.loads(r[1])) for r in db.execute(
            "SELECT at_ms,detail FROM history ORDER BY id DESC LIMIT 20")]
    state = "stopped" if row["stopped"] else "running"
    if not row["stopped"] and not 0<=learning.now_ms()-row["heartbeat"]<=60_000:
        state = "stale"
    return dict(state=state,at_ms=row["heartbeat"],detail=json.loads(row["detail"]),history=history)


def follow_status(path: Path) -> dict:
    """Give an existing supervisor two polls to refresh after a long scheduling gap."""
    result = status(path)
    for _ in range(2):
        if result["state"] != "stale":
            break
        time.sleep(POLL)
        result = status(path)
    return result


def stop(path: Path) -> None:
    """Ask the supervisor to drain its own children. Leave pre-existing workers alone."""
    if path.is_file():
        with connect(path) as db:
            db.execute("UPDATE service SET stopped=1 WHERE id=1")


def _record(path: Path, detail: dict) -> bool:
    encoded = json.dumps(detail,sort_keys=True)
    now = learning.now_ms()
    with connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute("SELECT stopped,detail FROM service WHERE id=1 AND pid=?",(os.getpid(),)).fetchone()
        if not row or row[0]:
            return False
        if row[1]!=encoded:
            db.execute("INSERT INTO history(at_ms,detail) VALUES(?,?)",(now,encoded))
            db.execute("DELETE FROM history WHERE id<=(SELECT MAX(id)-256 FROM history)")
        db.execute("UPDATE service SET heartbeat=?,detail=? WHERE id=1",(now,encoded))
    return True


def worker(cfg: Settings, name: str) -> str:
    """Only restart interrupted or previously requested workers with no live owner."""
    network = name=="learning"
    path = learning.location(cfg) if network else endpoint.location(cfg)
    if not path.is_file():
        return "not_started"
    sql = ("""SELECT wanted,s.reason,collector_pid,birth,last_ms FROM learning_state s
              LEFT JOIN learning_sessions l ON l.id=s.session WHERE s.id=1""" if network else
           "SELECT wanted,status,pid,birth,last_ms FROM endpoint_control WHERE id=1")
    with connect(path,read_only=True) as db:
        row = db.execute(sql).fetchone()
    if not row:
        return "unavailable"
    if not row[0]:
        return "paused"
    if alive(row[2],row[3]):
        # Ownership protects against duplicate launches. It does not prove progress.
        health = (monitoring_status._learning(path, None, False) if network else
                  monitoring_status._endpoint(path, None))
        state = health["status"]
        if state == ("ok" if network else "running"):
            return "running"
        # A recorded reason must never be interpreted as a launch instruction.
        return state if state and state not in ("restart", "running") else "unavailable"
    if row[4] and 0 <= learning.now_ms()-row[4] <= (30_000 if network else max(60_000,3000*cfg.endpoint.poll_seconds)):
        return "recent"
    return "restart"


def reserve_start(attempts: deque, now: float) -> bool:
    """Limit restarts to four per rolling hour with increasing backoff."""
    while attempts and now-attempts[0]>=3600:
        attempts.popleft()
    if len(attempts)>=MAX_STARTS or (attempts and now-attempts[-1]<15*2**(len(attempts)-1)):
        return False
    attempts.append(now)
    return True


def _launch(args: list[str], config: Path) -> subprocess.Popen:
    """Start a known project script without a shell or input prompts."""
    env = os.environ.copy()
    env.update(NETSENTRY_CONFIG=str(config), OMP_NUM_THREADS="1",OPENBLAS_NUM_THREADS="1",MKL_NUM_THREADS="1")
    return subprocess.Popen([sys.executable,*args],cwd=ROOT,env=env,stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                            creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))


def _drain(cfg: Settings, children: dict) -> None:
    """Request a normal ledger shutdown only for workers we started."""
    for name,proc in children.items():
        if proc.poll() is not None or name=="backup":
            continue
        try:
            # Windows virtual environments can put a launcher in front of Python.
            owners = [proc.pid,*[child.pid for child in psutil.Process(proc.pid).children()]]
            if name=="learning":
                with connect(learning.location(cfg)) as db:
                    db.executemany("""UPDATE learning_state SET wanted=0 WHERE session IN
                        (SELECT id FROM learning_sessions WHERE collector_pid=?)""",[(p,) for p in owners])
            else:
                with connect(endpoint.location(cfg)) as db:
                    db.executemany("UPDATE endpoint_control SET wanted=0 WHERE pid=?",[(p,) for p in owners])
        except (OSError,sqlite3.Error,psutil.Error):
            LOG.warning("Unable to request %s shutdown",name)
    for name,proc in children.items():
        try:
            proc.wait(timeout=60 if name!="backup" else 300)
        except subprocess.TimeoutExpired:
            LOG.warning("Still draining %s",name)


def run(cfg: Settings, config: Path, event: Event | None = None) -> None:
    """Maintain passive monitoring, verify audit history and launch due backups."""
    path = location(cfg)
    stopping = event or Event()
    if event is None:
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig,lambda *_: stopping.set())
    claim(path)
    attempts = {name:deque() for name in ("learning","endpoint","backup")}
    children = {}
    detail = {}
    next_check = 0.
    next_review = 0.
    try:
        while not stopping.is_set():
            if not _record(path,detail):
                break
            for name,args in (("learning",["scripts/learn.py","worker"]),("endpoint",["scripts/endpoint.py","worker"])):
                try:
                    state = worker(cfg,name)
                    if state=="restart" and (name not in children or children[name].poll() is not None):
                        state = "backoff"
                        if reserve_start(attempts[name],time.monotonic()):
                            children[name] = _launch(args,config)
                            state = "starting"
                    detail[name] = state
                except (ValueError,OSError,sqlite3.Error,psutil.Error):
                    detail[name] = "unavailable"
            if time.monotonic() >= next_review:
                next_review = time.monotonic()+30
                if "running" in (detail.get("endpoint"), detail.get("learning")):
                    try:
                        coverage = indicators.collect(cfg)
                        detail["indicators"] = ("running" if coverage["network"] == coverage["host"] == "ok"
                                                else "partial")
                    except (ValueError, OSError, sqlite3.Error, TypeError, KeyError) as exc:
                        LOG.warning("Review poll unavailable (%s)", type(exc).__name__)
                        detail["indicators"] = "unavailable"
                else:
                    detail["indicators"] = "idle"
            if "backup" in children:
                code = children["backup"].poll()
                if code is not None:
                    detail["backup"] = "failed" if code else "verified"
                    del children["backup"]
            if time.monotonic()>=next_check:
                next_check = time.monotonic()+60
                try:
                    detail["audit"] = audit_guard.check(cfg,extend=True)["status"]
                except (OSError,ValueError,sqlite3.Error):
                    detail["audit"] = "unavailable"
                try:
                    latest = recovery.latest(cfg)
                    if "backup" not in children:
                        if latest and 0<=learning.now_ms()-latest["created_ms"]<DAY:
                            detail["backup"] = "verified"
                        elif detail["audit"]!="ok":
                            detail["backup"] = "audit_hold"
                        elif reserve_start(attempts["backup"],time.monotonic()):
                            children["backup"] = _launch(["scripts/operations.py","backup","--scheduled"],config)
                            detail["backup"] = "running"
                        else:
                            detail["backup"] = "backoff"
                except (OSError,ValueError,sqlite3.Error):
                    detail["backup"] = "unavailable"
            _record(path,detail)
            stopping.wait(POLL)
    finally:
        _drain(cfg,children)
        with connect(path) as db:
            db.execute("UPDATE service SET stopped=1,pid=NULL WHERE id=1 AND pid=?",(os.getpid(),))
