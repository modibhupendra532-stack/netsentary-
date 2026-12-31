"""Session-bound synchronization and isolated fleet capacity evaluation."""

import logging
import math
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from . import fleet, fleet_analysis, learning, supervisor
from .database import connect
from .settings import Settings

LOG = logging.getLogger(__name__)


def stop(primary: Path) -> None:
    """Revoke only this session's fleet worker lease."""
    if fleet.location(primary).is_file():
        with connect(fleet.location(primary)) as db:
            db.execute("DELETE FROM fleet_worker")


def watch(cfg: Settings) -> dict:
    """Follow the local supervisor. Never enable startup or restart any collector."""
    primary = cfg.database.path
    fleet.initialize(primary)
    owner = uuid4().hex
    path = fleet.location(primary)
    with connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        now = learning.now_ms()
        db.execute("DELETE FROM fleet_worker WHERE heartbeat<?",(now-120000,))
        if db.execute("SELECT 1 FROM fleet_worker").fetchone():
            raise RuntimeError("Fleet watch already running")
        db.execute("INSERT INTO fleet_worker VALUES(1,?,?,'starting')",(owner,now))
    try:
        while True:
            service = supervisor.follow_status(supervisor.location(cfg))
            if service["state"]!="running":
                break
            state = "waiting"
            if service["detail"].get("learning")=="running":
                try:
                    fleet.ingest(primary,fleet.snapshot(cfg,10),local=True)
                    state = "running"
                except (ValueError, OSError, sqlite3.Error, KeyError, TypeError) as exc:
                    LOG.warning("Fleet snapshot unavailable (%s)",type(exc).__name__)
                    state = "unavailable"
            with connect(path) as db:
                if not db.execute("UPDATE fleet_worker SET heartbeat=?,state=? WHERE owner=?",
                                  (learning.now_ms(),state,owner)).rowcount:
                    break
            time.sleep(30)
            with connect(path,read_only=True) as db:
                if not db.execute("SELECT 1 FROM fleet_worker WHERE owner=?",(owner,)).fetchone():
                    break
    finally:
        with connect(path) as db:
            db.execute("DELETE FROM fleet_worker WHERE owner=?",(owner,))
    return dict(worker="stopped")


def evaluate(cfg: Settings, devices: int = fleet.MAX_DEVICES) -> dict:
    """Measure serial SQLite ingestion using replicated aggregate counts in a disposable ledger."""
    if type(devices) is not int or not 2<=devices<=fleet.MAX_DEVICES:
        raise ValueError("Select 2 to 100 devices")
    sample = fleet.snapshot(cfg,60)
    sample["minutes"] = [dict(r,stages=[],coverage="not_configured",hits=[]) for r in sample["minutes"]]
    timings = []
    with TemporaryDirectory(prefix="netsentry-scale-") as directory:
        primary = Path(directory)/"scale.db"
        local = fleet.initialize(primary)
        for i in range(devices):
            doc = dict(sample,node=uuid4().hex if i else local)
            before = time.perf_counter()
            receipt = fleet.ingest(primary,doc,local=i==0,enroll=True)
            timings.append((time.perf_counter()-before)*1000)
            if receipt["added"]!=len(sample["minutes"]):
                raise RuntimeError("Incomplete benchmark ingest")
        if fleet.ingest(primary,doc)["unchanged"]!=len(doc["minutes"]):
            raise RuntimeError("Replay was not idempotent")
        before = time.perf_counter()
        view = fleet_analysis.report(primary,120)
        latency = (time.perf_counter()-before)*1000
        total = devices*len(sample["minutes"])
        if len(view["nodes"])!=devices or sum(r["minutes"] for r in view["nodes"])!=total:
            raise RuntimeError("Report reconciliation failed")
        if devices==fleet.MAX_DEVICES:
            try:
                fleet.ingest(primary,dict(sample,node=uuid4().hex),enroll=True)
            except ValueError as exc:
                if str(exc)!="Fleet capacity reached":
                    raise
            else:
                raise RuntimeError("Missing capacity limit")
        return dict(method="serial_replicated_counts",physical_sources=1,logical_nodes=devices,
                    rows=total,ingest_ms=round(sum(timings),2),
                    p95_ms=round(sorted(timings)[math.ceil(.95*devices)-1],2),
                    report_ms=round(latency,2),database_bytes=fleet.location(primary).stat().st_size,
                    capacity_checked=devices==fleet.MAX_DEVICES,replay_verified=True)
