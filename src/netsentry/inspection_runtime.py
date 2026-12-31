"""Passive capture lifecycle, stored network metadata and aggregate-only reporting."""

from ctypes import byref, string_at
import json
import logging
import os
from pathlib import Path
import sqlite3
import sys
from time import monotonic, perf_counter_ns

import psutil

from . import inspection_signatures as signatures, learning, supervisor
from .database import connect
from .inspection import Engine
from .settings import Settings

LOG = logging.getLogger(__name__)
MAX_FRAME = 262144


def stored(cfg: Settings, minutes: int = 60, *, primary: bool = False) -> dict:
    """Inspect a bounded read-only metadata window ending at the latest saved observation."""
    if not 1 <= minutes <= 1440:
        raise ValueError("Window out of bounds")
    path = cfg.database.path if primary else learning.location(cfg)
    engine = Engine(signatures.active(cfg.database.path), set())
    start = monotonic()
    with connect(path,read_only=True) as db:
        db.execute("BEGIN")
        end = db.execute("SELECT max(last_seen_ms) FROM network_events").fetchone()[0]
        # Do not retrieve names, addresses, paths, file contents, process IDs or free text.
        columns = {r[1] for r in db.execute("PRAGMA table_info(network_events)")}
        optional = {"http_method":"http_method", "tls_sni":"length(tls_sni)",
                    "dns_query":"length(dns_query)", "dns_query_count":"dns_query_count",
                    "dns_response_count":"dns_response_count", "tcp_flags":"tcp_flags"}
        fields = ",".join(expr if name in columns else "NULL" for name,expr in optional.items())
        rows = db.execute(f"""SELECT protocol,direction,src_port,dst_port,packet_count,byte_count,
            {fields} FROM network_events WHERE last_seen_ms>? AND last_seen_ms<=?
            ORDER BY last_seen_ms,id""", ((end or 0)-minutes*60000, end))
        for row in rows:
            engine.stored(row)
    return dict(source="primary" if primary else "learning", window_minutes=minutes,
                end_ms=end, elapsed_seconds=monotonic()-start, **engine.summary())


def benchmark(primary: Path, count: int) -> dict:
    """Time an in-memory mix of short header fixtures. No file reads or packet transmission."""
    from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP

    if not 1 <= count <= 2000000:
        raise ValueError("Invalid benchmark size")
    local = "192.0.2.1"
    engine = Engine(signatures.active(primary), {local})
    base = Ether(src="02:00:00:00:00:01",dst="02:00:00:00:00:02")/IP(src=local,dst="192.0.2.2")
    headers = []
    for i in range(128):
        common = dict(sport=40000+i)
        headers.extend([bytes(base/TCP(**common,dport=443,flags="A")),
                        bytes(base/UDP(**common,dport=53)/DNS(qd=DNSQR(qname="example.test"))),
                        bytes(base/TCP(**common,dport=80,flags="PA")/b"HEAD / HTTP/1.1\r\n\r\n"),
                        bytes(base/UDP(**common,dport=123))])
    start_ns = perf_counter_ns()
    for i in range(count):
        engine.inspect(headers[i % len(headers)], i//10)
    elapsed = (perf_counter_ns()-start_ns)/1_000_000_000
    if elapsed <= 0:
        raise RuntimeError("Insufficient timing resolution for benchmark")
    if engine.counts["ip"] != count or sum(engine.actions.values()) != count:
        raise RuntimeError("Benchmark accounting mismatch")
    return dict(source="in_memory", elapsed_seconds=elapsed, frames_per_second=count/elapsed,
                **engine.summary())


def status(primary: Path) -> dict:
    """Return a bounded published report. PID and creation time stay local."""
    path = signatures.location(primary)
    idle = {"state":"not_started"}
    if not path.is_file():
        return idle
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='inspection_live'").fetchone():
            return idle
        row = db.execute("SELECT state,at_ms,substr(body,1,65537) FROM inspection_live WHERE id=1").fetchone()
    if not row:
        return idle
    state, at, body = row
    if state in ("starting","running") and not 0 <= learning.now_ms()-at <= 30000:
        state = "stale"
    if len(body) > 65536:
        raise ValueError("Invalid status")
    return dict(state=state, at_ms=at, report=json.loads(body))


def _claim(primary: Path) -> tuple[int,float]:
    """Refuse duplicate listeners and PID reuse."""
    path = signatures.location(primary)
    path.parent.mkdir(exist_ok=True, parents=True)
    owner = (os.getpid(), psutil.Process().create_time())
    with connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS inspection_live(id INTEGER PRIMARY KEY CHECK(id=1),
            pid INTEGER,birth REAL,state TEXT,at_ms INTEGER,body TEXT,wanted INTEGER)""")
        existing = db.execute("SELECT pid,birth FROM inspection_live").fetchone()
        if existing and supervisor.alive(*existing):
            raise RuntimeError("Inspection worker already active")
        db.execute("INSERT OR REPLACE INTO inspection_live VALUES(1,?,?,'starting',?,'{}',1)",
                   (*owner,learning.now_ms()))
    return owner


def stop(primary: Path) -> None:
    """Stop the independent inspector only, preserving the other monitoring workers."""
    if status(primary)["state"] != "not_started":
        with connect(signatures.location(primary)) as db:
            db.execute("UPDATE inspection_live SET wanted=0 WHERE id=1")


def _publish(primary: Path, owner: tuple, state: str, summary: dict) -> bool:
    with connect(signatures.location(primary)) as db:
        db.execute("BEGIN IMMEDIATE")
        current = db.execute("SELECT wanted FROM inspection_live WHERE pid=? AND birth=?",owner).fetchone()
        if not current:
            return False
        keep = state == "running"
        db.execute("UPDATE inspection_live SET pid=?,birth=?,state=?,at_ms=?,body=? WHERE id=1",
                   (*(owner if keep else (None,None)),state,learning.now_ms(),
                    json.dumps(summary,allow_nan=False,separators=(",",":"))))
    return bool(current[0])


def _slice(listener, engine: Engine, until: float) -> None:
    """Drain without per-packet SQLite access, packet logging or a Scapy dissection tree."""
    fd = getattr(listener, "pcap_fd", None)
    native = sys.platform == "win32" and getattr(fd,"pcap",None)
    if native:
        from scapy.libs.winpcapy import pcap_next_ex
    while monotonic() < until and not listener.closed:
        if not getattr(fd, "remaining", False) and not listener.select([listener], max(0, until-monotonic())):
            return
        if native:
            result = pcap_next_ex(fd.pcap, byref(fd.header), byref(fd.pkt_data))
            fd.remaining = result > 0
            if result < 0:
                raise OSError("Capture ended")
            if not result:
                return
            header = fd.header.contents
            if not 0 < header.caplen <= min(header.len, MAX_FRAME):
                engine.counts["invalid_capture"] += 1
                continue
            if header.caplen < header.len:
                engine.counts["snap_truncated"] += 1
            at = header.ts.tv_sec*1000+header.ts.tv_usec//1000
            engine.inspect(string_at(fd.pkt_data, header.caplen), at)
        else:
            _, frame, stamp = listener.recv_raw()
            if frame is None:
                return
            engine.inspect(frame, int(stamp*1000))
            del frame


def live(cfg: Settings, seconds: int | None = None) -> dict:
    """Run alongside an existing supervisor, or for a bounded local measurement."""
    from . import capture

    if seconds is not None and not 1 <= seconds <= 3600:
        raise ValueError("Duration out of bounds")
    primary = cfg.database.path
    control = supervisor.location(cfg)
    def requested(*, attached: bool = False) -> bool:
        if seconds is not None:
            return True
        state = supervisor.follow_status(control)
        if state["state"] != "running":
            return False
        learning_state = state["detail"].get("learning")
        # An already attached listener is independent of the learning worker.
        # Preserve it through transient pulse loss, never across a pause or stop.
        return learning_state == "running" or (attached and learning_state in (
            "stale", "capture_unavailable", "sleep_or_stall", "recovering", "warming_up",
            "starting", "recent", "capture_loss", "host_unavailable", "backoff"))
    if not requested():
        raise ValueError("Active monitoring required")
    iface = capture._interface(cfg.learning.interface)
    engine = Engine(signatures.active(primary), capture._local_ips(iface))
    owner = _claim(primary)
    listener = None
    final, report = "failed", {}
    try:
        listener = iface.l2listen()(iface=iface, promisc=False)
        if getattr(listener,"LL",None) is not capture.Ether:
            raise ValueError("Ethernet framing required")
        buffer_size = capture._npcap_buffer(listener)
        start = monotonic()
        end = start+seconds if seconds else float("inf")
        due = 0.
        while not listener.closed:
            now = monotonic()
            if now >= due or now >= end:
                report = dict(source="live", elapsed_seconds=now-start, driver_drops=capture._driver_drops(listener),
                              buffer_bytes=buffer_size, **engine.summary())
                if now >= end or not requested(attached=True) or not _publish(primary,owner,"running",report):
                    final = "stopped"
                    break
                if capture._link_up(iface.name) is False:
                    raise OSError("Capture interface unavailable")
                engine.local = capture._local_ips(iface)
                selected = signatures.active(primary)
                if selected.digest != engine.bundle.digest:
                    engine = Engine(selected,engine.local)
                    start = now
                due = now+5
            _slice(listener,engine,min(end,now+.25))
        if final == "failed":
            raise OSError("Listener closed")
    except KeyboardInterrupt:
        final = "stopped"
    finally:
        try:
            if listener:
                listener.close()
        finally:
            _publish(primary, owner, final, report)
    return report


def platform_check() -> dict:
    """Probe the Windows filtering runtime without attempting to open or modify policy."""
    if sys.platform != "win32":
        return dict(platform="unsupported", enforcement=False)
    import ctypes
    result = dict(platform="windows", enforcement=False, service="unavailable", api=False)
    try:
        result["service"] = psutil.win_service_get("BFE").status()
        dll = ctypes.WinDLL("fwpuclnt.dll")
        result["api"] = all(hasattr(dll,name) for name in ("FwpmEngineOpen0","FwpmEngineClose0","FwpmFilterAdd0"))
    except (psutil.Error, OSError, AttributeError):
        LOG.warning("Windows filtering runtime unavailable")
    return result
