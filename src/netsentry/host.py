"""Poll local process, Internet socket and network counter metadata with psutil."""

import logging
import sqlite3
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event, Thread
from typing import Protocol

import psutil

from .database import connect
from .health import Heartbeat
from .settings import HostSettings
from .storage import HostEvent, NetworkCounters, ProcessEvent, store_host_events


LOG = logging.getLogger(__name__)
# A poll emits a few hundred rows, so this absorbs minutes of SQLite lock waits instead of dropping.
QUEUE_CAPACITY = 50_000
BATCH_SIZE = 128
_PROCESS_FIELDS = ("name", "exe", "username", "ppid", "create_time", "cpu_times", "memory_info")
_DENIED = object()
_PROTOCOLS = {socket.SOCK_STREAM: "TCP", socket.SOCK_DGRAM: "UDP"}


class _InetSocket(Protocol):
    """Fields shared by psutil's system-wide and per-process socket records."""

    family: int
    type: int
    laddr: tuple
    raddr: tuple
    status: str


class HostError(RuntimeError):
    """A collector failure with a message safe for logs and the terminal."""


@dataclass
class HostStats:
    """Committed event counts and collection exceptions for this run."""

    polls: int = 0
    processes: int = 0
    sockets: int = 0
    counters: int = 0
    queue_drops: int = 0
    restricted: int = 0
    vanished: int = 0
    read_errors: int = 0


def _now_ms() -> int:
    return time.time_ns() // 1_000_000


class _Sampler:
    """Maintain CPU baselines for live process identities across polls."""

    def __init__(self, events: Queue[HostEvent], stats: HostStats) -> None:
        self.events = events
        self.stats = stats
        self.cpu: dict[tuple[int, float], tuple[float, float]] = {}

    def emit(self, event: HostEvent) -> None:
        """Drop the newest observation on overflow and keep the producer nonblocking."""
        try:
            self.events.put_nowait(event)
        except Full:
            self.stats.queue_drops += 1
            if self.stats.queue_drops == 1:
                LOG.warning("Host queue full. Dropping new observations.")

    def _process(self, proc: psutil.Process, next_cpu: dict[tuple[int, float], tuple[float, float]]) -> ProcessEvent:
        """Read allowlisted attributes and derive CPU usage from two samples of the same PID and start time."""
        info = proc.as_dict(attrs=_PROCESS_FIELDS, ad_value=_DENIED)
        if any(value is _DENIED for value in info.values()):
            self.stats.restricted += 1
            info = {key: None if value is _DENIED else value for key, value in info.items()}
        started, times, memory = info["create_time"], info["cpu_times"], info["memory_info"]
        cpu_percent = None
        if started is not None and times is not None:
            key = (proc.pid, started)
            now = time.monotonic()
            used = times.user + times.system
            previous = self.cpu.get(key)
            if previous is not None:
                previous_time, previous_used = previous
                if now > previous_time and used >= previous_used:
                    cpu_percent = round(100 * (used - previous_used) / (now - previous_time), 2)
            next_cpu[key] = (now, used)
        return ProcessEvent(
            _now_ms(), proc.pid, int(started * 1000) if started is not None else None,
            info["ppid"], info["name"], info["exe"], info["username"], cpu_percent,
            memory.rss if memory is not None else None,
        )

    def _socket(self, conn: _InetSocket, observed: int, pid: int | None, start: int | None) -> None:
        """Emit one IPv4/IPv6 socket, preserving unconnected endpoints as NULL."""
        if conn.family not in (socket.AF_INET, socket.AF_INET6) or conn.type not in _PROTOCOLS:
            return
        local, remote = conn.laddr, conn.raddr
        self.emit(ProcessEvent(
            observed, pid, start, protocol=_PROTOCOLS[conn.type],
            local_ip=local[0] if local else None, local_port=local[1] if local else None,
            remote_ip=remote[0] if remote else None, remote_port=remote[1] if remote else None,
            socket_status=conn.status,
        ))

    def poll(self, stop: Event) -> None:
        """Sample host totals, processes and sockets once, retaining available fields on access errors."""
        try:
            counters = psutil.net_io_counters()
            if counters is not None:
                self.emit(NetworkCounters(_now_ms(), counters.bytes_sent, counters.bytes_recv,
                                          counters.packets_sent, counters.packets_recv))
        except (psutil.AccessDenied, PermissionError):
            self.stats.restricted += 1
        except OSError:
            self.stats.read_errors += 1

        sockets_at = _now_ms()
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError):
            self.stats.restricted += 1
            connections = None  # Fall back to sockets owned by processes we can inspect.
        except OSError:
            self.stats.read_errors += 1
            connections = None

        starts: dict[int, int] = {}
        next_cpu: dict[tuple[int, float], tuple[float, float]] = {}
        try:
            pids = psutil.pids()
        except (psutil.AccessDenied, PermissionError):
            self.stats.restricted += 1
            pids = []
        except OSError:
            self.stats.read_errors += 1
            pids = []

        for pid in pids:
            if stop.is_set():
                return
            try:
                process = psutil.Process(pid)
                event = self._process(process, next_cpu)
                if not process.is_running():
                    self.stats.vanished += 1
                    continue
                self.emit(event)
                if event.process_start_ms is not None and event.process_start_ms < sockets_at:
                    starts[pid] = event.process_start_ms
                if connections is None:
                    when = _now_ms()
                    owned = process.net_connections(kind="inet")
                    if process.is_running():
                        for conn in owned:
                            self._socket(conn, when, pid, event.process_start_ms)
            except (psutil.NoSuchProcess, ProcessLookupError, FileNotFoundError):
                self.stats.vanished += 1
            except (psutil.AccessDenied, PermissionError):
                self.stats.restricted += 1
            except OSError:
                self.stats.read_errors += 1
        self.cpu = next_cpu

        if connections is not None:
            for conn in connections:
                if stop.is_set():
                    return
                self._socket(conn, sockets_at, conn.pid, starts.get(conn.pid))
        self.stats.polls += 1


def _write(events: Queue[HostEvent], path: Path, host: str, stats: HostStats,
           finished: Event, failed: Event, stop: Event) -> None:
    """Write bounded batches until the producer has stopped and its queue is empty."""
    try:
        with connect(path) as db:
            while not (finished.is_set() and events.empty()):
                batch: list[HostEvent] = []
                deadline = time.monotonic() + 0.2
                while len(batch) < BATCH_SIZE:
                    try:
                        if finished.is_set():
                            batch.append(events.get_nowait())
                        else:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                break
                            batch.append(events.get(timeout=remaining))
                    except Empty:
                        break
                if batch:
                    for attempt in range(60):
                        try:
                            store_host_events(db, host, batch)
                            break
                        except sqlite3.OperationalError as exc:
                            if "locked" not in str(exc).lower() or attempt == 59:
                                raise
                            LOG.warning("SQLite busy. Retrying host telemetry batch")
                            time.sleep(1)
                    time.sleep(0.002)  # Let a waiting writer take the lock before the next batch.
                    for event in batch:
                        if isinstance(event, NetworkCounters):
                            stats.counters += 1
                        elif event.protocol is None:
                            stats.processes += 1
                        else:
                            stats.sockets += 1
    except Exception:
        failed.set()
        stop.set()
        LOG.error("Host telemetry writer failed. Check SQLite access and disk space.")


def run_host(settings: HostSettings, database_path: Path, stop_event: Event | None = None) -> HostStats:
    """Poll at the configured interval and drain accepted observations on shutdown."""
    if settings.interval_seconds <= 0:
        raise HostError("Host polling interval must be positive.")
    stop = stop_event if stop_event is not None else Event()
    events: Queue[HostEvent] = Queue(maxsize=QUEUE_CAPACITY)
    stats = HostStats()
    sampler = _Sampler(events, stats)
    finished, failed = Event(), Event()
    writer = Thread(target=_write, name="netsentry-host-sqlite",
                    args=(events, database_path, socket.gethostname(), stats, finished, failed, stop))
    writer.start()
    heartbeat = Heartbeat(database_path, "host_collector")
    heartbeat.start()
    try:
        LOG.info("Live host telemetry started")
        while not stop.is_set():
            started = time.monotonic()
            sampler.poll(stop)
            stop.wait(max(0, settings.interval_seconds - (time.monotonic() - started)))
    except KeyboardInterrupt:
        pass
    except Exception:
        raise HostError("Host telemetry polling failed.") from None
    finally:
        finished.set()
        try:
            writer.join()
        finally:
            heartbeat.stop()
    if failed.is_set():
        raise HostError("Host telemetry could not commit all accepted events.")
    return stats
