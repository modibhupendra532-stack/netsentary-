"""Poll local process, Internet socket and network counter metadata with psutil."""

import logging
import sqlite3
import socket
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event, Thread
from typing import Protocol

import psutil

from .database import connect
from .health import Heartbeat
from .settings import HostSettings
from .storage import HostEvent, NetworkCounters, ProcessEvent, ProcessLifecycle, store_host_events


LOG = logging.getLogger(__name__)
# A poll emits a few hundred rows, so this absorbs minutes of SQLite lock waits instead of dropping.
QUEUE_CAPACITY = 50_000
BATCH_SIZE = 128
_PROCESS_FIELDS = ("name", "exe", "ppid", "create_time", "cpu_times", "memory_info")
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
    discovery_polls: int = 0
    lifecycle_events: int = 0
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

    def __init__(self, events: Queue[HostEvent], stats: HostStats, slices: int = 1) -> None:
        self.events = events
        self.stats = stats
        self.cpu: dict[tuple[int, float], tuple[float, float]] = {}
        self.active: dict[int, ProcessLifecycle] = {}
        self.connected: set[tuple] = set()
        self.baseline_ms: int | None = None
        self.slices = max(1, slices)
        self.pending: deque[int] = deque()
        self.slice_size = 0
        self.parents: dict[int, int] | None = None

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
        fields = _PROCESS_FIELDS if self.parents is None else tuple(k for k in _PROCESS_FIELDS if k != "ppid")
        info = proc.as_dict(attrs=fields, ad_value=_DENIED)
        if self.parents is not None:
            info["ppid"] = self.parents.get(proc.pid)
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
            info["ppid"], info["name"], info["exe"], None, cpu_percent,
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

    def _transitions(self, observed: int, present: set[int], samples: dict[int, ProcessEvent]) -> None:
        """Infer exits only from a complete PID list or a verified replacement birth."""
        for pid, previous in list(self.active.items()):
            sample = samples.get(pid)
            if pid not in present or (sample and sample.process_start_ms is not None
                                      and sample.process_start_ms <= sample.observed_at_ms
                                      and sample.process_start_ms != previous.process_start_ms):
                ended = sample.observed_at_ms if sample is not None else observed
                self.emit(previous._replace(observed_at_ms=ended, event_type="terminated"))
                del self.active[pid]
        for pid, sample in samples.items():
            start = sample.process_start_ms
            if pid <= 0 or start is None or start > sample.observed_at_ms or pid in self.active:
                continue
            parent = samples.get(sample.parent_pid)
            birth = parent.process_start_ms if parent else None
            if birth is not None and (birth >= start or sample.parent_pid == pid):
                birth = None
            kind = "baseline" if self.baseline_ms is None else (
                "created" if start > self.baseline_ms else "discovered")
            transition = ProcessLifecycle(sample.observed_at_ms, pid, start, kind,
                                          sample.parent_pid, birth, sample.process_name)
            self.active[pid] = transition
            self.emit(transition)
        if self.baseline_ms is None:
            self.baseline_ms = observed

    def _counters(self) -> None:
        """Collect system totals only on the regular snapshot schedule."""
        try:
            counters = psutil.net_io_counters()
            if counters is not None:
                self.emit(NetworkCounters(_now_ms(), counters.bytes_sent, counters.bytes_recv,
                                          counters.packets_sent, counters.packets_recv))
        except (psutil.AccessDenied, PermissionError):
            self.stats.restricted += 1
        except OSError:
            self.stats.read_errors += 1

    def poll(self, stop: Event, *, discovery: bool = False) -> None:
        """Between full polls sample new processes and owners of newly connected sockets."""
        if not discovery:
            self._counters()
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
        samples: dict[int, ProcessEvent] = {}
        try:
            pids = set(psutil.pids())
            if not pids:
                # The collector itself is running. An empty enumeration is incomplete.
                self.stats.read_errors += 1
                return
        except (psutil.AccessDenied, PermissionError):
            self.stats.restricted += 1
            return
        except OSError:
            self.stats.read_errors += 1
            return

        # Windows psutil otherwise enumerates the entire process table for each ppid().
        # Keep the public per-process fallback for versions without the bulk helper.
        self.parents = None
        parent_map = getattr(psutil, "_ppid_map", None)
        if psutil.WINDOWS and callable(parent_map):
            try:
                self.parents = parent_map()
            except (psutil.Error, OSError):
                self.stats.read_errors += 1
        selected = pids - self.active.keys()
        selected.discard(0)
        if self.parents is not None:
            selected.update({self.parents.get(pid) for pid in selected} & (pids - {0}))
        if connections is not None:
            connected = {(c.pid, c.family, c.type, tuple(c.laddr), tuple(c.raddr))
                         for c in connections if c.pid and c.laddr and c.raddr
                         and c.status not in ("TIME_WAIT", "CLOSE", "CLOSED", "DELETE_TCB")}
            if discovery:
                changed = {key[0] for key in connected - self.connected}
                selected.update(pids & changed)
            else:
                selected.update(pids.intersection(c.pid for c in connections if c.pid))
            self.connected = connected
        elif not discovery:
            selected = pids.copy()  # Per-process socket fallback needs the full list.
        # Spread expensive CPU and memory refreshes over this cycle. Network owners
        # still get a snapshot with their sockets, and new PIDs never wait in line.
        if not discovery:
            self.pending = deque(sorted(pids - selected - {0}))
            self.slice_size = (len(self.pending) + self.slices - 1) // self.slices
        for _ in range(min(self.slice_size, len(self.pending))):
            pid = self.pending.popleft()
            if pid in pids:
                selected.add(pid)
        next_cpu = {k: v for k, v in self.cpu.items() if k[0] in pids and k[0] not in selected}
        todo = list(selected)
        while todo:
            pid = todo.pop()
            if stop.is_set():
                return
            try:
                process = psutil.Process(pid)
                event = self._process(process, next_cpu)
                if not process.is_running():
                    self.stats.vanished += 1
                    continue
                self.emit(event)
                samples[pid] = event
                # Verify the current parent independently, including on PID reuse and
                # platforms that only expose the public per-process parent lookup.
                previous = self.active.get(pid)
                if (event.parent_pid and event.parent_pid in pids and event.parent_pid not in selected
                        and (previous is None or previous.process_start_ms != event.process_start_ms)):
                    selected.add(event.parent_pid)
                    todo.append(event.parent_pid)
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
        if stop.is_set():
            return
        self._transitions(sockets_at, pids, samples)

        if connections is not None:
            for conn in connections:
                if stop.is_set():
                    return
                if not discovery or conn.pid in selected:
                    self._socket(conn, sockets_at, conn.pid, starts.get(conn.pid))
        if discovery:
            self.stats.discovery_polls += 1
        else:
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
                        elif isinstance(event, ProcessLifecycle):
                            stats.lifecycle_events += 1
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
    sampler = _Sampler(events, stats, settings.interval_seconds * 1000 // settings.discovery_interval_ms)
    finished, failed = Event(), Event()
    writer = Thread(target=_write, name="netsentry-host-sqlite",
                    args=(events, database_path, socket.gethostname(), stats, finished, failed, stop))
    writer.start()
    heartbeat = Heartbeat(database_path, "host_collector")
    heartbeat.start()
    try:
        LOG.info("Live host telemetry started")
        next_full = 0.0
        while not stop.is_set():
            started = time.monotonic()
            discovery = started < next_full
            if not discovery and sampler.pending:
                # A slow scan left work. Finish the cycle before starting another.
                discovery = True
            if not discovery:
                next_full = started + settings.interval_seconds
            sampler.poll(stop, discovery=discovery)
            deadline = started + settings.discovery_interval_ms / 1000
            if not sampler.pending:
                deadline = min(next_full, deadline)
            stop.wait(max(0, deadline - time.monotonic()))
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
