"""Passive Scapy capture. Only normalized metadata leaves the packet callback."""

import errno
import json
import logging
import re
import socket
import sqlite3
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass
from ipaddress import ip_address
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event, Lock, Thread
from time import monotonic, sleep

import psutil
from scapy.all import DNS, IP, IPv6, TCP, UDP, conf, sniff
from scapy.interfaces import NetworkInterface, resolve_iface
from scapy.layers.inet6 import IPv6ExtHdrFragment
from scapy.packet import Packet, Raw

from .database import connect
from .health import Heartbeat, record_heartbeat
from .settings import CaptureSettings
from .storage import Observation, store_observations
from .tracking import ConnectionTracker


LOG = logging.getLogger(__name__)
_METHODS = {b"GET", b"HEAD", b"POST", b"PUT", b"PATCH", b"DELETE", b"OPTIONS", b"CONNECT", b"TRACE"}
# Unknown URL segments can be credentials, reset tokens or file names.
_ROUTE_WORDS = frozenset(
    "api v1 v2 v3 health healthz ready readyz status ping metrics index index.html "
    "login logout auth users user account assets static search home dashboard".split()
)
_HOST_LABEL = re.compile(rb"[a-zA-Z0-9_-]{1,63}")
_PROTOCOL = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
_V6_OPTIONS = {0, 43, 44, 51, 60}


class CaptureError(RuntimeError):
    """An actionable capture failure safe to show in a terminal or log."""


@dataclass
class CaptureStats:
    """Counts collected from the producer and the single SQLite writer."""

    stored_packets: int = 0
    queue_drops: int = 0
    malformed_packets: int = 0
    received_packets: int = 0
    ignored_packets: int = 0
    duplicates: int = 0
    disconnects: int = 0
    reconnects: int = 0
    driver_drops: int | None = None


def _hostname(raw: bytes) -> str | None:
    """Allow only bounded DNS labels, excluding control characters and arbitrary text."""
    name = raw.removesuffix(b".")
    if not 0 < len(name) <= 253 or not all(_HOST_LABEL.fullmatch(label) for label in name.split(b".")):
        return None
    return name.decode("ascii").lower()


def _http_request(data: bytes) -> tuple[str | None, str | None]:
    """Read only HTTP/1 request-line metadata and retain a redacted origin path."""
    first_space = data.find(b" ", 0, 9)
    if first_space < 0 or data[:first_space] not in _METHODS:
        return None, None
    end = data.find(b"\r\n", first_space, 4096)
    if end < 0:
        return None, None
    target, sep, version = data[first_space + 1:end].partition(b" ")
    if not sep or version not in (b"HTTP/1.0", b"HTTP/1.1"):
        return None, None
    method = data[:first_space].decode("ascii")
    if target == b"*":
        return method, "*"
    # Authority-form and absolute-form can contain user information.
    if not target.startswith(b"/") or target.startswith(b"//"):
        return method, None
    route = re.split(rb"[?#]", target, maxsplit=1)[0]
    parts = route.split(b"/")
    if len(parts) > 32:
        return method, "/:redacted"
    safe = []
    for part in parts:
        word = part.decode("ascii") if part.isascii() else ""
        safe.append(word if not part or word in _ROUTE_WORDS else ":redacted")
    return method, "/".join(safe)


def _tls_name(data: bytes) -> str | None:
    """Read the SNI extension of a complete cleartext ClientHello in one TCP segment."""
    if len(data) < 44 or data[:2] != b"\x16\x03" or data[5] != 1:
        return None
    record_end = 5 + int.from_bytes(data[3:5], "big")
    end = 9 + int.from_bytes(data[6:9], "big")
    if not 44 <= end <= record_end <= min(len(data), 16389):
        return None
    pos = 44 + data[43]  # Skip the legacy version, random and session ID.
    for width in (2, 1):  # Cipher suites, then compression methods.
        if pos + width > end:
            return None
        pos += width + int.from_bytes(data[pos:pos + width], "big")
    if pos + 2 > end or pos + 2 + int.from_bytes(data[pos:pos + 2], "big") != end:
        return None
    pos += 2
    while pos + 4 <= end:
        kind = int.from_bytes(data[pos:pos + 2], "big")
        size = int.from_bytes(data[pos + 2:pos + 4], "big")
        pos += 4
        if pos + size > end:
            return None
        if kind == 0 and size >= 5:
            list_size = int.from_bytes(data[pos:pos + 2], "big")
            name_size = int.from_bytes(data[pos + 3:pos + 5], "big")
            if list_size == size - 2 and data[pos + 2] == 0 and 0 < name_size <= min(253, size - 5):
                return _hostname(data[pos + 5:pos + 5 + name_size])
            return None
        pos += size
    return None


def _observation(packet: Packet, local_ips: set[str], *, network_only: bool = False) -> Observation | None:
    """Extract the outer IP five-tuple without following tunnels or quoted ICMP packets."""
    layer = packet
    while layer and not isinstance(layer, (IP, IPv6)):
        layer = layer.payload
    if not layer:
        return None
    source, target = ip_address(layer.src), ip_address(layer.dst)
    source = getattr(source, "ipv4_mapped", None) or source
    target = getattr(target, "ipv4_mapped", None) or target
    src, dst = str(source), str(target)
    src_local = src in local_ips or source.is_loopback
    dst_local = dst in local_ips or target.is_loopback
    if src_local and dst_local:
        direction = "local"
    elif src_local:
        direction = "outbound"
    elif dst_local or target.is_multicast or dst == "255.255.255.255":
        direction = "inbound"
    else:
        direction = "unknown"

    transport = layer.payload
    if isinstance(layer, IP):
        proto = int(layer.proto)
        fragmented = bool(layer.frag)
    else:
        proto = int(layer.nh)
        fragmented = False
        while proto in _V6_OPTIONS and "nh" in transport.fields:
            proto = int(transport.nh)
            fragmented = isinstance(transport, IPv6ExtHdrFragment) and bool(transport.offset)
            transport = transport.payload
            if fragmented:
                break

    timestamp = int(packet.time * 1000)
    size = packet.wirelen if packet.wirelen is not None else len(packet.original)
    if not 0 <= timestamp < 2**63 or not 0 < size < 2**32:
        raise ValueError("invalid capture metadata")
    sport = dport = flags = query = method = path = sni = None
    questions = response_size = None
    seq = ack = None
    length = 0
    if not fragmented and proto in (6, 17):
        if not isinstance(transport, TCP if proto == 6 else UDP):
            raise ValueError("incomplete transport header")
        sport, dport = int(transport.sport), int(transport.dport)
        app = transport.payload
        if proto == 6:
            flags = int(transport.flags)
            seq, ack = int(transport.seq), int(transport.ack)
            # The dissected TCP segment excludes Ethernet padding.
            length = max(0, len(transport.original) - 4 * int(transport.dataofs or 5))
            data = b"" if network_only else app.original or (app.load if isinstance(app, Raw) else b"")
            if data:
                method, path = _http_request(data)
                sni = _tls_name(data)
        if not network_only and isinstance(app, DNS) and {sport, dport} & {53, 5353, 5355}:
            if not app.qr:
                questions = tuple(name for q in app.qd if (name := _hostname(q.qname)) is not None)
                query = questions[0] if questions else None
            else:
                # Measure the DNS message, excluding link, IP, transport and TCP length headers.
                size_hint = int(transport.len) - 8 if proto == 17 else app.length
                available = len(app.original) - (2 if proto == 6 else 0)
                if size_hint is not None and 12 <= size_hint <= available:
                    response_size = size_hint
    return Observation(timestamp, src, sport, dst, dport, _PROTOCOL.get(proto, str(proto)),
                       size, direction, flags, query, method, path, sni, questions, response_size,
                       seq, ack, length)


class _Duplicates:
    """Suppress exact timestamp/header matches across adapters only, after successful enqueue."""

    def __init__(self) -> None:
        self.seen: OrderedDict[tuple, set[str]] = OrderedDict()
        self.lock = Lock()

    def enqueue(self, packet: Packet, item: Observation, inbox: "_Inbox") -> bool:
        """Avoid conflating retransmissions or repeated packets from the same interface."""
        if item.src_port is None or item.direction not in ("inbound", "outbound"):
            inbox.queue.put_nowait(item)
            return True
        segment = packet[TCP if item.protocol == "TCP" else UDP]
        signature = (packet.time, item.src_ip, item.dst_ip, item.src_port, item.dst_port,
                     item.direction, item.protocol, item.size, item.tcp_seq, item.tcp_ack,
                     item.tcp_flags, segment.chksum)
        with self.lock:
            sources = self.seen.get(signature)
            if sources and inbox.interface not in sources:
                sources.add(inbox.interface)
                return False
            inbox.queue.put_nowait(item)
            self.seen[signature] = {inbox.interface}
            if len(self.seen) > 4096:
                self.seen.popitem(last=False)
            return True


class _Inbox:
    """Bound the packet callback's work and queue only immutable observations."""

    def __init__(self, capacity: int, local_ips: set[str], stats: CaptureStats,
                 interface: str = "", duplicates: _Duplicates | None = None, network_only: bool = False) -> None:
        self.network_only = network_only
        self.queue: Queue[Observation] = Queue(maxsize=capacity)
        self.local_ips = local_ips
        self.stats = stats
        self.interface = interface
        self.duplicates = duplicates
        self.end_reason = "capture_stop"

    def receive(self, packet: Packet) -> None:
        """Ignore non-IP traffic and count parse failures and drop-newest overflow."""
        self.stats.received_packets += 1
        try:
            observation = _observation(packet, self.local_ips, network_only=self.network_only)
            if observation is None:
                self.stats.ignored_packets += 1
            elif self.duplicates is None:
                self.queue.put_nowait(observation)
            elif not self.duplicates.enqueue(packet, observation, self):
                self.stats.duplicates += 1
        except Full:
            self.stats.queue_drops += 1
            if self.stats.queue_drops == 1:
                LOG.warning("Capture queue full. Dropping new observations")
        except (ValueError, TypeError, AttributeError, IndexError, KeyError, OverflowError):
            self.stats.malformed_packets += 1
            if self.stats.malformed_packets == 1:
                LOG.warning("Skipped a malformed packet")


def _write_flows(inbox: _Inbox, path: Path, host: str, interface: str,
                 finished: Event, failed: Event) -> None:
    """Batch writes on a dedicated connection until the producer stops and drains."""
    try:
        tracker = ConnectionTracker()
        last_activity = monotonic()
        with connect(path) as db:
            while True:
                deadline = monotonic() + 0.25
                batch = []
                # Drain backlogs in larger transactions without extending the ordinary flush deadline.
                limit = min(2048, max(256, inbox.queue.qsize() // 256 * 256))
                while len(batch) < limit:
                    try:
                        if finished.is_set():
                            batch.append(inbox.queue.get_nowait())
                        else:
                            remaining = deadline - monotonic()
                            if remaining <= 0:
                                break
                            batch.append(inbox.queue.get(timeout=remaining))
                    except Empty:
                        break
                replies = [tracker.observe(item) for item in batch]
                drained = finished.is_set() and inbox.queue.empty()
                if drained:
                    tracker.finish(inbox.end_reason)
                elif batch:
                    last_activity = monotonic()
                else:
                    now = monotonic()
                    tracker.expire(tracker.clock + int((now - last_activity) * 1000))
                    last_activity = now
                sessions = tracker.updates()
                if batch or sessions:
                    for attempt in range(60):
                        try:
                            store_observations(db, host, interface, batch, replies=replies, sessions=sessions)
                            break
                        except sqlite3.OperationalError as exc:
                            if "locked" not in str(exc) or attempt == 59:
                                raise
                            LOG.warning("SQLite busy. Retrying capture batch")
                            sleep(1)
                    inbox.stats.stored_packets += len(batch)
                if drained:
                    break
    except Exception:
        failed.set()
        LOG.error("Capture writer failed. Check SQLite access and available disk space")


def _interface(name: str | None) -> NetworkInterface:
    """Select the requested adapter, or Scapy's default when none was configured."""
    try:
        iface = resolve_iface(name if name is not None else conf.iface)
        if iface.dummy:
            raise ValueError("unavailable interface")
        return iface
    except (ValueError, OSError, AttributeError):
        raise CaptureError("Capture interface unavailable. Check the adapter name and driver.") from None


def _local_ips(iface: NetworkInterface) -> set[str]:
    """Refresh assigned addresses, stripping IPv6 scope identifiers before comparison."""
    try:
        current = psutil.net_if_addrs().get(iface.name)
    except (OSError, psutil.Error):
        current = None
    addresses = ([a.address for a in current if a.family in (socket.AF_INET, socket.AF_INET6)]
                 if current is not None else [a for f in (4, 6) for a in iface.ips.get(f, [])])
    result = set()
    for address in addresses:
        parsed = ip_address(str(address).split("%")[0])
        result.add(str(getattr(parsed, "ipv4_mapped", None) or parsed))
    return result


def _link_up(name: str) -> bool | None:
    """Unknown status is common for pcap-only adapters. Let the listener decide then."""
    try:
        status = psutil.net_if_stats().get(name)
        return status.isup if status else None
    except (psutil.Error, OSError):
        return None


def _driver_drops(listener: object) -> int | None:
    """Read libpcap's cumulative kernel drops while this thread still owns the open handle."""
    handle = getattr(getattr(listener, "pcap_fd", None), "pcap", None)
    if not handle or listener.closed:
        return None
    try:
        from ctypes import byref
        from scapy.libs.winpcapy import pcap_stat, pcap_stats

        counters = pcap_stat()
        if pcap_stats(handle, byref(counters)) == 0:
            return int(counters.ps_drop)
    except (ImportError, AttributeError, OSError, TypeError):
        pass
    return None


def _report(path: Path, name: str, stats: CaptureStats, status: str) -> None:
    """Publish loss and link health independently of application traffic."""
    try:
        record_heartbeat(path, f"capture:{name}", status=status,
                         detail=json.dumps({"link": status, **asdict(stats)}, separators=(",", ":")))
    except sqlite3.Error:
        LOG.warning("Could not publish adapter counters")


def _denied(exc: Exception) -> bool:
    """Some capture drivers return text errors without a permission error code."""
    return (isinstance(exc, PermissionError) or getattr(exc, "errno", None) in (errno.EACCES, errno.EPERM)
            or getattr(exc, "winerror", None) == 5
            or any(word in str(exc).lower() for word in ("permission", "access is denied", "permitted")))


def _listen(iface: NetworkInterface, path: Path, capacity: int, stop: Event,
            stats: CaptureStats, duplicates: _Duplicates | None, network_only: bool = False) -> None:
    """Run one socket lifetime. Drain and retire its tracker before reopening."""
    name = iface.name
    inbox = _Inbox(capacity, _local_ips(iface), stats, name, duplicates, network_only)
    finished, failed = Event(), Event()
    writer = Thread(target=_write_flows, name="netsentry-sqlite",
                    args=(inbox, path, socket.gethostname(), name, finished, failed))
    listener = iface.l2listen()(iface=iface, promisc=False)
    previous = stats.driver_drops or 0
    if stats.disconnects:
        stats.reconnects += 1
    try:
        writer.start()
        link_known = _link_up(name) is not None
        next_report = next_link = 0.0
        try:
            while not (stop.is_set() or failed.is_set()):
                now = monotonic()
                if now >= next_link:
                    link = _link_up(name)
                    if link is False or (link_known and link is None):
                        break
                    link_known = link is not None
                    inbox.local_ips = _local_ips(iface)
                    next_link = now + 2
                if now >= next_report:
                    drops = _driver_drops(listener)
                    stats.driver_drops = None if drops is None else previous + drops
                    _report(path, name, stats, "ok")
                    next_report = now + 10
                try:
                    sniff(opened_socket=listener, prn=inbox.receive, store=False, timeout=0.4, chainCC=True)
                except OSError as exc:
                    if _denied(exc):
                        raise
                    break
                if listener.closed:
                    break
        finally:
            if not stop.is_set():
                inbox.end_reason = "disconnect"
            finished.set()
            writer.join()
            if failed.is_set():
                raise CaptureError("SQLite write failed. Some accepted observations could not be saved.")
            drops = _driver_drops(listener)
            if drops is not None:
                stats.driver_drops = previous + drops
    finally:
        listener.close()


_RETRY_SECONDS = 1.0


def _adapter(iface: NetworkInterface, path: Path, capacity: int, stop: Event,
             duplicates: _Duplicates | None, network_only: bool = False) -> CaptureStats:
    """Reconnect a dropped adapter without interrupting the other listeners."""
    stats = CaptureStats()
    name = iface.name
    status = "failed"
    waiting = False
    next_report = 0.0
    try:
        while not stop.is_set():
            available = _link_up(name) is not False
            if available and waiting:
                try:
                    iface = _interface(name)
                except CaptureError:
                    available = False
            if available:
                try:
                    _listen(iface, path, capacity, stop, stats, duplicates, network_only)
                    if stop.is_set():
                        break
                    waiting = False
                except OSError as exc:
                    if _denied(exc) or not waiting:
                        raise
            if not waiting:
                stats.disconnects += 1
                LOG.warning("Capture link down. Waiting for the selected adapter")
                waiting = True
                next_report = 0.0
            if monotonic() >= next_report:
                _report(path, name, stats, "disconnected")
                next_report = monotonic() + 10
            stop.wait(_RETRY_SECONDS)
        status = "stopped"
        return stats
    except CaptureError:
        raise
    except Exception as exc:
        if _denied(exc):
            raise CaptureError("Capture permission denied. Check the endpoint's capture privileges.") from None
        raise CaptureError("Cannot capture on this interface. Check adapter status and the capture driver.") from None
    finally:
        _report(path, name, stats, status)


def run_capture(settings: CaptureSettings, database_path: Path,
                stop_event: Event | None = None, *, network_only: bool = False) -> CaptureStats:
    """Capture on each distinct selected adapter and return totals after all writers drain."""
    stop = stop_event if stop_event is not None else Event()
    names = [None] if settings.interface is None else settings.interface.split(",")
    adapters = {}
    for name in names:
        if name is not None and not name.strip():
            raise CaptureError("Empty capture interface name.")
        iface = _interface(name.strip() if name is not None else None)
        adapters.setdefault(getattr(iface, "network_name", None) or iface.name, iface)
    duplicates = _Duplicates() if len(adapters) > 1 else None
    heartbeat = Heartbeat(database_path, "collector")
    heartbeat.start()
    try:
        with ThreadPoolExecutor(max_workers=len(adapters), thread_name_prefix="netsentry-adapter") as pool:
            futures = []
            try:
                for iface in adapters.values():
                    futures.append(pool.submit(_adapter, iface, database_path,
                                               settings.queue_limit, stop, duplicates, network_only))
                LOG.info("Live capture started on %d adapter(s)", len(adapters))
                for future in as_completed(futures):
                    future.result()
            except KeyboardInterrupt:
                pass
            finally:
                stop.set()
        results = [asdict(future.result()) for future in futures]
        totals = {}
        for key in results[0]:
            counts = [result[key] for result in results]
            totals[key] = None if None in counts else sum(counts)
        return CaptureStats(**totals)
    finally:
        heartbeat.stop()
