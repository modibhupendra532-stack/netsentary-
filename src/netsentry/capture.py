"""Passive Scapy capture. Only normalized metadata leaves the packet callback."""

import errno
import logging
import re
import socket
import sqlite3
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
from queue import Empty, Full, Queue
from threading import Event, Thread
from time import monotonic, sleep

from scapy.all import DNS, IP, IPv6, TCP, UDP, conf, sniff
from scapy.interfaces import NetworkInterface, resolve_iface
from scapy.layers.inet6 import IPv6ExtHdrFragment
from scapy.packet import Packet, Raw

from .database import connect
from .health import Heartbeat
from .settings import CaptureSettings
from .storage import Observation, store_observations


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


def _observation(packet: Packet, local_ips: set[str]) -> Observation | None:
    """Extract the outer IP five-tuple without following tunnels or quoted ICMP packets."""
    layer = packet
    while layer and not isinstance(layer, (IP, IPv6)):
        layer = layer.payload
    if not layer:
        return None
    source, target = ip_address(layer.src), ip_address(layer.dst)
    src, dst = str(source), str(target)
    src_local = src in local_ips or source.is_loopback
    dst_local = dst in local_ips or target.is_loopback
    if src_local and dst_local:
        direction = "local"
    elif src_local:
        direction = "outbound"
    elif dst_local:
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
    if not fragmented and proto in (6, 17):
        if not isinstance(transport, TCP if proto == 6 else UDP):
            raise ValueError("incomplete transport header")
        sport, dport = int(transport.sport), int(transport.dport)
        app = transport.payload
        if proto == 6:
            flags = int(transport.flags)
            data = app.original or (app.load if isinstance(app, Raw) else b"")
            if data:
                method, path = _http_request(data)
                sni = _tls_name(data)
        if isinstance(app, DNS) and {sport, dport} & {53, 5353, 5355}:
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
                       size, direction, flags, query, method, path, sni, questions, response_size)


class _Inbox:
    """Bound the packet callback's work and queue only immutable observations."""

    def __init__(self, capacity: int, local_ips: set[str], stats: CaptureStats) -> None:
        self.queue: Queue[Observation] = Queue(maxsize=capacity)
        self.local_ips = local_ips
        self.stats = stats

    def receive(self, packet: Packet) -> None:
        """Ignore non-IP traffic and count parse failures and drop-newest overflow."""
        try:
            observation = _observation(packet, self.local_ips)
            if observation is not None:
                self.queue.put_nowait(observation)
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
        with connect(path) as db:
            while not (finished.is_set() and inbox.queue.empty()):
                deadline = monotonic() + 0.25
                batch = []
                while len(batch) < 256:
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
                if batch:
                    for attempt in range(60):
                        try:
                            store_observations(db, host, interface, batch)
                            break
                        except sqlite3.OperationalError as exc:
                            if "locked" not in str(exc) or attempt == 59:
                                raise
                            LOG.warning("SQLite busy. Retrying capture batch")
                            sleep(1)
                    inbox.stats.stored_packets += len(batch)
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


def run_capture(settings: CaptureSettings, database_path: Path,
                stop_event: Event | None = None) -> CaptureStats:
    """Capture until stopped, close the listener, drain accepted events and join the writer."""
    stop = stop_event if stop_event is not None else Event()
    iface = _interface(settings.interface)
    local_ips = {str(ip_address(str(addr).split("%")[0]))
                 for family in (4, 6) for addr in iface.ips.get(family, [])}
    stats = CaptureStats()
    inbox = _Inbox(settings.queue_capacity, local_ips, stats)
    finished, failed = Event(), Event()
    writer = Thread(target=_write_flows, name="netsentry-sqlite",
                    args=(inbox, database_path, socket.gethostname(), iface.name, finished, failed))
    heartbeat = Heartbeat(database_path, "collector")
    heartbeat.start()
    try:
        listener = iface.l2listen()(iface=iface, promisc=False)
        try:
            writer.start()
            try:
                LOG.info("Live capture started")
                while not (stop.is_set() or failed.is_set()):
                    sniff(opened_socket=listener, prn=inbox.receive, store=False,
                          timeout=0.4, chainCC=True)
                    if listener.closed:
                        raise CaptureError("Capture socket disconnected. Check the interface and driver.")
            except KeyboardInterrupt:
                pass
            finally:
                finished.set()
                writer.join()
        finally:
            listener.close()
    except CaptureError:
        raise
    except Exception as exc:
        # Npcap/libpcap may return a text error rather than an OS permission code.
        message = str(exc).lower()
        if (isinstance(exc, PermissionError) or getattr(exc, "errno", None) in (errno.EACCES, errno.EPERM)
                or getattr(exc, "winerror", None) == 5 or "permission" in message
                or "access is denied" in message or "permitted" in message):
            raise CaptureError("Capture permission denied. Check the VM's capture privileges.") from None
        raise CaptureError("Cannot capture on this interface. Check adapter status and the capture driver.") from None
    finally:
        heartbeat.stop()
    if failed.is_set():
        raise CaptureError("SQLite write failed. Some accepted observations could not be saved.")
    return stats
