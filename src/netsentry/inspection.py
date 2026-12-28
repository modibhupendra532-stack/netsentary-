"""Independent single-pass inspection of transient L2 frames on one monitored adapter."""

from collections import Counter
from functools import lru_cache
from ipaddress import ip_address
from struct import unpack_from

from .inspection_protocols import identify, PORTS
from .inspection_ranges import Reassembly
from .inspection_signatures import Bundle, ENUMS

TRANSPORT = {1:"ICMP", 58:"ICMPv6", 6:"TCP", 17:"UDP"}
ETHERNET = 1
MAX_HEADER = 18437


@lru_cache(maxsize=2048)
def _address(packed: bytes) -> str:
    ip = ip_address(packed)
    return str(getattr(ip,"ipv4_mapped",None) or ip)


def _offset(frame: bytes, link: int) -> tuple[int, int, tuple]:
    """Support Ethernet and up to two VLAN tags on a passive adapter."""
    if link != ETHERNET or len(frame) < 14:
        raise ValueError("Truncated frame or unsupported link")
    kind = unpack_from("!H", frame, 12)[0]
    offset, tags = 14, ()
    while kind in (0x8100,0x88a8) and len(tags) < 2:
        if offset+4 > len(frame):
            raise ValueError("Truncated VLAN")
        tag, kind = unpack_from("!HH",frame,offset)
        tags += (tag & 4095,)
        offset += 4
    return offset, {2048:4,34525:6}.get(kind,0), tags


class Engine:
    """A capture owns its own bounded sequence state and immutable rule snapshot."""

    def __init__(self, bundle: Bundle, local: set[str]) -> None:
        self.bundle = bundle
        self.local = set(local)
        self.ranges = Reassembly()
        self.counts = Counter()
        self.protocols = Counter()
        self.hints = Counter()
        self.hits = Counter()
        self.actions = Counter()
        self.metadata = Counter()
        self.clock = 0

    def _packet(self, frame: bytes, at: int, link: int) -> dict:
        pos, version, tags = _offset(frame,link)
        if version not in (4,6):
            return {}
        if pos >= len(frame) or frame[pos] >> 4 != version:
            raise ValueError("Invalid IP header")
        frag = None
        if version == 4:
            header = (frame[pos] & 15)*4
            if header < 20 or pos+header > len(frame):
                raise ValueError("Invalid IPv4 header")
            size, ident, bits = unpack_from("!HHH",frame,pos+2)
            end = pos+size
            nxt = frame[pos+9]
            src, dst = frame[pos+12:pos+16], frame[pos+16:pos+20]
            pos += header
            if bits & 0x3fff:
                frag = (ident, (bits & 8191)*8, bool(bits & 8192))
        else:
            if pos+40 > len(frame):
                raise ValueError("Truncated IPv6")
            size, nxt = unpack_from("!HB",frame,pos+4)
            src, dst = frame[pos+8:pos+24], frame[pos+24:pos+40]
            pos += 40
            end = pos+size
            for _ in range(8):
                if nxt not in (0,43,44,51,60):
                    break
                if pos+8 > min(end,len(frame)):
                    raise ValueError("Invalid extension")
                following, length = frame[pos], frame[pos+1]
                if nxt == 44:
                    bits, ident = unpack_from("!HI",frame,pos+2)
                    pos, nxt = pos+8, following
                    frag = ident, bits & 0xfff8, bool(bits & 1)
                    break
                pos += (length+2)*4 if nxt == 51 else (length+1)*8
                nxt = following
            if nxt in (0,43,44,51,60) and not frag:
                raise ValueError("Extension limit")
        if not pos <= end <= len(frame):
            raise ValueError("Invalid IP length")
        outgoing, incoming = _address(src) in self.local, _address(dst) in self.local
        direction = ("local" if incoming else "outbound") if outgoing else ("inbound" if incoming else "unknown")
        transport = TRANSPORT.get(nxt, "other")
        facts = dict(ip_version=version, direction=direction, transport=transport, wire_bytes=len(frame))
        if frag:
            ident, offset, more = frag
            if not offset and nxt in (6,17) and pos+4 <= end:
                facts["src_port"], facts["dst_port"] = unpack_from("!HH",frame,pos)
            self.counts["ip_fragments"] += 1
            facts.update(self.ranges.fragment((tags,version,src,dst,nxt,ident),at,offset,end-pos,more,facts))
            return facts
        if nxt not in (6,17):
            return facts
        if pos+(20 if nxt==6 else 8) > end:
            raise ValueError("Truncated transport")
        sport, dport = unpack_from("!HH",frame,pos)
        facts.update(src_port=sport, dst_port=dport)
        if nxt == 6:
            seq = unpack_from("!I",frame,pos+4)[0]
            flags = frame[pos+13]
            width = (frame[pos+12] >> 4)*4
            if width < 20 or pos+width > end:
                raise ValueError("Invalid TCP header")
            pos += width
            facts["tcp_flags"] = flags
            if flags & 2 and not flags & 16 or flags & 4:
                self.ranges.tcp.pop((tags,dst,dport,src,sport),None)
            facts.update(self.ranges.segment((tags,src,sport,dst,dport),at,seq,flags,end-pos))
        else:
            size = unpack_from("!H",frame,pos+4)[0]
            if size < 8 or pos+size > end:
                raise ValueError("Invalid UDP length")
            end = pos+size
            pos += 8
        # No bytes, addresses or sequence numbers leave this call. Do not join message bodies.
        facts.update(identify(frame[pos:min(end,pos+MAX_HEADER)],transport,sport,dport))
        return facts

    def inspect(self, frame: bytes, at: int, link: int = ETHERNET) -> str:
        """Evaluate every frame before discarding it. Return only the passive policy decision."""
        self.counts["frames"] += 1
        if at < self.clock:
            self.counts["out_of_order_time"] += 1
        self.clock = max(at,self.clock)
        try:
            facts = self._packet(frame,self.clock,link)
        except (IndexError, ValueError, OverflowError):
            self.counts["invalid"] += 1
            return "invalid"
        if not facts:
            self.counts["non_ip"] += 1
            return "ignored"
        self.counts["ip"] += 1
        return self._decide(facts)

    def stored(self, row: tuple) -> str:
        """Classify an aggregate flow bucket without inventing packet-level evidence."""
        proto, direction, sport, port, packets, size, method, sni, query, questions, replies, flags = row
        transport = proto if proto in ENUMS["transport"] else "other"
        facts = dict(transport=transport, src_port=sport, dst_port=port, flow_bytes=size,
                     flow_packets=packets, direction=direction if direction in ENUMS["direction"] else "unknown")
        if transport in ("TCP", "UDP"):
            facts["hint"] = PORTS.get(port) or PORTS.get(sport)
        if transport == "TCP" and flags is not None:
            facts["flow_flags"] = flags
        if transport == "TCP" and method in ENUMS["http_method"]:
            facts.update(protocol="http", http_method=method)
        elif transport == "TCP" and sni and 0 < sni <= 253:
            facts.update(protocol="tls", tls_sni=True, tls_sni_length=sni)
        elif transport in ("TCP", "UDP") and (query or questions or replies):
            facts["protocol"] = "dns"
            if query:
                facts["dns_name_length"] = query
            if questions is not None:
                facts["flow_dns_queries"] = questions
            if replies is not None:
                facts["flow_dns_responses"] = replies
        self.counts["flows"] += 1
        return self._decide(facts)

    def _decide(self, facts: dict) -> str:
        """Count only allowlisted categories and evaluate the immutable signature set."""
        self.counts[facts["transport"]] += 1
        if "protocol" in facts:
            self.protocols[facts["protocol"]] += 1
        elif facts.get("hint"):
            self.hints[facts["hint"]] += 1
        if "http_method" in facts:
            self.metadata["http_"+facts["http_method"]] += 1
        if "http_status" in facts:
            self.metadata["http_"+str(facts["http_status"]//100)+"xx"] += 1
        if "dns_rcode" in facts and facts["dns_response"]:
            self.metadata["dns_rcode_"+str(facts["dns_rcode"])] += 1
        for field in ("tls_sni", "tls_alpn", "http_ambiguous_length", "dns_response"):
            if facts.get(field):
                self.metadata[field] += 1
        for key in ("partial","malformed","tcp_gap","tls_hello","tls13","dns_truncated","http_duplicate_host"):
            if facts.get(key):
                self.counts[key] += 1
        verdict = "observe"
        for name, action in self.bundle.match(facts):
            self.hits[name] += 1
            if action == "would_block" or verdict == "observe":
                verdict = action
        self.actions[verdict] += 1
        return verdict

    def summary(self) -> dict:
        """Aggregate only fixed keys and rule IDs, with separate hint and protocol counters."""
        return dict(mode="monitor-only", version=self.bundle.version, digest=self.bundle.digest,
                    rules=self.bundle.count, counts=dict(self.counts), protocols=dict(self.protocols),
                    hints=dict(self.hints), metadata=dict(self.metadata), reassembly=dict(self.ranges.stats),
                    decisions=dict(self.actions), hits=dict(self.hits))
