"""Bounded protocol header readers. Return only fixed enums, counts and booleans."""

from struct import unpack_from

METHODS = {b"GET", b"HEAD", b"POST", b"PUT", b"PATCH", b"DELETE", b"OPTIONS", b"TRACE", b"CONNECT"}
PORTS = {53: "dns", 5353: "dns", 80: "http", 8080: "http", 443: "tls", 8443: "tls",
         853: "tls", 22: "ssh", 123: "ntp", 67: "dhcp", 68: "dhcp", 445: "smb"}


def _u16(data: bytes, i: int) -> int:
    if i+2 > len(data):
        raise ValueError("Short field")
    return unpack_from("!H", data, i)[0]


def http(data: bytes) -> dict:
    """Classify a complete HTTP/1 header or flag partial coverage. Ignore all values except length."""
    if data.startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"):
        return dict(protocol="http", http_version=2)
    first = data.find(b"\r\n")
    if first < 0:
        return dict(partial=True)
    parts = data[:first].split(b" ", 2)
    versions = (b"HTTP/1.0", b"HTTP/1.1")
    result = dict(protocol="http", http_version=1)
    if parts[0] in versions and len(parts) >= 2 and len(parts[1]) == 3 and parts[1].isdigit():
        result["http_status"] = int(parts[1])
    elif len(parts) == 3 and parts[0] in METHODS and parts[2] in versions:
        result.update(http_method=parts[0].decode("ascii"), http_target_length=len(parts[1]))
    else:
        return {"malformed": True}
    end = data.find(b"\r\n\r\n")
    if end < 0:
        return dict(result, partial=True)
    pos, names, sizes = first+2, [], set()
    while pos < end:
        stop = data.index(b"\r\n", pos)
        sep = data.find(b":", pos, stop)
        if not 0 < sep-pos <= 128 or len(names) >= 128:
            return dict(result, malformed=True)
        name = data[pos:sep].lower()
        names.append(name)
        if name == b"content-length":
            number = data[sep+1:stop].strip()
            if len(number) > 18 or not number.isdigit():
                return dict(result, malformed=True)
            sizes.add(int(number))
        pos = stop+2
    result.update(http_headers=len(names), http_duplicate_host=names.count(b"host") > 1,
                  http_ambiguous_length=len(sizes) > 1 or bool(sizes and b"transfer-encoding" in names))
    if len(sizes) == 1:
        result["http_declared_bytes"] = sizes.pop()
    return result


def dns(data: bytes, tcp: bool) -> dict:
    """Check DNS framing, the first question and bounded label compression without saving names."""
    if tcp:
        size = _u16(data, 0)
        if len(data) < 2+size:
            return dict(partial=True)
        data = data[2:2+size]
    if len(data) < 12:
        raise ValueError("Short DNS header")
    flags, questions, answers, authority, extra = unpack_from("!5H", data, 2)
    if flags & 0x40 or not (questions or answers or authority or extra):
        raise ValueError("Invalid DNS header")
    result = dict(protocol="dns", dns_response=bool(flags & 0x8000), dns_rcode=flags & 15,
                  dns_questions=questions, dns_answers=answers, dns_truncated=bool(flags & 512))
    if not questions:
        return result
    pos, resume, labels, hops = 12, None, [], 0
    while pos < len(data) and len(labels) <= 127:
        n = data[pos]
        if n & 192 == 192:
            target = _u16(data, pos) & 16383
            if not 12 <= target < pos or hops >= 8:
                raise ValueError("Invalid DNS reference")
            resume = resume or pos+2
            hops += 1
            pos = target
        elif not n:
            pos = resume or pos+1
            if pos+4 > len(data) or sum(labels)+len(labels)+1 > 255:
                raise ValueError("Invalid DNS question")
            return dict(result, dns_labels=len(labels), dns_longest=max(labels, default=0),
                        dns_name_length=max(0, sum(labels)+len(labels)-1), dns_type=_u16(data, pos))
        elif n <= 63:
            labels.append(n)
            pos += 1+n
        else:
            break
    raise ValueError("Invalid DNS name")


def tls(data: bytes) -> dict:
    """Inspect TLS record framing and cleartext ClientHello extension structure."""
    if len(data) < 5:
        return dict(partial=True)
    size = _u16(data, 3)
    if size > 18432 or not size or data[2] > 4:
        raise ValueError("Invalid record")
    if len(data) < 5+size:
        return dict(partial=True)
    result = dict(protocol="tls", tls_record=data[0], tls_legacy_version=_u16(data, 1))
    if data[0] != 22 or data[5] != 1:
        return result
    if size < 4:
        raise ValueError("Short handshake")
    end = 9+int.from_bytes(data[6:9], "big")
    if end > 5+size:
        return dict(result, partial=True)
    if end < 44 or data[43] > 32:
        raise ValueError("Invalid hello")
    pos = 44+data[43]
    suites = _u16(data, pos)
    pos += 2+suites
    if suites < 2 or suites % 2 or pos >= end or not data[pos]:
        raise ValueError("Invalid suite list")
    pos += 1+data[pos]
    result.update(tls_hello=True, tls_ciphers=suites//2, tls_sni=False, tls_alpn=False, tls13=False)
    if pos == end:
        return result
    if pos+2 > end or pos+2+_u16(data, pos) != end:
        raise ValueError("Invalid extension block")
    pos += 2
    seen = set()
    while pos < end:
        kind, length = _u16(data, pos), _u16(data, pos+2)
        pos += 4
        stop = pos+length
        if stop > end or kind in seen or len(seen) >= 128:
            raise ValueError("Invalid extension")
        seen.add(kind)
        if kind == 0:
            if (length < 6 or _u16(data,pos) != length-2 or data[pos+2] != 0
                    or not 0 < _u16(data,pos+3) == length-5 <= 253):
                raise ValueError("Invalid server-name structure")
            result.update(tls_sni=True, tls_sni_length=length-5)
        elif kind == 16:
            if length < 4 or _u16(data,pos) != length-2:
                raise ValueError("Invalid protocol list")
            result["tls_alpn"] = True
        elif kind == 43:
            if length < 3 or not length % 2 or data[pos] != length-1:
                raise ValueError("Invalid versions")
            result["tls13"] = any(_u16(data,i)==772 for i in range(pos+1,stop,2))
        pos = stop
    result["tls_extensions"] = len(seen)
    return result


def identify(data: bytes, transport: str, sport: int, dport: int) -> dict:
    """Classify recognizable headers independently of ports. A port alone is only a hint."""
    hint = PORTS.get(dport) or PORTS.get(sport)
    result = {"hint": hint} if hint else {}
    if not data:
        return result
    try:
        if transport == "TCP":
            if data[:2] in (b"\x16\x03", b"\x17\x03", b"\x15\x03", b"\x14\x03"):
                result.update(tls(data))
            elif data.startswith((b"HTTP/1.", b"PRI * HTTP/2.")) or data[:9].partition(b" ")[0] in METHODS:
                result.update(http(data))
            elif data.startswith((b"SSH-2.0-", b"SSH-1.99-")):
                result["protocol"] = "ssh"
            elif data[4:8] in (b"\xfeSMB", b"\xffSMB", b"\xfdSMB"):
                result["protocol"] = "smb"
        if "protocol" not in result and hint == "dns":
            result.update(dns(data, transport == "TCP"))
        elif transport == "UDP":
            if hint == "ntp" and len(data) >= 48 and data[0] & 7 in (3,4):
                result["protocol"] = "ntp"
            elif hint == "dhcp" and data[236:240] == b"\x63\x82\x53\x63":
                result["protocol"] = "dhcp"
            elif len(data) >= 7 and data[0] & 192 == 192 and data[1:5] in (
                    b"\x00\x00\x00\x01", b"\x6b\x33\x43\xcf") and data[5] <= 20 and 6+data[5] < len(data):
                result["protocol"] = "quic"
    except (ValueError, IndexError):
        result["malformed"] = True
    return result
