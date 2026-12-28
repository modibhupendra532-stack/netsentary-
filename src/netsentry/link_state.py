"""Read the monitored Windows adapter's IPv4 routing and neighbour tables without probing."""

import ctypes as ct
import os
from dataclasses import dataclass


@dataclass(frozen=True, repr=False)
class Link:
    """Transient identifiers, never written to the report or logs."""

    index: int
    gateway: int
    mac: bytes | None


def _rows(function, width: int) -> list:
    """Retry bounded allocations if Windows changes the table between reads."""
    size = ct.c_uint32()
    result = function(None, ct.byref(size), False)
    for _ in range(3):
        if result == 232:  # ERROR_NO_DATA
            return []
        if result != 122 or not 4 <= size.value <= 16*1024*1024:
            raise OSError("Unavailable IP Helper table")
        buffer = (ct.c_uint32*((size.value+3)//4))()
        result = function(buffer, ct.byref(size), False)
        if result == 0:
            if 1+buffer[0]*width > len(buffer):
                raise ValueError("Invalid IP Helper row count")
            return [buffer[1+i*width:1+(i+1)*width] for i in range(buffer[0])]
    raise OSError("Unstable IP Helper table")


def select(index: int, routes: list, neighbours: list) -> Link | None:
    """Accept only an unambiguous default route and a unicast six-byte gateway mapping."""
    choices = [(r[9], r[3]) for r in routes if r[4] == index and r[0] == r[1] == 0
               and r[3] and r[5] == 4]
    if not choices:
        return None
    minimum = min(choices)[0]
    best = {address for cost, address in choices if cost == minimum}
    if len(best) != 1:
        return None
    gateway = best.pop()
    values = {(r[2].to_bytes(4, "little")+r[3].to_bytes(4, "little"))[:6] for r in neighbours
              if r[0] == index and r[4] == gateway and r[1] == 6 and r[5] in (3, 4)}
    mac = values.pop() if len(values) == 1 else None
    if mac and (mac[0] & 1 or not any(mac)):
        mac = None
    return Link(index, gateway, mac)


def snapshot(alias: str) -> Link | None:
    """Inspect the existing cache only. No DNS queries, ARP requests or route changes."""
    if os.name != "nt":
        return None
    api = ct.WinDLL("iphlpapi")
    luid, index = ct.c_uint64(), ct.c_uint32()
    if (api.ConvertInterfaceAliasToLuid(ct.c_wchar_p(alias), ct.byref(luid)) or
            api.ConvertInterfaceLuidToIndex(ct.byref(luid), ct.byref(index))):
        return None
    return select(index.value, _rows(api.GetIpForwardTable, 14), _rows(api.GetIpNetTable, 6))
