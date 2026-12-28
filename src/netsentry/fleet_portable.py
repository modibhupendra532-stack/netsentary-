"""Read aggregate interface counters on Windows, Linux and macOS without packet capture."""

from collections.abc import Callable
import math
from pathlib import Path
import time

import psutil

from . import fleet, learning


def sample(interface: str, minutes: int, read: Callable = psutil.net_io_counters,
           clock: Callable = time.time, sleep: Callable = time.sleep,
           elapsed: Callable = time.monotonic) -> list[dict]:
    """Measure full UTC minutes only. Reject resets, discontinuities and reported loss."""
    if not interface or type(minutes) is not int or not 1 <= minutes <= 1440:
        raise ValueError("Select one interface and 1 to 1440 minutes")

    def counters() -> tuple:
        item = read(pernic=True, nowrap=False).get(interface)
        if item is None:
            raise ValueError("Interface unavailable")
        return (item.bytes_sent, item.bytes_recv, item.packets_sent, item.packets_recv,
                item.errin, item.errout, item.dropin, item.dropout)

    counters()
    start = math.ceil(clock()/60)*60
    rows = []
    prior = None
    last = elapsed()
    for index in range(minutes+1):
        target = start+60*index
        sleep(max(0, target-clock()))
        current = counters()
        tick = elapsed()
        if not 0 <= clock()-target <= 1 or (index and abs(tick-last-60)>1):
            raise ValueError("Incomplete clock interval")
        if prior is not None:
            delta = [a-b for a,b in zip(current,prior)]
            if min(delta)<0 or any(delta[4:]):
                raise ValueError("Counter reset, loss or adapter error")
            rows.append(dict(minute=(target-60)*1000, session=start, packets=delta[2]+delta[3],
                             sent=delta[0], received=delta[1], flows=None, stages=[],
                             coverage="counters_only", hits=[]))
        prior, last = current, tick
    return rows


def export(primary: Path, interface: str, minutes: int, target: Path) -> dict:
    """Save aggregate counters under this installation's existing identity."""
    if target.exists() or target.is_symlink():
        raise ValueError("Choose a new export path")
    rows = sample(interface,minutes)
    doc = fleet.envelope(fleet.initialize(primary),"counters",learning.now_ms(),rows)
    return fleet.write_export(doc,target)
