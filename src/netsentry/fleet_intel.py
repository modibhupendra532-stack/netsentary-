"""Local threat-intelligence matching. No external queries or clear identifiers in exports."""

from dataclasses import dataclass
import hashlib
import hmac
from ipaddress import ip_address
import json
from pathlib import Path
import re
import sqlite3

from . import integrity, learning

DAY = 24*learning.HOUR
LIMIT = 2*1024*1024
PURPOSE = "fleet-indicators-v1"


def digest(data: bytes) -> str:
    """Return the fingerprint of the exact bytes received."""
    return hashlib.sha256(data).hexdigest()


def _unique(items: list) -> dict:
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Duplicate field")
    return result


def checked_json(source: Path, expected: str, limit: int = LIMIT) -> dict:
    """Require a separately obtained fingerprint before parsing any untrusted JSON."""
    if not re.fullmatch("[0-9a-f]{64}", expected) or source.is_symlink() or not source.is_file():
        raise ValueError("Expected trusted SHA-256 and regular file")
    with source.open("rb") as stream:
        raw = stream.read(limit+1)
    if len(raw)>limit or not hmac.compare_digest(digest(raw), expected):
        raise ValueError("Oversized or untrusted input")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError("Invalid nesting") from exc
    if type(doc) is not dict:
        raise ValueError("Object required")
    return doc


def _key(kind: str, value: str) -> str:
    if type(value) is not str or not 1 <= len(value) <= 254:
        raise ValueError("Invalid indicator")
    if kind == "ip":
        address = ip_address(value)
        if not address.is_global or address.is_multicast or "%" in value:
            raise ValueError("Public unicast indicators only")
        value = str(address)
    elif kind == "domain":
        value = value.lower().removesuffix(".")
        if (len(value)>253 or "." not in value or value.rsplit(".",1)[-1].isdigit() or
                any(not re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
                    for part in value.split("."))):
            raise ValueError("Invalid domain")
    else:
        raise ValueError("Unsupported indicator type")
    return digest((kind+"|"+value).encode("ascii"))


@dataclass(frozen=True)
class Feed:
    """A finite-lived, reviewed set of exact fingerprints."""

    version: int
    start: int
    end: int
    keys: frozenset

    def status(self, now: int) -> str:
        """Match only observations inside the validity interval."""
        return "active" if self.start <= now < self.end else "expired" if now >= self.end else "not_yet_valid"


def _location(primary: Path) -> Path:
    path = primary.with_name(primary.name+".fleet-feed.json")
    if path.is_symlink():
        raise ValueError("Unsafe indicator location")
    return path


def load(primary: Path) -> Feed | None:
    """A missing receipt or modified installed file must never produce a match."""
    path = _location(primary)
    if not path.exists() and integrity.expected(path,PURPOSE) is None:
        return None
    doc = json.loads(integrity.checked(path,PURPOSE,LIMIT))
    return Feed(doc["version"],doc["start"],doc["end"],frozenset(doc["keys"]))


def install(primary: Path, source: Path, fingerprint: str) -> dict:
    """Import an operator-reviewed feed. Persist only normalized fingerprints and validity."""
    doc = checked_json(source, fingerprint)
    if (set(doc) != {"version","start","end","indicators"} or
            any(type(doc[k]) is not int for k in ("version","start","end")) or
            not 0 < doc["version"] < 2**63 or not 0 < doc["end"]-doc["start"] <= 90*DAY or
            not doc["start"] <= learning.now_ms() < doc["end"] or
            type(doc["indicators"]) is not list or not 1 <= len(doc["indicators"]) <= 10000):
        raise ValueError("Invalid or inactive feed")
    keys = set()
    for entry in doc["indicators"]:
        if type(entry) is not dict or set(entry) != {"kind","value"}:
            raise ValueError("Invalid indicator shape")
        keys.add(_key(entry["kind"],entry["value"]))
    if len(keys) != len(doc["indicators"]):
        raise ValueError("Duplicate indicators")
    previous = load(primary)
    if previous and previous.version >= doc["version"]:
        raise ValueError("Feed version must increase")
    body = dict(version=doc["version"],start=doc["start"],end=doc["end"],keys=sorted(keys))
    primary.parent.mkdir(exist_ok=True, parents=True)
    integrity.publish(_location(primary),json.dumps(body).encode(),PURPOSE)
    return dict(version=body["version"], expires_ms=body["end"], indicators=len(keys))


def matches(db: sqlite3.Connection, minute: int, count: int, feed: Feed | None,
            now: int) -> tuple[str, list]:
    """Distinguish a same-flow rule match from an uncorroborated contact."""
    if not feed:
        return "not_configured", []
    if feed.status(now) != "active":
        return feed.status(now), []
    if minute < feed.start or minute+learning.MINUTE > feed.end:
        return "outside_validity", []
    if count > 50000:
        return "limited", []
    rows = db.execute("""SELECT n.direction,n.src_ip,n.dst_ip,n.dns_query,n.tls_sni,
        EXISTS (SELECT 1 FROM learning_alert_flows f JOIN learning_alerts a ON a.id=f.alert
                WHERE f.flow=n.id AND a.variant='current') AS linked
        FROM network_events n WHERE n.last_seen_ms>=? AND n.last_seen_ms<? LIMIT 50001""",
                      (minute, minute+learning.MINUTE))
    hits, observed = {}, 0
    for direction, src, dst, query, sni, linked in rows:
        observed += 1
        if direction not in ("outbound","inbound"):
            continue
        for kind, value in (("ip",dst if direction=="outbound" else src), ("domain",query), ("domain",sni)):
            if not value:
                continue
            try:
                key = _key(kind,value)
            except ValueError:
                continue
            if key in feed.keys:
                hits[key] = hits.get(key,False) or bool(linked)
    if observed != count:
        return "incomplete", []
    if len(hits)>64:
        return "limited", []
    return "checked", [[key,hits[key]] for key in sorted(hits)]
