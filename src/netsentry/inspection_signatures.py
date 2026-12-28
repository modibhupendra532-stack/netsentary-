"""Declarative metadata rules with an independently pinned, local release history."""

import hashlib
import hmac
import json
from pathlib import Path
import re
from typing import Iterable

from . import integrity, learning
from .database import connect
from .inspection_protocols import METHODS

LIMIT = 131072
PURPOSE = "inspection-release-v1"
ENUMS = {
    "protocol": {"http", "tls", "dns", "ssh", "smb", "dhcp", "ntp", "quic"},
    "hint": {"http", "tls", "dns", "ssh", "smb", "dhcp", "ntp"},
    "direction": {"outbound", "inbound", "local", "unknown"},
    "transport": {"TCP", "UDP", "ICMP", "ICMPv6", "other"},
    "http_method": {m.decode("ascii") for m in METHODS},
}
FLAGS = set("""http_duplicate_host http_ambiguous_length fragment_overlap fragment_invalid
    fragment_limited fragment_complete fragment_pending stream_limited tcp_gap tcp_midstream
    partial malformed tls_hello tls_sni tls_alpn tls13 dns_response dns_truncated""".split())
NUMBERS = set("""ip_version src_port dst_port wire_bytes tcp_flags tcp_overlap tcp_contiguous
    flow_packets flow_bytes flow_flags flow_dns_queries flow_dns_responses
    fragment_bytes http_version http_status http_target_length http_headers http_declared_bytes
    dns_rcode dns_questions dns_answers dns_labels dns_longest dns_name_length dns_type
    tls_record tls_legacy_version tls_ciphers tls_extensions tls_sni_length""".split())
DEFAULT = {"version": 1, "rules": [
    {"id": "fragment-overlap", "action": "review", "when": {"fragment_overlap": True}},
    {"id": "fragment-invalid", "action": "review", "when": {"fragment_invalid": True}},
    {"id": "http-framing", "action": "would_block", "when": {"http_ambiguous_length": True}},
    {"id": "http-host", "action": "review", "when": {"http_duplicate_host": True}},
    {"id": "dns-long-query", "action": "review", "when": {
        "dns_response": False, "dns_longest": {"min": 50}, "dns_name_length": {"min": 100}}},
    {"id": "tls-unusual-hello", "action": "review", "when": {"tls_hello": True, "tls_ciphers": {"min": 150}}},
    {"id": "large-retransmission", "action": "review", "when": {"tcp_overlap": {"min": 16384}}},
]}


def _distinct(pairs: list) -> dict:
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Duplicate rule key")
    return dict(pairs)


def _predicate(key: str, value: object) -> tuple:
    if key in ENUMS and type(value) is str and value in ENUMS[key]:
        return key, value, None
    if key in FLAGS and type(value) is bool:
        return key, value, None
    if key in NUMBERS:
        if type(value) is int:
            value = {"min": value, "max": value}
        if type(value) is dict and value and set(value) <= {"min", "max"}:
            low, high = value.get("min", 0), value.get("max", 2**63-1)
            if type(low) is type(high) is int and 0 <= low <= high < 2**63:
                return key, low, high
    raise ValueError("Unknown or invalid metadata predicate")


class Bundle:
    """Validate once and index by a required field. All conditions must match."""

    def __init__(self, raw: bytes | None = None) -> None:
        raw = json.dumps(DEFAULT, sort_keys=True).encode() if raw is None else raw
        if len(raw) > LIMIT:
            raise ValueError("Bundle too large")
        try:
            doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_distinct)
        except RecursionError as exc:
            raise ValueError("Invalid bundle depth") from exc
        if (type(doc) is not dict or set(doc) != {"version","rules"} or type(doc["version"]) is not int
                or not 1 <= doc["version"] < 2**63 or type(doc["rules"]) is not list
                or not 1 <= len(doc["rules"]) <= 256):
            raise ValueError("Invalid bundle")
        self.version = doc["version"]
        self.digest = hashlib.sha256(raw).hexdigest()
        self.index = {}
        names = set()
        for rule in doc["rules"]:
            if (type(rule) is not dict or set(rule) != {"id","when","action"}
                    or type(rule["id"]) is not str or not re.fullmatch("[a-z][a-z0-9-]{0,47}", rule["id"])
                    or rule["id"] in names or rule["action"] not in ("review", "would_block")
                    or type(rule["when"]) is not dict or not 1 <= len(rule["when"]) <= 12):
                raise ValueError("Invalid signature")
            names.add(rule["id"])
            predicates = tuple(_predicate(k,v) for k,v in rule["when"].items())
            self.index.setdefault(predicates[0][0], []).append((rule["id"],rule["action"],predicates))
        self.count = len(names)

    def match(self, facts: dict) -> Iterable[tuple[str, str]]:
        """A missing observation is never a negative match. Inbound blocking is disallowed."""
        for field, group in self.index.items():
            if field not in facts:
                continue
            for name, action, predicates in group:
                for key, low, high in predicates:
                    value = facts.get(key)
                    if high is None:
                        if type(value) is not type(low) or value != low:
                            break
                    elif type(value) is not int or not low <= value <= high:
                        break
                else:
                    yield name, action if facts.get("direction") == "outbound" else "review"


def location(primary: Path) -> Path:
    """Keep signatures and operational counters separate from source telemetry."""
    path = primary.with_name(primary.name+".inspection.db")
    if path.is_symlink():
        raise ValueError("Linked inspection store")
    return path


def active(primary: Path) -> Bundle:
    """Look up the pinned bytes. Never substitute another version for a missing release."""
    path = location(primary)
    pin = integrity.expected(path, PURPOSE)
    if pin is None:
        return Bundle()
    with connect(path, read_only=True) as db:
        row = db.execute("SELECT version,substr(body,1,?) FROM releases WHERE digest=?", (LIMIT+1,pin)).fetchone()
    if row is None or type(row[1]) is not bytes or hashlib.sha256(row[1]).hexdigest() != pin:
        raise ValueError("Untrusted signature store")
    bundle = Bundle(row[1])
    if row[0] != bundle.version:
        raise ValueError("Version mismatch")
    return bundle


def install(primary: Path, source: Path, trusted_digest: str) -> Bundle:
    """Enroll only bytes authenticated via an independent operator-provided fingerprint."""
    if not re.fullmatch("[0-9a-f]{64}", trusted_digest) or not source.is_file() or source.is_symlink():
        raise ValueError("Expected a regular file and a trusted SHA-256 fingerprint")
    with source.open("rb") as stream:
        raw = stream.read(LIMIT+1)
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), trusted_digest):
        raise ValueError("Update fingerprint mismatch")
    candidate = Bundle(raw)
    path = location(primary)
    path.parent.mkdir(exist_ok=True, parents=True)
    with connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS releases(version INTEGER PRIMARY KEY,
            digest TEXT UNIQUE NOT NULL,body BLOB NOT NULL,installed_ms INTEGER NOT NULL)""")
        current = active(primary)
        highest = db.execute("SELECT max(version) FROM releases").fetchone()[0]
        if candidate.version <= max(current.version, highest or 0):
            raise ValueError("Update must increase version")
        db.execute("INSERT INTO releases VALUES(?,?,?,?)",
                   (candidate.version,candidate.digest,raw,learning.now_ms()))
    # A crash before publication leaves only an inactive release. Recheck under a writer lock.
    with connect(path) as db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT max(version) FROM releases").fetchone()[0] != candidate.version:
            raise ValueError("Superseded release")
        integrity.pin(path, PURPOSE, candidate.digest)
    return active(primary)


def history(primary: Path) -> list[dict]:
    """Expose release numbers and hashes only."""
    path = location(primary)
    builtin = Bundle()
    selected = active(primary)
    rows = [dict(version=1, digest=builtin.digest, installed_ms=None)]
    if path.is_file():
        with connect(path, read_only=True) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='releases'").fetchone():
                rows.extend(dict(r) for r in db.execute("SELECT version,digest,installed_ms FROM releases ORDER BY version"))
    return [dict(row, active=row["digest"] == selected.digest) for row in rows]
