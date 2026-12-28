"""Passive, locally retained review prompts, independent of automatic prevention."""

from collections import Counter
import json
import logging
import sqlite3
from ipaddress import ip_address
from pathlib import Path

from . import endpoint, indicator_rules as rules, learning, link_state, monitoring_status
from .database import connect
from .settings import Settings

LOG = logging.getLogger(__name__)
MINUTE = learning.MINUTE
SCHEMA = """
CREATE TABLE IF NOT EXISTS indicator_state(
    id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB NOT NULL, at_ms INTEGER, coverage TEXT,
    route TEXT, neighbour TEXT, session INTEGER);
INSERT OR IGNORE INTO indicator_state(id,salt) VALUES(1,randomblob(16));
CREATE TABLE IF NOT EXISTS prompts(
    minute INTEGER, category TEXT, reason TEXT, at_ms INTEGER, observations INTEGER,
    confidence TEXT, PRIMARY KEY(minute,category,reason)) WITHOUT ROWID;
"""


def location(primary: Path) -> Path:
    """Isolate aggregate findings from learning labels, actions and raw telemetry."""
    path = primary.with_name(primary.name+".indicators.db")
    if path.is_symlink() or path.resolve() == primary.resolve():
        raise ValueError("Unsafe indicator store")
    return path


def _pressure_only(db: sqlite3.Connection, minutes: list, coverage: dict) -> list:
    """Avoid loading a large capture into Python. Keep flood detection on verified buckets."""
    coverage["network"] = "flood_only"
    coverage["scored_minutes"] = 0
    results = []
    for minute, _, expected in minutes:
        bounds = (minute, minute+MINUTE)
        count = db.execute("""SELECT count(*) FROM network_events
            WHERE last_seen_ms>=? AND last_seen_ms<?""", bounds).fetchone()[0]
        if count != expected:
            continue
        coverage["scored_minutes"] += 1
        services = db.execute("""WITH peers AS (
            SELECT protocol,dst_ip,dst_port,src_ip,
                SUM(CASE WHEN protocol='TCP' THEN min(coalesce(syn_count,0),packet_count-coalesce(reply_count,0))
                    ELSE packet_count-coalesce(reply_count,0) END) AS n
            FROM network_events WHERE last_seen_ms>=? AND last_seen_ms<? AND direction='inbound'
                AND src_port>0 AND dst_port>0 AND src_ip!=dst_ip AND packet_count>coalesce(reply_count,0)
                AND ((protocol='TCP' AND (coalesce(tcp_flags,0)&16)=0 AND syn_count>0)
                  OR (protocol='UDP' AND src_port NOT IN (53,123,443,5353,5355)
                      AND dst_port NOT IN (5353,5355,1900)))
            GROUP BY protocol,dst_ip,dst_port,src_ip)
            SELECT protocol,dst_ip,sum(n),max(n),count(*) FROM peers
            GROUP BY protocol,dst_ip,dst_port HAVING sum(n)>=600""", bounds)
        for proto, dst, total, largest, peers in services:
            if proto == "UDP" and ip_address(dst).is_multicast:
                continue
            prompt = rules.pressure(minute+MINUTE, proto, total, largest, peers)
            if prompt:
                results.append(prompt)
    return results


def _network(path: Path, at: int, coverage: dict) -> tuple[list, int | None]:
    """Read only complete minutes from this capture session and verify their flow counts."""
    end = at//MINUTE*MINUTE
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        session = learning.state(db)["session"]
        minutes = list(db.execute(f"""SELECT minute,session,flows FROM learning_minutes
            WHERE {learning.GOOD} AND session=? AND minute>=? AND minute<? ORDER BY minute""",
                                  (session, end-10*MINUTE, end)))
        coverage["complete_minutes"] = len(minutes)
        if not minutes:
            coverage["network"] = "warming_up"
            return [], session
        if sum(row[2] for row in minutes) > 50000:
            return _pressure_only(db, minutes, coverage), session
        rows = db.execute("""SELECT last_seen_ms,src_ip,dst_ip,src_port,dst_port,protocol,direction,
            packet_count,byte_count,tcp_flags,syn_count,reply_count FROM network_events
            WHERE last_seen_ms>=? AND last_seen_ms<? ORDER BY last_seen_ms LIMIT 50001""",
                          (minutes[0][0], minutes[-1][0]+MINUTE)).fetchall()
        if len(rows) > 50000:
            return _pressure_only(db, minutes, coverage), session
    counts = Counter(r[0]//MINUTE*MINUTE for r in rows)
    eligible = [(m, s) for m, s, n in minutes if counts[m] == n]
    coverage["network"] = ("ok" if len(eligible) == len(minutes) and minutes[-1][0] >= end-2*MINUTE
                           else "partial")
    coverage["scored_minutes"] = len(eligible)
    return rules.network(eligible, rows), session


def _host(path: Path, at: int, coverage: dict) -> list:
    """Bound the query and expose visibility independently for each supporting channel."""
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        coverage["channels"] = {k: v for k, v in db.execute("SELECT source,status FROM endpoint_health")
                                if k in ("security", "sysmon", "defender", "system", "processes", "hosts_file")}
        events = db.execute("""SELECT at_ms,source,category,code,resource,signal,actor,account,peer,logon_type
            FROM endpoint_events WHERE at_ms>? AND at_ms<=? ORDER BY at_ms,id LIMIT 20001""",
                            (at-10*MINUTE, at)).fetchall()
    if len(events) > 20000:
        coverage["host"] = "capacity_exceeded"
        return []
    coverage["host"] = "ok"
    return rules.host(events)


def _save(primary: Path, at: int, session: int | None, link: link_state.Link | None,
          coverage: dict, findings: list[rules.Finding]) -> None:
    """Replace only the strongest repeated minute prompt. Store salted gateway fingerprints."""
    path = location(primary)
    with connect(path) as db:
        if (db.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone() and
                not db.execute("SELECT 1 FROM sqlite_master WHERE name='indicator_state'").fetchone()):
            raise ValueError("Not an indicator ledger")
        db.executescript("BEGIN IMMEDIATE;"+SCHEMA)
        old = db.execute("SELECT * FROM indicator_state").fetchone()
        if old["at_ms"] and at <= old["at_ms"]:
            return
        route = neighbour = None
        if link and session is not None:
            route = endpoint.tag(old["salt"], "route", (link.index, link.gateway))
            if link.mac:
                neighbour = endpoint.tag(old["salt"], "neighbour", link.mac)
            if old["session"] == session and old["route"] and at-old["at_ms"] <= 90000:
                if route != old["route"]:
                    findings.append(rules.Finding(at, "redirection", "default_gateway_changed", 1))
                elif neighbour and old["neighbour"] and neighbour != old["neighbour"]:
                    findings.append(rules.Finding(at, "arp_spoofing", "gateway_mac_changed", 1))
        db.execute("""UPDATE indicator_state SET at_ms=?,coverage=?,route=?,neighbour=?,session=? WHERE id=1""",
                   (at, json.dumps(coverage), route, neighbour, session))
        db.executemany("""INSERT INTO prompts VALUES(?,?,?,?,?,?)
            ON CONFLICT(minute,category,reason) DO UPDATE SET at_ms=excluded.at_ms,observations=excluded.observations
            WHERE excluded.observations>prompts.observations""", [
                (f.at_ms//MINUTE, f.category, f.reason, f.at_ms, f.count, f.confidence) for f in findings])
        db.execute("DELETE FROM prompts WHERE minute<?", (at//MINUTE-7*1440,))


def collect(cfg: Settings, *, bridge: bool = False) -> dict:
    """Evaluate independent sources, retaining explicit gaps when one is inaccessible."""
    health = monitoring_status.report(cfg)
    at = health["at_ms"]
    coverage = dict(network=health["learning"]["status"], host=health["endpoint"]["status"],
                    route="unavailable", arp="unavailable")
    findings, session, link = [], None, None
    if coverage["network"] == "ok":
        try:
            network, session = _network(learning.location(cfg), at, coverage)
            findings.extend(network)
        except (OSError, ValueError, sqlite3.Error) as exc:
            LOG.warning("Network indicator input unavailable (%s)", type(exc).__name__)
            coverage["network"] = "unavailable"
        try:
            if session is not None:
                link = link_state.snapshot(cfg.learning.interface)
            if link:
                coverage["route"] = "ok"
                coverage["arp"] = "ok" if link.mac else "no_mapping"
        except (OSError, ValueError, AttributeError) as exc:
            LOG.warning("Adapter metadata unavailable (%s)", type(exc).__name__)
    if coverage["host"] == "running":
        try:
            findings.extend(_host(endpoint.location(cfg), at, coverage))
        except (OSError, ValueError, sqlite3.Error) as exc:
            LOG.warning("Endpoint indicator input unavailable (%s)", type(exc).__name__)
            coverage["host"] = "unavailable"
        if bridge:
            # An existing observer may predate the two Defender event IDs. Do not
            # advance its cursor, interrupt capture or treat a failed read as clean.
            from .windows_events import Reader
            try:
                page = Reader().page("defender", 0, lookback_hours=1)
                coverage["defender_bridge"] = "partial" if page.backlog else "ok"
                extra = [dict(at_ms=e.at, code=e.code, source="defender", category="block",
                              actor=None, account=None, peer=None, signal=None, resource=None)
                         for e in page.entries if e.code in (1121, 1123) and at-10*MINUTE < e.at <= at]
                findings.extend(rules.host(sorted(extra, key=lambda row: row["at_ms"])))
            except (OSError, ValueError, AttributeError):
                coverage["defender_bridge"] = "unavailable"
    _save(cfg.database.path, at, session, link, coverage, findings)
    return coverage


def report(primary: Path) -> dict:
    """Return only aggregate evidence and channel health. Never expose raw peer or actor data."""
    path = location(primary)
    if not path.is_file():
        return dict(status="not_started", recent=[], coverage={}, last_ms=None)
    with connect(path, read_only=True) as db:
        db.execute("BEGIN")
        state = db.execute("SELECT at_ms,coverage FROM indicator_state WHERE id=1").fetchone()
        now = learning.now_ms()
        recent = [dict(row) for row in db.execute("""SELECT at_ms,category,reason,observations,confidence
            FROM prompts WHERE minute>=? AND at_ms<=? ORDER BY minute DESC,at_ms DESC LIMIT 100""",
                                               (now//MINUTE-7*1440, now))]
    for row in recent:
        row["label"] = rules.CATEGORIES[row["category"]]
    return dict(status="current" if 0 <= now-state[0] <= 90000 else "stale", last_ms=state[0],
                coverage=json.loads(state[1]), recent=recent)
