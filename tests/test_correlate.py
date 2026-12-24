"""Checks for evidence-based attribution, replay and ordered sequence windows."""

import sys
import sqlite3
from contextlib import contextmanager
from threading import Event
from time import time_ns
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import correlate
from netsentry.correlate import build_sequences, correlate_events
from netsentry.database import connect, initialize_database
from netsentry.storage import Observation, ProcessEvent, store_host_events, store_observations


@pytest.fixture
def path(tmp_path: Path) -> Path:
    db = tmp_path / "events.db"
    initialize_database(db)
    return db


def flow(db, *, ts=10_000, host="host", src="10.1.0.2", sport=5500, dst="10.1.0.1",
         dport=443, direction="outbound", protocol="TCP", hint=None):
    store_observations(db, host, "iface", [Observation(ts, src, sport, dst, dport, protocol, 64, direction)])
    if hint is not None:
        db.execute("UPDATE network_events SET process_id=? WHERE host_id=? AND src_ip=? AND src_port=?",
                   (hint, host, src, sport))


def evidence(db, *, ts=10_000, host="host", pid=40, start=100, local="10.1.0.2", port=5500,
             peer="10.1.0.1", rport=443, proto="TCP", status="ESTABLISHED", snapshot=True):
    events = [ProcessEvent(ts, pid, start, protocol=proto, local_ip=local, local_port=port,
                           remote_ip=peer, remote_port=rport, socket_status=status)]
    if snapshot:
        events.append(ProcessEvent(ts, pid, start, process_name="worker"))
    store_host_events(db, host, events)


def decisions(path):
    with connect(path) as db:
        return [tuple(row) for row in db.execute("""
            SELECT c.id, c.network_event_id, p.pid, p.process_name, c.observed_at_ms
            FROM correlated_events c LEFT JOIN process_events p ON p.id=c.process_event_id
            ORDER BY c.network_event_id
        """)]


@pytest.mark.parametrize("direction", ["outbound", "inbound", "local"])
def test_directed_matches(path, direction):
    with connect(path) as db:
        if direction == "inbound":
            flow(db, src="10.1.0.1", sport=443, dst="10.1.0.2", dport=5500, direction=direction)
        else:
            flow(db, direction=direction)
        evidence(db)
        if direction == "local":
            evidence(db, pid=90, local="10.1.0.1", port=443, peer="10.1.0.2", rport=5500)
    assert correlate_events(path, 5).matched == 1
    assert decisions(path)[0][2:4] == (40, "worker")


@pytest.mark.parametrize("changes", [
    {"host":"other"}, {"port":5501}, {"local":"10.1.0.3"}, {"peer":"10.1.0.8"},
    {"rport":80}, {"proto":"UDP"}, {"ts":15_001}, {"ts":4_999}, {"snapshot":False},
    {"start":None}, {"start":10_001}, {"pid":None}, {"pid":0}, {"local":"0.0.0.0"},
    {"peer":None,"rport":None,"status":"LISTEN"}, {"status":"TIME_WAIT"},
])
def test_insufficient_or_mismatched_evidence(path, changes):
    with connect(path) as db:
        flow(db)
        evidence(db, **changes)
    assert correlate_events(path, 5).unresolved == 1
    assert decisions(path)[0][2] is None


@pytest.mark.parametrize("hint,remote,port,wildcard,matched", [
    (40,None,None,False,True), (None,None,None,False,False), (41,None,None,False,False),
    (40,None,None,True,True), (40,"10.1.0.9",443,False,False),
    (40,None,443,False,False), (41,"10.1.0.1",443,False,False),
])
def test_udp_pid_and_peer(path, hint, remote, port, wildcard, matched):
    with connect(path) as db:
        flow(db, protocol="UDP", hint=hint)
        evidence(db, proto="UDP", status="NONE", local="0.0.0.0" if wildcard else "10.1.0.2",
                 peer=remote, rport=port)
    assert bool(correlate_events(path, 5).matched) == matched


def test_duplicate_late_and_conflicting_owners(path):
    with connect(path) as db:
        flow(db)
        flow(db)
    assert correlate_events(path, 5).unresolved == 1
    first = decisions(path)[0][:2]
    with connect(path) as db:
        evidence(db, ts=15_000)
        evidence(db, ts=15_000)
    stats = correlate_events(path, 5)
    assert (stats.matched, stats.updated, stats.inserted) == (1, 1, 0)
    assert correlate_events(path, 5).updated == 0
    with connect(path) as db:
        evidence(db, ts=5_000, pid=41)
    assert correlate_events(path, 5).unresolved == 1
    assert decisions(path) == [(*first, None, None, 10_000)]


def test_reused_pid_and_wrong_process_snapshot(path):
    with connect(path) as db:
        flow(db)
        evidence(db, ts=9_000, snapshot=False)
        store_host_events(db, "host", [ProcessEvent(11_000, 40, 900, process_name="new")])
    assert correlate_events(path, 5).unresolved == 1
    with connect(path) as db:
        store_host_events(db, "host", [ProcessEvent(9_000, 40, 100, process_name="old")])
    assert correlate_events(path, 5).unresolved == 1


def test_ipv6_normalization(path):
    with connect(path) as db:
        flow(db, src="2001:db8::2", dst="2001:db8::1")
        evidence(db, local="2001:0DB8:0:0:0:0:0:2", peer="2001:db8:0::1")
    assert correlate_events(path, 5).matched == 1


def test_updated_flow_replayed_and_concurrent_runs(path):
    with connect(path) as db:
        flow(db)
        evidence(db, ts=16_000)
    assert correlate_events(path, 5).matched == 0
    with connect(path) as db:
        flow(db, ts=12_000)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: correlate_events(path, 5), range(2)))
    assert sum(result.updated for result in results) == 1
    assert decisions(path) == [(1, 1, 40, "worker", 12_000)]


def test_sliding_windows_are_ordered_and_host_local(path):
    with connect(path) as db:
        for host, times in (("a", [40, 10, 30, 20]), ("b", [80, 60, 70])):
            for ts in times:
                flow(db, ts=ts, host=host, sport=ts, direction="unknown")
    correlate_events(path, 5)
    windows = list(build_sequences(path, 3))
    assert [[e.observed_at_ms for e in w] for w in windows] == [[10,20,30],[20,30,40],[60,70,80]]
    assert [w[0].host_id for w in windows] == ["a","a","b"]
    assert all(e.pid is None for w in windows for e in w)
    assert len(list(build_sequences(path, 2, stride=2))) == 3
    assert not list(build_sequences(path, 5))
    with pytest.raises(ValueError):
        list(build_sequences(path, 0))



def test_migration_restores_lookup_indexes_without_changing_decisions(path: Path) -> None:
    """Upgrading an existing database twice must keep IDs and bound the IPv6 lookup."""
    with connect(path) as db:
        flow(db)
        evidence(db)
        db.execute("DROP INDEX ix_process_port_time")
        db.execute("DROP INDEX ix_network_scan_source_target_time")
    correlate_events(path, 5)
    before = decisions(path)
    initialize_database(path)
    initialize_database(path)
    assert correlate_events(path, 5).updated == 0
    assert decisions(path) == before
    with connect(path) as db:
        plan = db.execute("""EXPLAIN QUERY PLAN SELECT pid FROM process_events
            WHERE host_id=? AND local_port=? AND protocol=? AND observed_at_ms BETWEEN ? AND ?""",
            ("host", 5500, "TCP", 0, 20000)).fetchall()
        assert any("ix_process_port_time" in row[3] for row in plan)
        assert "ix_network_scan_source_target_time" in {
            row[1] for row in db.execute("PRAGMA index_list(network_events)")}
        assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_concurrent_commit_rechecks_new_decisions(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A writer changing the flow after the snapshot must invalidate the pending decision."""
    with connect(path) as db:
        flow(db)
    original = correlate._decisions
    calls = []

    def change_after_read(*args):
        rows = original(*args)
        calls.append(len(rows))
        if len(calls) == 1:
            with connect(path) as writer:
                flow(writer, ts=10_100)
        return rows

    monkeypatch.setattr(correlate, "_decisions", change_after_read)
    assert correlate_events(path, 5).inserted == 1
    assert calls == [1, 1]
    with connect(path) as db:
        assert db.execute("SELECT observed_at_ms FROM correlated_events").fetchone()[0] == 10_100


def test_live_correlation_recovers_from_busy_database(path, monkeypatch):
    now = time_ns() // 1_000_000
    with connect(path) as db:
        flow(db, ts=now)
    stop = Event()
    attempts = []
    lock = sqlite3.connect(path)
    lock.execute("BEGIN IMMEDIATE")

    @contextmanager
    def immediate_timeout(database_path):
        db = sqlite3.connect(database_path, timeout=0)
        db.row_factory = sqlite3.Row
        try:
            yield db
        finally:
            db.close()

    def next_tick(_timeout):
        attempts.append(1)
        if len(attempts) == 1:
            assert decisions(path) == []
            lock.rollback()
        else:
            stop.set()

    monkeypatch.setattr(correlate, "connect", immediate_timeout)
    monkeypatch.setattr(stop, "wait", next_tick)
    try:
        assert correlate_events(path, 5, since_ms=now+1).inserted == 0
        correlate.follow_correlations(path, 5, stop)
        assert len(attempts) == 2 and len(decisions(path)) == 1
    finally:
        lock.close()



def test_host_capture_and_correlation_can_write_together(path):
    start = Event()

    def host_writer():
        with connect(path) as db:
            db.execute("PRAGMA busy_timeout=0")
            start.wait()
            for _ in range(12):
                evidence(db)

    def capture_writer():
        with connect(path) as db:
            db.execute("PRAGMA busy_timeout=0")
            start.wait()
            for ts in range(10_000, 10_025):
                flow(db, ts=ts)

    def reconciler():
        start.wait()
        for _ in range(12):
            correlate_events(path, 5)

    with ThreadPoolExecutor(max_workers=3) as pool:
        workers = [pool.submit(fn) for fn in (host_writer, capture_writer, reconciler)]
        start.set()
        for worker in workers:
            worker.result(timeout=15)
    assert correlate_events(path, 5).matched == 1
    with connect(path) as db:
        assert db.execute("SELECT packet_count FROM network_events").fetchone()[0] == 25
    assert len(decisions(path)) == 1
