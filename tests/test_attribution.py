"""Identity, lifecycle, reporting and sample health on isolated SQLite databases."""

import json
import socket
import sqlite3
from dataclasses import asdict
from queue import Queue
from threading import Event
from types import SimpleNamespace

import pytest

from netsentry import attribution, host
from netsentry.correlate import correlate_events, explain_match, match_process
from netsentry.database import connect, initialize_database
from netsentry.maintenance import purge_expired
from netsentry.settings import HostSettings, SettingsError
from netsentry.storage import ProcessEvent, ProcessLifecycle, store_host_events
from tests.test_correlate import evidence, flow, path


def test_existing_decisions_upgrade_in_place(tmp_path):
    db_path = tmp_path / "old.db"
    with sqlite3.connect(db_path) as old:
        old.execute("""CREATE TABLE correlated_events(id INTEGER PRIMARY KEY, network_event_id INTEGER,
            process_event_id INTEGER, observed_at_ms INTEGER)""")
    old.close()
    initialize_database(db_path)
    with connect(db_path) as db:
        flow(db)
        db.execute("INSERT INTO correlated_events(id,network_event_id,observed_at_ms) VALUES(42,1,10000)")
        assert attribution.coverage(db)["eligible"] == 0
    initialize_database(db_path)
    assert correlate_events(db_path, 5).updated == 1
    with connect(db_path) as db:
        assert tuple(db.execute("SELECT id,match_reason,identity_confidence FROM correlated_events").fetchone()) == (
            42, "missing_host_samples", "none")


def test_eligibility_evidence_replay_and_past_only_features(path):
    with connect(path) as db:
        flow(db)
        flow(db, protocol="ICMP", sport=None, dport=None)
        flow(db, sport=5501, direction="unknown")
        flow(db, sport=5502, protocol="UDP", hint=40)
        assert attribution.coverage(db)["percent"] is None
    first = correlate_events(path, 5)
    assert first.reasons == {"missing_host_samples": 2, "unsupported_transport": 1, "unknown_direction": 1}
    assert first.eligible == 2 and first.match_percent == 0
    assert json.loads(json.dumps(asdict(first)))["reasons"] == first.reasons
    with connect(path) as db:
        evidence(db, ts=11000, local="::ffff:10.1.0.2", peer="::ffff:10.1.0.1")
        evidence(db, ts=11000, port=5502, proto="UDP", peer=None, rport=None, status="NONE")
        row = db.execute("SELECT * FROM network_events WHERE id=1").fetchone()
        assert match_process(db, row, 5000, past_only=True) is None
        assert explain_match(db, row, 5000).confidence == "high"
    stats = correlate_events(path, 5)
    assert stats.matched == stats.eligible == stats.updated == 2 and stats.match_percent == 100
    assert correlate_events(path, 5).updated == 0
    with connect(path) as db:
        report = attribution.coverage(db)
        assert report["percent"] == 100
        assert {r["confidence"] for r in report["reasons"]} == {"high", "moderate", "none"}
        assert attribution.sample_health(db, 11001, 3) == {"Processes": "fresh", "Sockets": "fresh"}
        assert attribution.sample_health(db, 22000, 3) == {"Processes": "stale", "Sockets": "stale"}


@pytest.mark.parametrize("changes,reason", [
    ({"status": "LISTEN"}, "listener_or_inactive"),
    ({"start": None}, "unknown_identity"),
    ({"peer": "10.1.0.3"}, "peer_mismatch"),
    ({"local": "0.0.0.0"}, "unverified_binding"),
    ({"snapshot": False}, "missing_process_snapshot"),
    ({"port": 1234}, "no_socket"),
])
def test_unknown_owner_reasons(path, changes, reason):
    with connect(path) as db:
        flow(db)
        evidence(db, **changes)
    result = correlate_events(path, 5)
    assert result.reasons == {reason: 1} and result.matched == 0


def test_termination_and_reuse_block_assignment(path):
    with connect(path) as db:
        flow(db)
        evidence(db, ts=8000)
        store_host_events(db, "host", [ProcessLifecycle(9000, 40, 100, "terminated", None, None, "old")])
    assert correlate_events(path, 5).reasons == {"observed_exit": 1}
    with connect(path) as db:
        store_host_events(db, "host", [ProcessEvent(9400, 40, 9200)])
    assert correlate_events(path, 5).reasons == {"pid_reuse": 1}


def test_accounting_no_double_count_or_pid_conflation(path):
    with connect(path) as db:
        flow(db)
        flow(db, direction="inbound", src="10.1.0.1", sport=443, dst="10.1.0.2", dport=5500)
        evidence(db)
        flow(db, ts=74000, direction="local")
        evidence(db, ts=74000, start=72000)
        flow(db, host="elsewhere", direction="unknown")
    correlate_events(path, 5)
    with connect(path) as db:
        db.execute("INSERT INTO correlated_events(network_event_id,observed_at_ms) VALUES(1,10000)")
        assert attribution.coverage(db)["matched"] == 3
        apps = attribution.traffic(db, by_process=False)
        assert [(a["ownership"], a["upload"], a["download"], a["local_bytes"], a["other_bytes"])
                for a in apps] == [("assigned", 64, 64, 64, 0), ("unassigned", 0, 0, 0, 64)]
        rows = attribution.traffic(db, by_process=True, term="WORKER")
        assert [(r["process_start_ms"], r["packets"]) for r in rows] == [(100, 2), (72000, 1)]


def test_lifecycle_parent_chain_absence_reuse_and_retention(path):
    q = Queue()
    sampler = host._Sampler(q, host.HostStats())
    parent = ProcessEvent(100, 1, 10, process_name="parent")
    child = ProcessEvent(200, 2, 140, 1, "child")
    sampler._transitions(100, {1}, {1: parent})
    sampler._transitions(200, {1, 2}, {1: parent, 2: child})
    sampler._transitions(210, {1, 2}, {})  # restricted inspection
    sampler._transitions(220, {1, 2}, {1: ProcessEvent(220, 1, 215)})
    sampler._transitions(230, {1}, {})
    sampler._transitions(240, {1}, {})
    assert [e.event_type for e in q.queue] == ["baseline", "created", "terminated", "created", "terminated"]
    with connect(path) as db:
        store_host_events(db, "host", list(q.queue))
        chain = attribution.ancestry(db, 5)
        assert [e["process_start_ms"] for e in chain] == [140, 10]
    assert purge_expired(path, now_ms=100 * 86400000)["process_lifecycle"] == 5


def test_discovery_short_lived_process_new_socket_and_incomplete_poll(monkeypatch):
    q = Queue()
    stats = host.HostStats()
    sampler = host._Sampler(q, stats, slices=6)
    pids = [1]
    connections = []
    monkeypatch.setattr(host.psutil, "pids", lambda: pids)
    monkeypatch.setattr(host.psutil, "_ppid_map", lambda: {2: 1}, raising=False)
    monkeypatch.setattr(host.psutil, "net_connections", lambda kind: connections)
    monkeypatch.setattr(host.psutil, "net_io_counters", lambda: None)
    monkeypatch.setattr(host.psutil, "Process", lambda pid: SimpleNamespace(pid=pid, is_running=lambda: True))
    monkeypatch.setattr(sampler, "_process", lambda proc, cpu: ProcessEvent(
        200, proc.pid, 10 if proc.pid == 1 else 120, 1 if proc.pid == 2 else None))
    monkeypatch.setattr(host, "_now_ms", lambda: 100)
    stop = Event()
    sampler.poll(stop)
    pids.append(2)
    monkeypatch.setattr(host, "_now_ms", lambda: 200)
    connections.append(SimpleNamespace(pid=1, family=socket.AF_INET, type=socket.SOCK_STREAM,
        laddr=("10.1.0.2", 5500), raddr=("10.1.0.1", 443), status="ESTABLISHED"))
    sampler.poll(stop, discovery=True)
    sampler.poll(stop, discovery=True)
    with monkeypatch.context() as patch:
        def denied():
            raise PermissionError
        patch.setattr(host.psutil, "pids", denied)
        sampler.poll(stop, discovery=True)
        patch.setattr(host.psutil, "pids", lambda: [])
        sampler.poll(stop, discovery=True)
    assert 2 in sampler.active and stats.restricted == stats.read_errors == 1
    pids.remove(2)
    sampler.poll(stop, discovery=True)
    assert [e.event_type for e in q.queue if isinstance(e, ProcessLifecycle)] == ["baseline", "created", "terminated"]
    assert sum(isinstance(e, ProcessEvent) and e.protocol == "TCP" for e in q.queue) == 1
    assert stats.discovery_polls == 3 and stats.polls == 1


def test_interval_and_zero_denominator(path):
    assert HostSettings(True, 3).discovery_interval_ms == 500
    with pytest.raises(SettingsError):
        HostSettings(True, 3, 5)
    assert correlate_events(path, 5).match_percent is None
    with connect(path) as db:
        assert attribution.sample_health(db, 1000, 3) == {"Processes": "missing", "Sockets": "missing"}
