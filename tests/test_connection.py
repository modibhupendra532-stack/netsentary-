"""Connection settings that keep concurrent writers from stalling each other."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry.database import connect, initialize_database


def test_connections_use_wal_with_normal_sync(tmp_path):
    path = tmp_path / "t.db"
    initialize_database(path)
    with connect(path) as db:
        assert db.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert db.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL


def test_growth_and_passive_checkpoint_with_reader(tmp_path: Path) -> None:
    """A pinned WAL reader keeps a consistent view until its transaction ends."""
    from netsentry.database import storage_usage

    path = tmp_path / "growth.db"
    initialize_database(path)
    with connect(path) as db, connect(path, read_only=True) as reader:
        reader.execute("BEGIN")
        assert reader.execute("SELECT COUNT(*) FROM process_events").fetchone()[0] == 0
        db.execute("INSERT INTO process_events(host_id,observed_at_ms) VALUES('lab',1)")
        db.commit()
        sizes = storage_usage(path)
        assert sizes["database_bytes"] > 0 and sizes["wal_bytes"] > 0
        assert sizes["reusable_bytes"] >= 0
        busy, frames, copied = db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        assert busy == 0 and copied < frames
        assert reader.execute("SELECT COUNT(*) FROM process_events").fetchone()[0] == 0
        reader.commit()
        busy, frames, copied = db.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        assert busy == 0 and copied == frames
        assert reader.execute("SELECT COUNT(*) FROM process_events").fetchone()[0] == 1


def test_slow_write_lock_is_reported(tmp_path, caplog):
    import logging
    import threading
    import time

    from netsentry import database

    path = tmp_path / "t.db"
    initialize_database(path)
    database.LOCK_WAIT_WARN_SECONDS = 0.05
    try:
        started = threading.Event()

        def hold():
            with connect(path) as db, database.write_transaction(db):
                started.set()
                time.sleep(0.3)

        worker = threading.Thread(target=hold, name="holder-thread")
        worker.start()
        started.wait()
        with caplog.at_level(logging.WARNING), connect(path) as db, database.write_transaction(db):
            pass
        worker.join()
    finally:
        database.LOCK_WAIT_WARN_SECONDS = 1.0
    assert "held by holder-thread" in caplog.text


def test_urgent_writer_goes_before_waiting_bulk_writer(tmp_path):
    import threading
    import time

    from netsentry import database

    path = tmp_path / "t.db"
    initialize_database(path)
    order = []
    holding, release = threading.Event(), threading.Event()

    def holder():
        with connect(path) as db, database.write_transaction(db):
            holding.set()
            release.wait()

    def writer(name, urgent):
        database.set_priority(urgent)
        with connect(path) as db, database.write_transaction(db):
            order.append(name)

    first = threading.Thread(target=holder)
    first.start()
    holding.wait()
    bulk = threading.Thread(target=writer, args=("bulk", False))
    bulk.start()
    time.sleep(0.1)
    urgent = threading.Thread(target=writer, args=("urgent", True))
    urgent.start()
    time.sleep(0.1)
    release.set()
    for t in (first, bulk, urgent):
        t.join(5)
    assert order[0] == "urgent"


def test_bulk_writer_is_not_starved_by_a_stuck_urgent_waiter(tmp_path):
    import threading
    import time

    from netsentry import database

    path = tmp_path / "t.db"
    initialize_database(path)
    database.BULK_YIELD_SECONDS = 0.2
    try:
        with database._turn:
            database._urgent_waiting += 1  # An urgent writer that never gets the lock
        started = time.monotonic()
        with connect(path) as db, database.write_transaction(db):
            waited = time.monotonic() - started
        assert waited < 1.5
    finally:
        with database._turn:
            database._urgent_waiting -= 1
        database.BULK_YIELD_SECONDS = 0.5


def test_host_events_are_stored_in_multi_row_statements(tmp_path):
    from netsentry import storage
    from netsentry.storage import NetworkCounters, ProcessEvent, store_host_events

    path = tmp_path / "t.db"
    initialize_database(path)
    batch = [ProcessEvent(1000 + i, 100 + i, 1, None, f"p{i}", "e", "u", 0.5, 10 + i, "TCP", "10.0.0.1",
                          2000 + i, "10.0.0.2", 443, "ESTABLISHED") for i in range(95)]
    batch += [NetworkCounters(5000 + i, i, 2 * i, i, i) for i in range(7)]
    batch.append(ProcessEvent(9999, 1, 1, None, "solo"))  # A process sample without socket fields
    assert storage._ROWS_PER_STATEMENT * 16 < 999
    with connect(path) as db:
        store_host_events(db, "host", batch)
        count = db.execute("SELECT COUNT(*) FROM process_events").fetchone()[0]
        names = {r[0] for r in db.execute("SELECT process_name FROM process_events")}
        counters = db.execute("SELECT COUNT(*), SUM(bytes_sent) FROM host_network_counters").fetchone()
    assert count == 96 and "p94" in names and "solo" in names
    assert tuple(counters) == (7, sum(range(7)))


def test_host_writer_retries_a_transient_cross_process_database_lock(tmp_path, monkeypatch, caplog):
    import logging
    import sqlite3
    from queue import Queue
    from threading import Event

    from netsentry import host
    from netsentry.storage import NetworkCounters

    path = tmp_path / "host-retry.db"
    initialize_database(path)
    events = Queue()
    events.put(NetworkCounters(1000, 1, 2, 3, 4))
    stats = host.HostStats()
    finished, failed, stop = Event(), Event(), Event()
    finished.set()
    original_store = host.store_host_events
    calls = 0

    def store_with_one_busy_failure(db, host_id, batch):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise sqlite3.OperationalError("database is locked")
        return original_store(db, host_id, batch)

    monkeypatch.setattr(host, "store_host_events", store_with_one_busy_failure)
    monkeypatch.setattr(host.time, "sleep", lambda _seconds: None)
    with caplog.at_level(logging.WARNING, logger="netsentry.host"):
        host._write(events, path, "host", stats, finished, failed, stop)

    assert calls == 2
    assert not failed.is_set()
    assert "Retrying host telemetry batch" in caplog.text
    with connect(path) as db:
        assert db.execute("SELECT COUNT(*) FROM host_network_counters").fetchone()[0] == 1


def test_multi_row_flow_upsert_matches_one_row_at_a_time(tmp_path):
    import random

    from netsentry.storage import Observation, store_observations

    rng = random.Random(7)
    batch = []
    for i in range(300):
        proto = rng.choice(["TCP", "UDP"])
        flags = rng.choice([None, 2, 16, 18, 4]) if proto == "TCP" else None
        dns = rng.random() < 0.08
        batch.append(Observation(
            10_000 + i * 700 + rng.randint(0, 50), rng.choice(["10.0.0.1", "10.0.0.2"]), rng.choice([1000, 2000, None]),
            rng.choice(["10.0.1.1", "10.0.1.2", "10.0.1.3"]), rng.choice([53, 80, 443]), proto, rng.randint(40, 900),
            rng.choice(["inbound", "outbound"]), flags,
            dns_query="a.example.com" if dns else None, dns_questions=("a.example.com", "b.example.com") if dns else None,
            dns_response_size=rng.choice([None, 120]) if dns else None))
    tables = []
    for name, size in (("one", 1), ("many", 100)):
        path = tmp_path / f"{name}.db"
        initialize_database(path)
        with connect(path) as db:
            for i in range(0, len(batch), size):  # size 1 stores each observation on its own
                store_observations(db, "h", "if", batch[i:i + size])
            tables.append((
                [tuple(r) for r in db.execute("SELECT * FROM network_events ORDER BY id")],
                [tuple(r) for r in db.execute("SELECT * FROM flow_dns_domains ORDER BY network_event_id,name")]))
    assert tables[0] == tables[1]
    assert len(tables[0][0]) < 300  # Several observations really were merged into one flow
