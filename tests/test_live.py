"""Live alerting on recent flows."""

import logging

from netsentry.database import connect, initialize_database
from netsentry.live import live_pass
from netsentry.storage import Observation, store_observations


NOW = 1_790_000_000_000


def _process_collector(path, finished, errors):
    """Write a small SYN scan from a separate OS process."""
    try:
        import time

        from netsentry.database import connect
        from netsentry.storage import Observation, store_observations

        # Process startup time must not age the samples out of the live lookback.
        start_ms = time.time_ns() // 1_000_000
        items = [Observation(start_ms + index * 10, "10.0.0.9", 40000, "10.0.0.5",
                             2000 + index, "TCP", 60, "inbound", 2)
                 for index in range(24)]
        with connect(path) as db:
            for offset in range(0, len(items), 3):
                store_observations(db, "host", "eth0", items[offset:offset + 3])
                time.sleep(0.25)
        finished.set()
    except BaseException as exc:
        errors.put(f"collector: {type(exc).__name__}: {exc}")


def _process_analyzer(path, stop, errors):
    """Run the actual alert loop in a separate OS process."""
    try:
        from netsentry.live import follow_alerts

        follow_alerts(path, 5, stop)
    except BaseException as exc:
        errors.put(f"analyzer: {type(exc).__name__}: {exc}")


def scan(path, start, ports=20, source="10.0.0.9"):
    items = [Observation(start + i, source, 40000, "10.0.0.5", 1000 + i, "TCP", 60, "inbound", 2)
             for i in range(ports)]
    with connect(path) as db:
        store_observations(db, "host", "eth0", items)


def alerts(path):
    with connect(path) as db:
        return db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]


def test_live_pass_alerts_once(tmp_path):
    path = tmp_path / "live.db"
    initialize_database(path)
    scan(path, NOW)
    assert live_pass(path, 5, NOW - 15_000) == 1
    assert live_pass(path, 5, NOW - 15_000) == 0
    assert alerts(path) == 1


def test_live_pass_ignores_quiet_traffic_and_keeps_old_alerts(tmp_path):
    path = tmp_path / "live.db"
    initialize_database(path)
    scan(path, NOW)
    live_pass(path, 5, NOW - 15_000)
    scan(path, NOW + 3_600_000, ports=3, source="10.0.0.7")
    assert live_pass(path, 5, NOW + 3_590_000) == 0
    assert alerts(path) == 1


def test_live_pass_scores_risk_in_the_same_pass(tmp_path):
    import json

    path = tmp_path / "live.db"
    initialize_database(path)
    scan(path, NOW)
    live_pass(path, 5, NOW - 15_000)
    with connect(path) as db:
        evidence = json.loads(db.execute("SELECT evidence_json FROM alerts").fetchone()[0])
    assert "components" in evidence[-1]


def test_live_pass_escalates_port_scan_explanation_and_logs_once(tmp_path, caplog):
    import json

    path = tmp_path / "live.db"
    initialize_database(path)
    scan(path, NOW, ports=20)
    assert live_pass(path, 5, NOW - 15_000) == 1
    with connect(path) as db:
        old_score = db.execute("SELECT risk_score FROM alerts").fetchone()[0]

    scan(path, NOW + 1_000, ports=1_000)
    caplog.clear()
    with caplog.at_level(logging.INFO, logger="netsentry.detect"):
        assert live_pass(path, 5, NOW + 1_000) == 0

    with connect(path) as db:
        rows = db.execute("SELECT risk_score,explanation,evidence_json FROM alerts").fetchall()
    assert len(rows) == 1
    assert rows[0]["risk_score"] == 95
    assert "distinct_syn_only_ports=1000" in rows[0]["explanation"]
    assert "distinct_syn_only_ports=20" not in rows[0]["explanation"]
    updates = [record.getMessage() for record in caplog.records
               if record.getMessage().startswith("ALERT UPDATED:")]
    assert updates == [f"ALERT UPDATED: port_scan {old_score:g} -> 95 (ports 20 -> 1000)"]
    assert len(json.loads(rows[0]["evidence_json"])) > 1


def test_reference_and_incremental_live_outputs_are_byte_identical(tmp_path, monkeypatch):
    from collections import deque

    from netsentry import detect, features
    from netsentry.correlate import correlate_events
    from netsentry.risk import run_risk_scoring

    def build(path):
        initialize_database(path)
        items = [
            Observation(NOW + index * 65, "10.0.0.9", 40_000, "10.0.0.5",
                        10_000 + index, "TCP", 60, "inbound", 2)
            for index in range(1_000)
        ]
        items.extend(
            Observation(NOW + index * 400, f"10.0.1.{index % 20 + 1}", 45_000 + index,
                        "10.0.0.5", 443 + index % 4, "TCP", 300 + index % 1_000,
                        "inbound" if index % 2 else "outbound", 16)
            for index in range(100)
        )
        items.extend(
            Observation(NOW + index * 100, source, 43_000, "10.0.0.5", 20_000 + index,
                        "UDP", 80, "inbound")
            for source in ("10.0.0.7", "10.0.0.8")
            for index in range(20)
        )
        items.extend(
            Observation(NOW + 3_000 + index * 100, "10.0.0.5", 20_000 + index,
                        "10.0.0.8", 43_000, "UDP", 80, "outbound")
            for index in range(20)
        )
        with connect(path) as db:
            store_observations(db, "bench-host", "eth0", items)

    class ReferenceFeatureWindow:
        def __init__(self):
            self.flows = deque()

        def clear(self):
            self.flows.clear()

        def expire(self, start):
            while self.flows and self.flows[0].ts <= start:
                self.flows.popleft()

        def append(self, flow):
            self.flows.append(flow)

        def network_dns(self, seconds):
            return features._network_dns_reference(tuple(self.flows), seconds)

    class ReferenceBaselineWindow:
        def __init__(self, maximum):
            self.records = deque(maxlen=maximum)

        def clear(self):
            self.records.clear()

        def append(self, record):
            self.records.append(record)

        def baseline(self, current):
            return features._baselines_reference(current, self.records)

    def outputs(path):
        correlate_events(path, 5, since_ms=NOW - 15_000)
        features.build_feature_vectors(path, correlation_seconds=5, since_ms=NOW - 15_000)
        detect.run_live_detection(path, NOW - 15_000)
        run_risk_scoring(path)
        with connect(path) as db:
            vectors = [row[0] for row in db.execute(
                "SELECT features_json FROM feature_vectors ORDER BY id")]
            alerts = [tuple(row) for row in db.execute(
                "SELECT risk_score,evidence_json,explanation FROM alerts ORDER BY id")]
        return vectors, alerts

    reference_path = tmp_path / "reference.db"
    optimized_path = tmp_path / "optimized.db"
    build(reference_path)
    build(optimized_path)
    with monkeypatch.context() as patch:
        patch.setattr(features, "_FeatureWindow", ReferenceFeatureWindow)
        patch.setattr(features, "_BaselineWindow", ReferenceBaselineWindow)
        patch.setattr(detect, "_rules", lambda event, history, probes=None:
                      detect._rules_reference(event, history))
        reference = outputs(reference_path)
    optimized = outputs(optimized_path)

    assert optimized == reference


def test_live_repeat_cache_matches_legacy_and_queries_once_per_scope(tmp_path, monkeypatch, caplog):
    import json

    from netsentry import detect

    def build(path):
        initialize_database(path)
        with connect(path) as db:
            for source, start, count in (
                ("10.0.0.9", NOW, 30),
                ("10.0.0.8", NOW + 120_000, 18),
                ("10.0.0.9", NOW + 600_000, 18),
            ):
                for index in range(count):
                    stamp = start + index
                    flow_id = db.execute("""INSERT INTO network_events
                        (host_id,interface,first_seen_ms,last_seen_ms,src_ip,dst_ip,src_port,dst_port,
                         protocol,packet_count,byte_count,direction,tcp_flags)
                        VALUES ('host','eth0',?,?,?,?,?,?, 'TCP',1,60,'inbound',2)""",
                        (stamp, stamp, source, "10.0.0.5", 40000, 1000 + index)).lastrowid
                    cid = db.execute("""INSERT INTO correlated_events(network_event_id,observed_at_ms)
                        VALUES (?,?)""", (flow_id, stamp)).lastrowid
                    vector = {"network": {"packet_count": 1, "byte_count": 60,
                                          "unique_destination_count": 1, "unique_port_count": count,
                                          "outbound_packets": 0, "inbound_packets": 1},
                              "dns": {}, "process": {}, "baseline": {}}
                    db.execute("""INSERT INTO feature_vectors
                        (correlated_event_id,window_start_ms,window_end_ms,schema_version,features_json)
                        VALUES (?,?,?,1,?)""", (cid, stamp - 60_000, stamp, json.dumps(vector)))

                    # Victim replies arrive after the probe; they must not be mistaken for scan probes.
                    reply_stamp = stamp + 1
                    reply_id = db.execute("""INSERT INTO network_events
                        (host_id,interface,first_seen_ms,last_seen_ms,src_ip,dst_ip,src_port,dst_port,
                         protocol,packet_count,byte_count,direction,tcp_flags)
                        VALUES ('host','eth0',?,?,?,?,?,?, 'TCP',1,60,'outbound',18)""",
                        (reply_stamp, reply_stamp, "10.0.0.5", source, 1000 + index, 40000)).lastrowid
                    reply_cid = db.execute("""INSERT INTO correlated_events(network_event_id,observed_at_ms)
                        VALUES (?,?)""", (reply_id, reply_stamp)).lastrowid
                    reply_vector = {"network": {"packet_count": 1, "byte_count": 60,
                                                "unique_destination_count": 1, "unique_port_count": 1,
                                                "outbound_packets": 1, "inbound_packets": 0},
                                    "dns": {}, "process": {}, "baseline": {}}
                    db.execute("""INSERT INTO feature_vectors
                        (correlated_event_id,window_start_ms,window_end_ms,schema_version,features_json)
                        VALUES (?,?,?,1,?)""", (reply_cid, reply_stamp - 60_000, reply_stamp,
                                                  json.dumps(reply_vector)))

    lookup_marker = "json_extract(a.evidence_json,'$[0].detector')"

    def run(path, legacy):
        count = [0]
        original_connect = connect

        def traced_connect(database_path, **kwargs):
            from contextlib import contextmanager

            @contextmanager
            def open_connection():
                with original_connect(database_path, **kwargs) as db:
                    def trace(sql):
                        if lookup_marker in sql:
                            count[0] += 1
                    db.set_trace_callback(trace)
                    yield db
            return open_connection()

        monkeypatch.setattr(detect, "connect", traced_connect)
        if legacy:
            def uncached(db, cache, key, event, alert):
                return db.execute(detect._REPEAT_ALERT_SQL, (
                    alert.detector, event.host, event.iface, event.src, event.dst,
                    event.end, detect._cooldown_ms(),
                )).fetchone()
            monkeypatch.setattr(detect, "_repeat_alert", uncached)
        with caplog.at_level(logging.INFO, logger="netsentry.detect"):
            detect.run_live_detection(path, NOW - 1_000)
        updates = [record.getMessage() for record in caplog.records
                   if record.name == "netsentry.detect"
                   and record.getMessage().startswith("ALERT UPDATED:")]
        caplog.clear()
        with original_connect(path) as db:
            rows = [tuple(row) for row in db.execute(
                "SELECT risk_score,severity,explanation,evidence_json FROM alerts ORDER BY id")]
        return rows, updates, count[0]

    legacy_path = tmp_path / "legacy-repeat.db"
    cached_path = tmp_path / "cached-repeat.db"
    build(legacy_path)
    build(cached_path)
    legacy_rows, legacy_logs, legacy_queries = run(legacy_path, True)
    monkeypatch.undo()
    cached_rows, cached_logs, cached_queries = run(cached_path, False)

    assert cached_rows == legacy_rows
    assert cached_logs == legacy_logs
    assert len(cached_rows) == 3
    assert cached_queries < legacy_queries // 4
    assert cached_queries <= 2 * len(cached_rows)


def test_collector_and_analyzer_processes_share_database_without_lock_failure(tmp_path):
    import multiprocessing
    import time
    from queue import Empty

    path = tmp_path / "process-live.db"
    initialize_database(path)
    context = multiprocessing.get_context("spawn")
    stop = context.Event()
    collector_finished = context.Event()
    errors = context.Queue()
    analyzer = context.Process(target=_process_analyzer, args=(path, stop, errors))
    collector = context.Process(
        target=_process_collector, args=(path, collector_finished, errors))
    analyzer.start()
    collector.start()
    found = False
    deadline = time.monotonic() + 45
    try:
        while time.monotonic() < deadline:
            if not analyzer.is_alive():
                break
            with connect(path) as db:
                found = db.execute("""SELECT 1 FROM alerts
                    WHERE json_extract(evidence_json,'$[0].detector')='port_scan' LIMIT 1""").fetchone() is not None
            if found:
                break
            time.sleep(0.1)
    finally:
        collector.join(15)
        stop.set()
        analyzer.join(15)
        if collector.is_alive():
            collector.terminate()
            collector.join()
        if analyzer.is_alive():
            analyzer.terminate()
            analyzer.join()

    failures = []
    while True:
        try:
            failures.append(errors.get_nowait())
        except Empty:
            break
    assert collector_finished.is_set()
    assert collector.exitcode == 0
    assert analyzer.exitcode == 0
    assert found
    assert not any("locked" in message.lower() for message in failures)
    assert failures == []


def test_follow_alerts_clears_thread_priority(tmp_path):
    from threading import Event

    from netsentry import database
    from netsentry.live import follow_alerts

    path = tmp_path / "live.db"
    initialize_database(path)
    stop = Event()
    stop.set()
    follow_alerts(path, 5, stop)
    assert getattr(database._local, "urgent", False) is False


def test_live_forecast_worker_writes_forecasts_while_writers_run(tmp_path):
    from threading import Event, Thread
    from types import SimpleNamespace

    from netsentry.live import follow_forecasts

    path = tmp_path / "live.db"
    initialize_database(path)
    import random

    rng = random.Random(2)  # Varied traffic, so there is something for the forecast model to learn
    items = [Observation(NOW + i * 4_000, "10.0.0.5", 50000 + i, rng.choice(["93.184.216.34", "10.0.0.7", "8.8.8.8"]),
                         rng.choice([443, 53, 22]), rng.choice(["TCP", "UDP"]), rng.randint(60, 1500),
                         rng.choice(["outbound", "inbound"]), 16) for i in range(400)]
    with connect(path) as db:
        store_observations(db, "host", "eth0", items)
    live_pass(path, 5, NOW - 15_000)
    from netsentry.correlate import correlate_events
    from netsentry.features import build_feature_vectors
    correlate_events(path, 5)
    build_feature_vectors(path, correlation_seconds=5)
    settings = SimpleNamespace(live_interval_seconds=0.05, sequence_length=20, horizon_seconds=600,
                               asset_sensitivity={}, model_dir=tmp_path / "models")
    stop = Event()
    worker = Thread(target=follow_forecasts, args=(path, settings, None, stop))
    worker.start()
    # Another connection commits during the run, which a batch forecast would reject as unstable.
    for i in range(5):
        scan(path, NOW + 10_000_000 + i * 100, ports=1, source=f"10.0.1.{i}")
        stop.wait(0.2)
    stop.set()
    worker.join(30)
    with connect(path) as db:
        rows = db.execute("SELECT COUNT(*) FROM forecasts").fetchone()[0]
    assert rows >= 1
