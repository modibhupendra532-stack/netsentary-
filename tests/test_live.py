"""Live alerting on recent flows."""

import logging

from netsentry.database import connect, initialize_database
from netsentry.live import live_pass
from netsentry.storage import Observation, store_observations


NOW = 1_790_000_000_000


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
                               asset_sensitivity={})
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
