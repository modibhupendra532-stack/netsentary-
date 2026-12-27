"""Synthetic SQLite checks for additive session, forecast, baseline and health support."""

import json
import sys
import time
from time import monotonic, sleep
from dataclasses import replace
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from netsentry import forecast_v2, integrity, model_registry
from netsentry.baseline import HOUR_MS, update_host_baseline
from netsentry.database import connect, initialize_database
from netsentry.detect import run_detection, run_live_detection
from netsentry.health import Heartbeat, health_report, write_heartbeat
from netsentry.session_tracker import append_alert, get_session
from tests.test_detect import add


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "synthetic.db"
    initialize_database(path)
    return path


def _alert_id(db, timestamp):
    feature_id = add(db, timestamp, port=443 + timestamp // 1000 % 1000)
    return db.execute(
        """INSERT INTO alerts
           (feature_vector_id,created_at_ms,severity,risk_score,title,explanation,evidence_json)
           VALUES (?,?,'medium',50,'Synthetic','Test alert','[]')""",
        (feature_id, timestamp),
    ).lastrowid


def _rule_names(path):
    with connect(path) as db:
        return [json.loads(row["evidence_json"])[0]["detector"]
                for row in db.execute("SELECT evidence_json FROM alerts ORDER BY id")]


def test_sessions_group_by_source_and_end_after_idle_gap(db_path):
    gap_ms = 30 * 60 * 1000
    with connect(db_path) as db:
        first = _alert_id(db, 1_000_000)
        second = _alert_id(db, 1_001_000)
        third = _alert_id(db, 1_000_000 + gap_ms + 1_001)
        first_key = append_alert(db, "10.0.0.8", 1_000_000, "port_scan", 72, first)
        second_key = append_alert(db, "10.0.0.8", 1_001_000, "slow_scan", 48, second)
        third_key = append_alert(db, "10.0.0.8", 1_000_000 + gap_ms + 1_001, "dns_tunneling", 78, third)

    assert first_key == second_key
    assert third_key != second_key
    assert [stage["event_type"] for stage in
            get_session("10.0.0.8", 1_000_000, database_path=db_path)] == ["port_scan"]
    assert [stage["event_type"] for stage in
            get_session("10.0.0.8", 1_002_000, database_path=db_path)] == ["port_scan", "slow_scan"]
    assert [stage["event_type"] for stage in
            get_session("10.0.0.8", 1_000_000 + gap_ms + 1_002, database_path=db_path)] == ["dns_tunneling"]


def test_forecast_v2_abstains_without_a_model_and_never_raises(tmp_path):
    empty = tmp_path / "empty-models"
    assert forecast_v2.predict([], {}, empty).status == "not_trained"

    empty.mkdir()
    (empty / "broken.joblib").write_bytes(b"synthetic invalid metadata")
    (empty / "broken.json").write_text("{", encoding="utf-8")
    result = forecast_v2.predict([], {}, empty)
    assert result.status == "abstain"
    assert result.escalation_probability is None


def test_model_registry_returns_none_and_loads_newest_version(tmp_path):
    models = tmp_path / "models"
    assert model_registry.list_versions(models) == []
    assert model_registry.load_latest(models) is None
    models.mkdir()
    for version, created_at in (("v1", "2026-01-01T00:00:00Z"), ("v2", "2026-02-01T00:00:00Z")):
        integrity.save_model({"version": version}, models / f"{version}.joblib")
        (models / f"{version}.json").write_text(json.dumps({
            "version": version, "created_at": created_at, "horizon": 600,
            "classes": ["port_scan"], "metrics": {"f1": 0.7},
        }), encoding="utf-8")
    assert [item.version for item in model_registry.list_versions(models)] == ["v1", "v2"]
    latest = model_registry.load_latest(models)
    assert latest.version == "v2" and latest.model == {"version": "v2"}


def test_hourly_baseline_rebuilds_flow_byte_and_destination_counts(db_path):
    with connect(db_path) as db:
        add(db, HOUR_MS + 1_000, dst="8.8.8.8", port=443, size=120, sport=40001)
        add(db, HOUR_MS + 2_000, dst="8.8.8.8", port=80, size=180, sport=40002)
        add(db, 2 * HOUR_MS + 1_000, dst="1.1.1.1", port=53, size=40, sport=40003)
        assert update_host_baseline(db) == 2
        assert update_host_baseline(db, 0) == 2
        rows = db.execute(
            "SELECT * FROM host_baseline WHERE host_id='host' ORDER BY hour_start_ms"
        ).fetchall()
    assert (rows[0]["flows"], rows[0]["bytes"], rows[0]["distinct_destination_ips"],
            rows[0]["distinct_destination_ports"]) == (2, 300, 1, 2)
    assert (rows[1]["flows"], rows[1]["bytes"]) == (1, 40)


def _add_slow_scan_rows(db, start, count, spacing_ms, first_port=2000):
    for index in range(count):
        add(db, start + index * spacing_ms, src="10.1.0.9", dst="10.1.0.2",
            sport=40000 + index, port=first_port + index, direction="inbound",
            flags=2, size=60, packets=1, owner=None)


def test_slow_scan_fires_over_long_window_but_not_for_five_ports(db_path, tmp_path):
    slow = db_path
    few = tmp_path / "few.db"
    initialize_database(few)
    with connect(slow) as db:
        _add_slow_scan_rows(db, 1_000_000, 35, 20 * 60 * 1000)
    with connect(few) as db:
        _add_slow_scan_rows(db, 1_000_000, 5, 20 * 60 * 1000)

    run_detection(slow, anomaly=False)
    run_detection(few, anomaly=False)
    assert _rule_names(slow) == ["slow_scan"]
    assert _rule_names(few) == []


def test_slow_scan_does_not_duplicate_a_fast_port_scan(db_path):
    with connect(db_path) as db:
        _add_slow_scan_rows(db, 1_000_000, 14, 1_000)
    run_detection(db_path, anomaly=False)
    with connect(db_path) as db:
        _add_slow_scan_rows(db, 2_000_000, 21, 20 * 60 * 1000, first_port=2014)
    run_detection(db_path, anomaly=False)
    assert _rule_names(db_path) == ["port_scan"]


def test_live_slow_scan_uses_only_active_saved_exclusions(db_path: Path) -> None:
    """Prior fast scans outside live history are excluded until their alert is withdrawn."""
    with connect(db_path) as db:
        _add_slow_scan_rows(db, 1_000_000, 14, 1000)
    run_detection(db_path, anomaly=False)
    with connect(db_path) as db:
        _add_slow_scan_rows(db, 3_000_000, 20, 1_200_000, first_port=2014)
    last = 3_000_000 + 19 * 1_200_000
    assert run_live_detection(db_path, last) == 0
    with connect(db_path) as db:
        db.execute("UPDATE alerts SET evidence_json=json_set(evidence_json, '$[0].state', 'withdrawn')")
    assert run_live_detection(db_path, last) == 1
    assert "slow_scan" in _rule_names(db_path)


def test_live_analyzer_persists_session_and_forecast_v2(db_path):
    with connect(db_path) as db:
        _add_slow_scan_rows(db, 1_000_000, 14, 1_000)
    assert run_live_detection(db_path, 0) == 1
    with connect(db_path) as db:
        session_count = db.execute("SELECT COUNT(*) FROM session_events").fetchone()[0]
        rows = db.execute("SELECT status,model_version FROM forecasts_v2").fetchall()
    assert session_count == 1
    assert [(row["status"], row["model_version"]) for row in rows] == [("not_trained", "none")]


def test_health_report_and_health_cli_show_stale_and_ok(db_path, monkeypatch, capsys):
    now = time.time_ns() // 1_000_000
    with connect(db_path) as db:
        write_heartbeat(db, "analyzer", ts=now)
        write_heartbeat(db, "collector", ts=now - 121_000)
    reports = health_report(db_path, now_ms=now)
    assert [(item.component, item.status) for item in reports] == [
        ("analyzer", "OK"), ("collector", "STALE"),
    ]

    import run_netsentry

    settings = run_netsentry.load_settings()
    settings = replace(settings, database=replace(settings.database, path=db_path))
    monkeypatch.setattr(run_netsentry, "load_settings", lambda _path=None: settings)
    monkeypatch.setattr(sys, "argv", ["run_netsentry.py", "--health"])
    assert run_netsentry.main() == 0
    output = capsys.readouterr().out
    assert "SQLite | database_bytes=" in output and "wal_bytes=" in output and "reusable_bytes=" in output
    assert "analyzer | age=" in output and " | OK" in output
    assert "collector | age=" in output and " | STALE" in output


def test_heartbeat_worker_writes_immediately_and_stops(db_path):
    worker = Heartbeat(db_path, "test-component", interval_seconds=60)
    worker.start()
    try:
        deadline = monotonic() + 2
        while not health_report(db_path) and monotonic() < deadline:
            sleep(0.01)
        assert [(item.component, item.status) for item in health_report(db_path)] == [
            ("test-component", "OK"),
        ]
    finally:
        worker.stop()
    assert not worker._thread.is_alive()
