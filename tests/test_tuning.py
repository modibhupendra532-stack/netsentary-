"""Configurable thresholds, intensity scores and the UDP scan and brute-force rules."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import tuning
from netsentry.database import connect, initialize_database
from netsentry.detect import run_detection
from netsentry.settings import SettingsError, load_settings

from tests.test_detect import add


@pytest.fixture(autouse=True)
def reset_tuning():
    tuning.configure(None)
    yield
    tuning.configure(None)


def make_db(tmp_path, name="events.db"):
    db = tmp_path / name
    initialize_database(db)
    return db


def detectors(path):
    with connect(path) as db:
        return [(json.loads(r["evidence_json"])[0]["detector"], r["risk_score"], r["severity"])
                for r in db.execute("SELECT * FROM alerts ORDER BY id")]


def tcp_scan(db, ports):
    for i in range(ports):
        add(db, 1_000_000 + i * 100, src="10.1.0.9", dst="10.1.0.2", sport=40000, port=300 + i,
            direction="inbound", flags=2, size=60, packets=1, owner=None)


def test_shipped_config_loads_and_matches_defaults():
    settings = load_settings()
    assert tuning.merged(settings.detection.thresholds) == tuning.DEFAULTS
    assert settings.risk.weights == {"rule": 40.0, "anomaly": 30.0, "forecast": 30.0}


@pytest.mark.parametrize("weights", [
    {"bogus": 1},
    {"rule": -1},
    {"rule": True},
    {"rule": 0, "anomaly": 0, "forecast": 0},
])
def test_invalid_risk_weights_are_rejected(weights, tmp_path):
    from netsentry.settings import RiskSettings
    with pytest.raises(SettingsError):
        RiskSettings(weights)


@pytest.mark.parametrize("bad", [{"nope": {"min_ports": 5}}, {"port_scan": {"nope": 5}},
                                 {"port_scan": {"min_ports": -1}}, {"port_scan": {"min_ports": True}},
                                 {"port_scan": {"base_score": 99, "max_score": 80}},
                                 {"brute_force": {"service_ports": []}}])
def test_invalid_thresholds_are_rejected(bad, tmp_path):
    with pytest.raises(tuning.TuningError):
        tuning.merged(bad)
    config = tmp_path / "settings.yaml"
    text = open(load_settings.__globals__["DEFAULT_CONFIG"], encoding="utf-8").read()
    start = text.index("  thresholds:")
    end = text.index("\nforecasting:")
    config.write_text(text[:start] + "  thresholds: " + json.dumps(bad) + "\n" + text[end:], encoding="utf-8")
    with pytest.raises(SettingsError):
        load_settings(config)


def test_score_rises_with_strength_and_is_capped():
    base, top = tuning.score_for("port_scan", 1), tuning.score_for("port_scan", 8)
    assert base == 72 and top == 95
    assert base < tuning.score_for("port_scan", 2) < tuning.score_for("port_scan", 4) < top
    assert tuning.score_for("port_scan", 1000) == 95 and tuning.score_for("port_scan", 0.5) == 72


def test_bigger_scan_scores_higher(tmp_path):
    small, large = make_db(tmp_path, "a.db"), make_db(tmp_path, "b.db")
    with connect(small) as db:
        tcp_scan(db, 12)
    with connect(large) as db:
        tcp_scan(db, 100)
    run_detection(small, anomaly=False)
    run_detection(large, anomaly=False)
    (_, low, _), (_, high, _) = detectors(small)[0], detectors(large)[0]
    assert low == 72 and high > 85


def test_threshold_override_changes_detection(tmp_path):
    path = make_db(tmp_path)
    with connect(path) as db:
        tcp_scan(db, 14)
    tuning.configure({"port_scan": {"min_ports": 30}})
    assert run_detection(path, anomaly=False).active == 0
    tuning.configure({"port_scan": {"min_ports": 10}})
    assert run_detection(path, anomaly=False).active == 1


def test_udp_scan_detected_and_dns_replies_ignored(tmp_path):
    scan, benign = make_db(tmp_path, "scan.db"), make_db(tmp_path, "benign.db")
    with connect(scan) as db:
        for i in range(14):
            add(db, 1_000_000 + i * 100, src="10.1.0.9", dst="10.1.0.2", sport=40000, port=1000 + i,
                direction="inbound", proto="UDP", flags=0, size=60, packets=1, owner=None)
    assert run_detection(scan, anomaly=False).active == 1
    assert detectors(scan)[0][0] == "udp_scan"
    with connect(benign) as db:
        for i in range(20):
            stamp = 1_000_000 + i * 100
            add(db, stamp, src="10.1.0.2", dst="8.8.8.8", sport=50000 + i, port=53, proto="UDP",
                flags=0, size=70, packets=1, owner=None)
            add(db, stamp + 50, src="8.8.8.8", dst="10.1.0.2", sport=53, port=50000 + i, direction="inbound",
                proto="UDP", flags=0, size=120, packets=1, owner=None)
    assert run_detection(benign, anomaly=False).active == 0


def test_brute_force_needs_a_login_service_and_many_attempts(tmp_path):
    attack, web, few = (make_db(tmp_path, n) for n in ("a.db", "w.db", "f.db"))
    for path, port, count in ((attack, 22, 20), (web, 443, 20), (few, 22, 6)):
        with connect(path) as db:
            for i in range(count):
                add(db, 1_000_000 + i * 300, src="10.1.0.9", dst="10.1.0.2", sport=41000 + i, port=port,
                    direction="inbound", flags=2, size=60, packets=1, owner=None)
    assert run_detection(attack, anomaly=False).active == 1
    assert detectors(attack)[0][0] == "brute_force"
    assert run_detection(web, anomaly=False).active == 0
    assert run_detection(few, anomaly=False).active == 0


def test_growing_scan_raises_the_existing_alert(tmp_path):
    from netsentry.live import live_pass
    path = make_db(tmp_path)
    with connect(path) as db:
        for i in range(14):
            add(db, 1_000_000 + i * 100, src="10.1.0.9", dst="10.1.0.2", sport=40000, port=300 + i,
                direction="inbound", flags=2, size=60, packets=1, owner=None)
    run_detection(path, anomaly=False)
    first = detectors(path)
    assert len(first) == 1
    with connect(path) as db:
        for i in range(14, 100):
            add(db, 1_000_000 + i * 100, src="10.1.0.9", dst="10.1.0.2", sport=40000, port=300 + i,
                direction="inbound", flags=2, size=60, packets=1, owner=None)
    assert run_detection(path, anomaly=False).active == 1
    grown = detectors(path)
    assert len(grown) == 1 and grown[0][1] > first[0][1]


def test_saturated_scan_still_reports_its_real_size(tmp_path):
    path = make_db(tmp_path)
    with connect(path) as db:
        for i in range(120):
            add(db, 1_000_000 + i * 20, src="10.1.0.9", dst="10.1.0.2", sport=40000, port=300 + i,
                direction="inbound", flags=2, size=60, packets=1, owner=None)
    run_detection(path, anomaly=False)
    with connect(path) as db:
        for i in range(120, 1000):
            add(db, 1_000_000 + i * 20, src="10.1.0.9", dst="10.1.0.2", sport=40000, port=300 + i,
                direction="inbound", flags=2, size=60, packets=1, owner=None)
    run_detection(path, anomaly=False)
    with connect(path) as db:
        rows = db.execute("SELECT evidence_json, risk_score FROM alerts").fetchall()
    assert len(rows) == 1
    ports = [e["value"] for e in json.loads(rows[0][0]) if e.get("metric") == "distinct_syn_only_ports"]
    assert ports and ports[0] >= 900


def test_forecast_and_dashboard_settings_load(tmp_path):
    settings = load_settings(Path(__file__).resolve().parents[1] / "config" / "settings.yaml")
    assert settings.forecasting.live_interval_seconds == 30
    assert settings.dashboard.refresh_seconds == 2
