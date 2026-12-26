"""Exercise the passive collector and rule comparison through real SQLite pipelines."""

import hashlib
import json
from dataclasses import replace

import pytest

from netsentry import learning as ledger, tuning
from netsentry.database import connect, initialize_database
from netsentry.learning_rules import analyze, compact
from netsentry.settings import LearningSettings, SettingsError, load_settings
from netsentry.storage import Observation, store_observations
from scripts import learn

T = 1_800_000
END = T + ledger.MINUTE


@pytest.fixture
def path(tmp_path):
    """Start on a UTC minute boundary after a healthy warmup."""
    file = tmp_path / "learning.db"
    ledger.initialize(file)
    tuning.configure(load_settings().detection.thresholds)
    with connect(file) as db:
        sid = ledger.begin(db, T-5000, "wifi", 123, 1, "config")
        for at in range(T, END+1, 5000):
            ledger.record(db, sid, at, 11000, None)
    return file


def flow(sport, port, at=T+1000, flags=2):
    """A local database observation, never transmitted."""
    return Observation(at, "192.0.2.2", sport, "192.0.2.1", port, "TCP", 60, "inbound", flags)


def run_rules(path, packets):
    """Exercise storage, correlation, features, ordered rules and idempotent checkpoint."""
    with connect(path) as db:
        store_observations(db, "test", "wifi", packets)
    analyze(path, END, 5)
    assert analyze(path, END, 5) == 0
    return ledger.report(path, 15)


def counts(result, detector):
    """The two compared scopes appear in current, then without-additions order."""
    return [r["alerts"] for r in result["rules"] if r["detector"] == detector]


@pytest.mark.parametrize("ports,retries,expected", [
    (3, 10, [1, 0]), (3, 9, [0, 0]), (2, 16, [0, 0]), (12, 1, [1, 1]),
])
def test_retry_storm(path, ports, retries, expected):
    """Benign reconnections can mimic a repeated scan. Compare both conditions."""
    result = run_rules(path, [flow(40000+i, 8000+p) for p in range(ports) for i in range(retries)])
    assert counts(result, "port_scan") == expected
    assert result["inbound_tcp_buckets"]["single_syn"] == ports*retries
    assert result["quarantined"] == expected[0]
    assert result["rules"][0]["false_alarms"] is None
    assert ledger.review(path, T, END, "normal") == 1
    report = ledger.report(path, 15)
    assert report["rules"][0]["per_normal_hour"] == 60*expected[0]
    assert report["trusted_minutes"] == 1-expected[0]
    period, = ledger.periods(path)
    assert (period["start_ms"], period["end_ms"], period["complete"]) == (T, END, True)
    assert period["suspect"] == bool(expected[0])
    if expected == [1, 0]:
        assert report["conditions"][0]["basis"] == "repeated_scan"
        assert report["conditions"][0]["reviewed_false_alarms"] == 1
    if expected[0]:
        with pytest.raises(ValueError, match="No trusted"):
            ledger.export(path)


@pytest.mark.parametrize("port", [445, 3389])
@pytest.mark.parametrize("attempts,flags,expected", [(15,16,[1,0]), (14,16,[0,0]), (15,18,[1,1]), (15,20,[0,0])])
def test_short_service_sessions(path, port, attempts, flags, expected):
    """Ordinary short SMB/RDP exchanges are not proof of failed logins."""
    result = run_rules(path, [flow(40000+i, port, T+1000+delta, flags)
                              for i in range(attempts) for delta in (0, 100, 200)])
    assert counts(result, "brute_force") == expected
    assert result["inbound_tcp_buckets"]["smb" if port == 445 else "rdp"] == attempts
    with connect(path) as db:
        assert not db.execute("SELECT 1 FROM actions").fetchone()
        if expected == [1, 0]:
            assert tuple(db.execute("SELECT basis,confidence FROM learning_alerts").fetchone()) == (
                "short_exchange", "low")


def test_retransmission_and_versioned_review(path):
    """Repeated packets on the same tuple count as one flow. Export only after review."""
    result = run_rules(path, [flow(40000, 8000+p) for p in range(3) for _ in range(10)])
    assert counts(result, "port_scan") == [0, 0]
    with pytest.raises(ValueError):
        ledger.review(path, T+1, END, "normal")
    with pytest.raises(ValueError):
        ledger.export(path)
    ledger.review(path, T, END, "normal")
    output = ledger.export(path)
    row = json.loads(output.read_bytes())
    assert row["packets"] == 30 and row["flows"] == 3 and row["version"] == ledger.VERSION
    assert row["apps"] == [["unassigned", 3, 0, 1800]]
    assert "192.0.2." not in output.read_text()
    with connect(path) as db:
        digest = db.execute("SELECT sha256 FROM learning_exports").fetchone()[0]
    assert digest == hashlib.sha256(output.read_bytes()).hexdigest()
    ledger.review(path, T, END, "exclude")
    assert ledger.report(path, 15)["trusted_minutes"] == 0
    assert output.exists()


def test_pause_sleep_restart_and_loss(path):
    """Gaps cannot inflate time, including across crashes and clock changes."""
    with connect(path) as db:
        ledger.record(db, 1, END+5000, 11000, None, 1)
        ledger.record(db, 1, END+200000, 11000, None, 1)
        sid = ledger.begin(db, END+250000, "wifi", 221, 2, "config")
        with pytest.raises(RuntimeError):
            ledger.record(db, 1, END+255000, 11000, None)
        with pytest.raises(ValueError):
            ledger.record(db, sid, T, 11000, None)
        assert [r[0] for r in db.execute("SELECT reason FROM learning_gaps ORDER BY id")] == [
            "recovering", "capture_loss", "sleep_or_stall", "restart"]
        assert db.execute("SELECT issue FROM learning_minutes").fetchone()[0] == "capture_loss"
    analyze(path, END, 5)
    ledger.review(path, T, END, "normal")
    report = ledger.report(path, 15)
    assert report["monitored_ms"] == 60000 and report["complete_minutes"] == 0
    assert not report["reviewed_24h"] and not report["trusted_7d"]


def test_compaction_keeps_reports(path):
    """Exercise retention with real downstream references."""
    run_rules(path, [flow(40000+i, 8000+p) for p in range(3) for i in range(10)])
    later = END + 27*ledger.HOUR
    analyze(path, later, 5)
    compact(path, later)
    with connect(path) as db:
        assert not db.execute("SELECT 1 FROM network_events").fetchone()
        assert not db.execute("PRAGMA foreign_key_check").fetchone()
    report = ledger.report(path, 15)
    assert counts(report, "port_scan") == [1, 0] and report["flows"] == 30


def test_isolation_and_duplicate_worker(tmp_path):
    """No auto-start on a paused or missing database. Never adopt production data."""
    config = load_settings()
    primary = tmp_path / "primary.db"
    config = replace(config, database=replace(config.database, path=primary))
    path = ledger.location(config)
    learn.collect(config, automatic=True)
    assert not path.exists()
    initialize_database(primary)
    with pytest.raises(ValueError):
        ledger.initialize(primary)
    ledger.initialize(path)
    assert learn.claim(path, config, automatic=True) is None
    assert learn.claim(path, config, automatic=False) == 1
    with pytest.raises(RuntimeError, match="already running"):
        learn.claim(path, config, automatic=True)
    with connect(path) as db:
        db.execute("UPDATE learning_state SET wanted=0")
    learn.collect(config, automatic=True)
    assert ledger.report(path, 15)["status"] == "paused"
    with pytest.raises(SettingsError):
        LearningSettings(sample_seconds=100)


def test_network_only_metadata():
    """Do not pass application names or paths to the learning writer."""
    from scapy.all import DNS, DNSQR, IP, Raw, TCP, UDP
    from netsentry.capture import _observation

    packets = [IP(src="192.0.2.1",dst="192.0.2.2")/TCP(dport=80)/Raw(b"GET /health HTTP/1.1\r\n\r\n"),
               IP(src="192.0.2.1",dst="192.0.2.2")/UDP(dport=53)/DNS(qd=DNSQR(qname="example.org"))]
    for packet in packets:
        parsed = IP(bytes(packet))
        full = _observation(parsed, {"192.0.2.1"})
        assert full.http_method or full.dns_query
        item = _observation(parsed, {"192.0.2.1"}, network_only=True)
        assert not any((item.http_method, item.http_path, item.tls_sni, item.dns_query, item.dns_questions))


def test_independent_cooldowns_across_checkpoint(path):
    """A repeated-scan warning must not suppress the comparison's first ordinary scan."""
    run_rules(path, [flow(40000+i, 8000+p, END-500) for p in range(3) for i in range(10)])
    with connect(path) as db:
        for at in range(END+5000, END+ledger.MINUTE+1, 5000):
            ledger.record(db, 1, at, 11000, None)
        store_observations(db, "test", "wifi", [flow(41000+p, 9000+p, END+500) for p in range(10)])
    analyze(path, END+ledger.MINUTE, 5)
    assert counts(ledger.report(path, 15), "port_scan") == [1, 1]
    with connect(path) as db:
        assert db.execute("SELECT hits FROM learning_alerts WHERE variant='current'").fetchone()[0] > 1


def test_sample_requires_healthy_heartbeat(path, monkeypatch):
    """Check real control rows when capture is unavailable, recovering, dropping and paused."""
    settings = load_settings()
    monkeypatch.setattr(learn, "socket_samples", lambda: [])
    current = END + 5000
    monkeypatch.setattr(ledger, "now_ms", lambda: current)
    assert learn.sample(path, 1, T, settings, 11000)
    with connect(path) as db:
        assert ledger.state(db)["reason"] == "capture_unavailable"
    for i, reason in enumerate(("recovering", "ok", "capture_loss")):
        current += 5000
        detail = dict(queue_drops=int(i == 2), driver_drops=None, malformed_packets=0, disconnects=0)
        with connect(path) as db:
            db.execute("INSERT OR REPLACE INTO component_heartbeat VALUES(?,?,'ok',?)",
                       ("capture:"+settings.learning.interface, current, json.dumps(detail)))
        assert learn.sample(path, 1, T, settings, 11000)
        with connect(path) as db:
            assert ledger.state(db)["reason"] == reason
    with connect(path) as db:
        db.execute("UPDATE learning_state SET wanted=0")
    assert not learn.sample(path, 1, T, settings, 11000)


def test_cli_review(path, monkeypatch, capsys):
    """Allow explicit review, revocation and audit without starting live capture."""
    run_rules(path, [flow(45000, 8080)])
    monkeypatch.setattr(ledger, "location", lambda settings: path)
    assert learn.main(["periods"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["review"] == "pending"
    assert learn.main(["export"]) == 1
    args = ["review","--start-ms",str(T),"--end-ms",str(END),"--verdict"]
    assert learn.main(args+["normal"]) == 0
    assert learn.main(["export"]) == 0
    assert learn.main(args+["pending"]) == 0
    assert learn.main(["pause"]) == 0
    assert ledger.report(path, 15)["trusted_minutes"] == 0
