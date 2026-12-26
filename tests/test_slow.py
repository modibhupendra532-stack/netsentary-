"""Seven-day labelled, offline metadata replays and Windows audit integration tests."""

import json

import pytest
import yaml

from netsentry import endpoint, learning, memory, slow
from netsentry.database import connect
from netsentry.settings import DEFAULT_CONFIG, load_settings
from netsentry.storage import Observation, ProcessEvent, store_host_events, store_observations
from netsentry.windows_events import Entry, Page
from scripts import learn

M, H, D = slow.MINUTE, slow.HOUR, slow.DAY
T = 20_000*D


@pytest.fixture
def ledgers(tmp_path, monkeypatch):
    """Separate real SQLite stores. The replay never opens a socket."""
    config = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8-sig"))
    config["database"]["path"] = str(tmp_path/"primary.db")
    settings = tmp_path/"settings.yaml"
    settings.write_text(yaml.safe_dump(config), encoding="utf-8")
    monkeypatch.setenv("NETSENTRY_CONFIG", str(settings))
    cfg = load_settings()
    path, host = learning.location(cfg), endpoint.location(cfg)
    learning.initialize(path)
    memory.initialize(path)
    endpoint.initialize(host)
    with connect(path) as db:
        learning.begin(db, T, "fixture", 1, 1, "test")
    return path, host


def add(path, at, packets, *, issue=None, matched=True):
    """Store a short list of directional IP metadata observations in a closed minute."""
    with connect(path) as db:
        upload = sum(p.size for p in packets if p.direction == "outbound")
        total = sum(p.size for p in packets)
        db.execute("""INSERT INTO learning_minutes(minute,session,analyzed,observed_ms,issue,
            flows,packets,bytes,upload,download) VALUES(?,1,1,60000,?,?,?,?,?,?)""",
            (at,issue,len(packets),len(packets),total,upload,total-upload))
        db.execute("UPDATE learning_state SET cursor_ms=?", (at+M,))
        store_observations(db, "local", "fixture", packets)
        if matched:
            store_host_events(db, "local", [ProcessEvent(at+5, 101, T-H, process_name="sample.exe")])
            db.execute("""INSERT INTO correlated_events(network_event_id,process_event_id,observed_at_ms)
               SELECT id,(SELECT MAX(id) FROM process_events),? FROM network_events
               WHERE last_seen_ms>=? AND last_seen_ms<?""", (at+5,at,at+M))


def packet(at, peer, port, size=60, flags=2, incoming=False):
    local = "10.0.0.1"
    return Observation(at+5, peer if incoming else local, 32100, local if incoming else peer,
                       port, "TCP", size, "inbound" if incoming else "outbound", flags)


def tick(path):
    memory.refresh(path)
    slow.refresh(path)


def labels(result):
    return {r["kind"] for r in result["findings"]}


def test_seven_day_network_labels_retention_and_review(ledgers, capsys):
    """One known peer per pattern, sparse hours, verified process lifetime and a full expiry."""
    path, host = ledgers
    assert slow.report(path)["status"] == "waiting"
    for i in range(7):
        at = T+i*D
        packets = [packet(at, "10.0.0.9", 100+i*5+j, incoming=True) for j in range(5)]
        packets += [packet(at, f"10.0.1.{i+1}", 445), packet(at, "1.1.1.1", 443, 1600000)]
        add(path, at, packets)
        tick(path)
    slow.run(path, host, {})
    report = slow.report(path, host)
    assert labels(report) == {"slow_discovery", "slow_lateral", "recurring_external", "gradual_upload"}
    assert all(row["days"] == 7 for row in report["findings"])
    assert report["covered_minutes"] == 7 and report["status"] == "partial"
    assert report["worker_ms"] and report["security"] == "unknown"
    assert "slow_discovery" not in labels(slow.report(path, end_ms=T+4*D+M))
    assert slow.refresh(path) == 0
    assert learn.main(["slow"]) == 0
    output = capsys.readouterr().out
    assert len(json.loads(output)["findings"]) == 4
    assert all(k not in output for k in ("1.1.1.1", "10.0.", "sample.exe"))
    learning.review(path, T, T+2*D, "exclude")
    assert labels(slow.report(path)) == {"slow_lateral"}
    add(path, T+14*D, [packet(T+14*D,"10.0.0.2",443)])
    tick(path)
    assert not labels(slow.report(path))
    with connect(path, read_only=True) as db:
        assert db.execute("SELECT COUNT(*) FROM slow_minutes").fetchone()[0] == 1
        assert not db.execute("PRAGMA foreign_key_check").fetchall()


def test_benign_bursts_replies_and_partial_capture(ledgers):
    """No mixing of retransmissions, large isolated transfers, return traffic or missing hours."""
    path, _ = ledgers
    for i in range(8):
        at = T+i*H
        packets = [packet(at, "10.0.0.9", 1000+j, incoming=True) for j in range(32 if i == 0 else 1)]
        packets += [packet(at, "10.0.0.8", 2000+j+10*i, flags=18, incoming=True) for j in range(6)]
        packets += [packet(at, "1.1.1.1", 443, 10000000 if not i else 10, flags=16),
                    packet(at, f"10.0.1.{i+1}", 445)]
        add(path, at, packets, matched=False, issue="capture_loss" if i in (2,3) else None)
    tick(path)
    result = slow.report(path)
    assert result["covered_minutes"] == 6 and not labels(result)
    assert result["security"] == "unavailable"
    with pytest.raises(ValueError):
        slow.report(path, end_ms=T+50*H)


def test_growing_process_and_same_identity_ml_support(ledgers):
    path, _ = ledgers
    for hour in range(8):
        for index in range(3):
            at = T+hour*H+index*M
            add(path, at, [packet(at,"1.1.1.1",443,2000*2**hour,flags=16)])
    tick(path)
    result = slow.report(path)
    assert labels(result) == {"process_trend"}
    item = result["findings"][0]
    assert item["evidence"]["metric"] == "upload"
    assert not item["evidence"]["statistical_support"]
    for subject, expected in (("different",0), (item["subject"],8)):
        ml = {"flags":[dict(scope="process", subject=subject, minute_ms=T+7*H)]}
        evidence = slow.report(path, ml=ml)["findings"][0]
        assert evidence["score"] == item["score"]+expected


def audit(host, same_session=True):
    """Use actual Windows event normalization on generated, non-sensitive metadata."""
    entries = []
    for i in range(8):
        at = T+i*12*H
        account = dict(SubjectUserName="fixture", SubjectLogonId="0x123")
        entries.append(Entry(100+3*i, at, 4625, dict(IpAddress="10.0.0.2", TargetUserName="fixture")))
        entries.append(Entry(101+3*i, at+1, 4673, account))
        entries.append(Entry(102+3*i, at+2, 4663, dict(account, ObjectType="File",
            ObjectName=r"C:\example\Documents\fixture.txt", AccessMask="0x2",
            SubjectLogonId="0x123" if same_session else "0x456")))
    with connect(host) as db:
        endpoint.commit_page(db, "security", Page(entries, 123), T+4*D)


@pytest.mark.parametrize("same_session", [True, False])
def test_authentication_access_and_privilege_links(ledgers, same_session):
    path, host = ledgers
    at = T+4*D
    add(path, at, [packet(at, "10.0.0.2", 80)])
    tick(path)
    audit(host, same_session)
    result = slow.report(path, host)
    expected = {"slow_authentication", "repeated_resource"}
    if same_session:
        expected.add("privileged_resource_review")
    assert labels(result) == expected and result["security"] == "ok"
    assert "fixture" not in json.dumps(result) and "10.0.0.2" not in json.dumps(result)
    assert not labels(slow.report(path, host, end_ms=T+H))


def test_dashboard_visibility_and_failure_isolation(ledgers, monkeypatch, caplog):
    from streamlit.testing.v1 import AppTest

    path, host = ledgers
    app = AppTest.from_string("from netsentry import dashboard as d\nd.slow_view(d.load_settings())",
                              default_timeout=30).run()
    assert app.info and not app.exception
    at = T+4*D
    add(path, at, [packet(at, "10.0.0.2", 80)])
    audit(host)
    learn.finalize(path, at+M, 5, host)
    app.run()
    assert not app.exception and len(app.metric) == 3 and len(app.dataframe) == 2
    def fail(*args):
        raise ValueError("invalid")
    monkeypatch.setattr(slow,"run",fail)
    learn.finalize(path, at+M, 5, host)
    assert "Extended analysis deferred" in caplog.text


def test_reviewed_process_baseline_and_statistical_support(ledgers):
    path, _ = ledgers
    for i in range(36):
        stamp = T+i*M
        add(path, stamp, [packet(stamp, "1.1.1.1",443,1024,flags=16)])
    tick(path)
    learning.review(path, T, T+36*M, "normal")
    for i in range(1,8):
        for j in range(3):
            stamp = T+i*H+j*M
            add(path, stamp, [packet(stamp, "1.1.1.1",443,2048*2**i,flags=16)])
    tick(path)
    result = slow.report(path)
    trend = next(r for r in result["findings"] if r["kind"] == "process_trend")
    assert trend["evidence"]["statistical_support"]
    learning.review(path, T, T+36*M, "pending")
    assert not slow.report(path)["findings"][0]["evidence"]["statistical_support"]


def test_seven_full_days_of_labelled_metadata(ledgers):
    """Retain all 10,080 minutes. Separate rare discovery from a benign single burst."""
    path, _ = ledgers
    for d in range(7):
        day = T+d*D
        with connect(path) as db:
            db.executemany("""INSERT INTO learning_minutes(minute,session,observed_ms,analyzed)
                VALUES(?,1,60000,1)""", [(day+i*M,) for i in range(1,1440)])
        packets = [packet(day, "10.0.0.9", 100+d*5+j, incoming=True) for j in range(5)]
        packets += [packet(day, "10.0.0.7", 1000+j, incoming=True) for j in range(45 if d==0 else 1)]
        add(path, day, packets)
        with connect(path) as db:
            db.execute("UPDATE learning_state SET cursor_ms=?", (day+D,))
        tick(path)
        report = slow.report(path)
        assert report["covered_minutes"] == 1440*(d+1)
        assert labels(report) == ({"slow_discovery"} if d >= 5 else set())
        assert len(report["findings"]) == int(d >= 5)
    assert report["status"] == "ok"
    assert report["findings"][0]["evidence"]["distinct_targets"] == 35
