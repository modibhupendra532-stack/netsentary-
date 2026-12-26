"""Verify chronological reference selection, identity privacy and rolling behaviour summaries."""

import json
from types import SimpleNamespace

import pytest

from netsentry import learning, memory
from netsentry.database import connect
from netsentry.storage import Observation, ProcessEvent, store_host_events, store_observations
from scripts import learn

M = learning.MINUTE
H = learning.HOUR
D = memory.DAY
T = 1800000000000


@pytest.fixture
def ledger(tmp_path):
    """Dedicated schema for each test, with a closed-minute cursor."""
    path = tmp_path/"learning"/"learning.db"
    learning.initialize(path)
    memory.initialize(path)
    with connect(path) as db:
        learning.begin(db,T-35*D,"wifi",42,1,"settings")
        db.execute("UPDATE learning_state SET cursor_ms=?", (T+M,))
    return path


def minute(db, at, *, size=500, review="normal", suspect=0, issue=None, dst="192.0.2.2", birth=None):
    """Persist matching raw and finalized counts and optional verified correlation."""
    db.execute("""INSERT INTO learning_minutes(minute,session,observed_ms,analyzed,flows,packets,
        upload,bytes,review,suspect,issue) VALUES(?,1,60000,1,1,1,?,?,?,?,?)""",
        (at,size,size,review,suspect,issue))
    store_observations(db,"host","wifi",[Observation(at+100,"192.0.2.1",41234,dst,443,
                                                  "TCP",size,"outbound",2)])
    if birth:
        store_host_events(db,"host",[ProcessEvent(at+100,24,birth,process_name="Example.exe")])
        db.execute("""INSERT INTO correlated_events(network_event_id,process_event_id,observed_at_ms)
            SELECT MAX(id),(SELECT MAX(id) FROM process_events),? FROM network_events""",(at+100,))


def test_window_boundaries_retention_and_restart(ledger):
    """Exclude the left boundary and retain exactly the extra reference minute."""
    with connect(ledger) as db:
        for age in (0, M, 10*M, H, D, 7*D, 30*D, 30*D+M):
            minute(db,T-age)
    assert memory.refresh(ledger) == 7
    memory.initialize(ledger)
    assert memory.refresh(ledger) == 0
    report = memory.report(ledger)
    assert [report["windows"][w]["minutes"] for w in memory.WINDOWS] == [1,2,3,4,5,6]
    assert report["reference_minutes"] == 6
    assert report["baseline"]["upload"] == 500
    assert sum(g["flows"] for g in report["hours"]) == sum(g["flows"] for g in report["weekdays"]) == 6
    with connect(ledger) as db:
        db.execute("UPDATE learning_state SET cursor_ms=?", (T+2*M,))
    memory.refresh(ledger)
    with connect(ledger) as db:
        assert db.execute("SELECT MIN(minute) FROM memory_activity").fetchone()[0] == T-7*D
        assert db.execute("SELECT COUNT(*) FROM learning_minutes").fetchone()[0] == 8
        assert not db.execute("PRAGMA foreign_key_check").fetchone()


def test_current_and_untrusted_never_train_reference(ledger):
    """Revocation, suspect evidence, exclusions, bad quality and open reviews apply immediately."""
    with connect(ledger) as db:
        minute(db,T-5*M,size=900000,review="pending")
        minute(db,T-4*M,size=990000,issue="capture_loss")
        minute(db,T-3*M,size=800000,suspect=1)
        minute(db,T-2*M,size=700000,review="exclude")
        minute(db,T-M,size=321)
        minute(db,T,size=1000000)
    memory.refresh(ledger)
    report = memory.report(ledger)
    assert report["reference_minutes"] == 1 and report["baseline"]["upload"] == 321
    assert report["windows"]["10m"]["minutes"] == 5
    learning.review(ledger,T-M,T,"pending")
    report = memory.report(ledger)
    assert report["reference_minutes"] == report["coverage_score"] == 0
    assert report["baseline"]["upload"] is None and not report["elevated"]
    assert report["familiarity"] == "insufficient_history"


def test_process_lifetimes_owner_privacy_and_missing_attribution(ledger,monkeypatch):
    """A reused PID gets separate history. Identity keys never persist account or IP strings."""
    birth = T-D
    fake = SimpleNamespace(create_time=lambda: birth/1000, username=lambda: "test-private-account",
                           is_running=lambda: True)
    monkeypatch.setattr(memory.psutil,"Process",lambda pid: fake)
    with connect(ledger) as db:
        memory.owners(db,[ProcessEvent(T,24,birth,process_name="Example.exe"),
                          ProcessEvent(T,24,birth-5000,process_name="Example.exe")])
        assert db.execute("SELECT COUNT(*) FROM memory_owners").fetchone()[0] == 1
        minute(db,T-M,birth=birth-5000)
        minute(db,T,birth=birth)
    memory.refresh(ledger)
    assert memory.report(ledger,"application")["reference_minutes"] == 1
    assert memory.report(ledger,"process")["reference_minutes"] == 0
    assert memory.report(ledger,"user")["reference_minutes"] == 0
    assert memory.report(ledger,"app_destination")["reference_minutes"] == 1
    with connect(ledger) as db:
        names = str([tuple(r) for r in db.execute("SELECT kind,subject FROM memory_activity")])
        names += str([tuple(r) for r in db.execute("SELECT * FROM memory_owners")])
        assert "test-private-account" not in names and "192.0.2" not in names
        assert db.execute("SELECT COUNT(DISTINCT subject) FROM memory_activity WHERE kind='process'").fetchone()[0] == 2
        db.execute("DELETE FROM correlated_events")
        db.execute("DELETE FROM network_events")
    assert memory.report(ledger,"user")["active"]
    assert memory.refresh(ledger) == 0


def test_drift_and_new_destination(ledger):
    """A large observed increase and a new peer are separate from a persistent drift."""
    with connect(ledger) as db:
        for i in range(30):
            minute(db,T-2*D-i*M,size=1024)
            minute(db,T-(i+1)*M,size=200000)
        minute(db,T,size=900000,dst="192.0.2.88",review="pending")
    memory.refresh(ledger)
    result = memory.report(ledger)
    assert result["drift"]["ready"] and result["drift"]["changes"] == [
        {"metric":"upload","prior":1024,"recent":200000}]
    assert result["elevated"] == ["upload"]
    dest = memory.report(ledger,"destination")
    assert dest["familiarity"] == "new" and dest["scope_minutes"] == 60
    assert dest["new_entities"] == [dest["subject"]]
    assert dest["coverage_score"] == 0
    assert memory.report(ledger,"user")["status"] == "unattributed"
    learning.review(ledger,T-5*M,T,"exclude")
    assert not memory.report(ledger)["drift"]["ready"]


def test_session_frequency_and_reverse_traffic(ledger):
    """The actual tracking and learning pipeline counts one start across two directions."""
    from netsentry.tracking import ConnectionTracker
    entries = [Observation(T+500,"192.0.2.1",40000,"192.0.2.2",443,"TCP",60,"outbound",2,tcp_seq=1),
               Observation(T+600,"192.0.2.2",443,"192.0.2.1",40000,"TCP",72,"inbound",18,tcp_seq=3,tcp_ack=2)]
    tracker = ConnectionTracker()
    replies = [tracker.observe(r) for r in entries]
    with connect(ledger) as db:
        db.execute("UPDATE learning_state SET cursor_ms=?", (T,))
        db.execute("INSERT INTO learning_minutes(minute,session,observed_ms) VALUES(?,1,60000)",(T,))
        store_observations(db,"host","wifi",entries,replies=replies,sessions=tracker.updates())
    learn.finalize(ledger,T+M,5)
    report = memory.report(ledger,"destination")
    assert len(report["entities"]) == 1
    row = report["windows"]["1m"]
    assert (row["connections"],row["upload"],row["download"],row["flows"]) == (1,60,72,2)
    assert row["connections_per_minute"] == 1


def test_unavailable_raw_and_cli(ledger,monkeypatch,capsys):
    """Incomplete source minutes cannot silently become zero activity."""
    with connect(ledger) as db:
        minute(db,T-M)
        minute(db,T)
        db.execute("DELETE FROM network_events WHERE last_seen_ms<?",(T,))
    memory.refresh(ledger)
    monkeypatch.setattr(learning, "location", lambda s: ledger)
    assert learn.main(["memory"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["missing_minutes"] == 1 and report["reference_minutes"] == 0
    assert learn.main(["memory","--scope","application","--subject","unknown"]) == 1


def test_dashboard(ledger):
    """Exercise the no-history, trusted, and missing-account views."""
    from streamlit.testing.v1 import AppTest
    app = AppTest.from_string(
        "from types import SimpleNamespace as NS\nfrom pathlib import Path\n"
        "from netsentry import dashboard\n"
        f"dashboard.memory_view(NS(database=NS(path=Path({str(ledger.parent.parent/'primary.db')!r}))))",
        default_timeout=30)
    with connect(ledger) as db:
        minute(db,T-M)
        minute(db,T)
    memory.refresh(ledger)
    app.run()
    assert not app.exception and app.metric[0].value == "1"
    assert app.dataframe[0].value["Window"].tolist() == list(memory.WINDOWS)
    app.selectbox[0].select("user").run()
    assert not app.exception and app.info
