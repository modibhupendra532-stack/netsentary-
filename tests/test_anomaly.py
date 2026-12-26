"""Local ML candidate selection, chronological evidence and live failure isolation."""

import json
from time import perf_counter

import pytest
import yaml

from netsentry import anomaly, learning, memory
from netsentry.database import connect
from netsentry.settings import DEFAULT_CONFIG, load_settings
from scripts import anomaly as cli, learn

T = 1800000000000
M = learning.MINUTE


def append(path, begin, end, review="normal", outlier=False):
    """Use changing metadata in a separate ledger without generating traffic."""
    with connect(path) as db:
        for i in range(begin, end):
            at = T+i*M
            counts = (10+i%9, 40+i%11, 500+i%23, 700+i%25, 2+i%7)
            if outlier:
                counts = (500, 4000, 50000, 90000, 300)
            db.execute("""INSERT INTO learning_minutes(minute,session,observed_ms,analyzed,
                flows,packets,upload,download,review) VALUES(?,1,60000,1,?,?,?,?,?)""",
                (at, *counts[:4], review))
            db.execute("INSERT INTO memory_minutes VALUES(?,'ok')", (at,))
            for scope, identity in zip(anomaly.SCOPES, ("all", "example.exe", "alias1")):
                db.execute("INSERT INTO memory_activity VALUES(?,?,?,?,?,?,?,?)",
                           (at, scope, identity, *counts))
        db.execute("UPDATE learning_state SET cursor_ms=?", (T+end*M,))


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    """Route both CLI and Streamlit reads into this test's isolated ledger."""
    config = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8-sig"))
    config["database"]["path"] = str(tmp_path/"main.db")
    settings = tmp_path/"config.yaml"
    settings.write_text(yaml.safe_dump(config), encoding="utf-8")
    monkeypatch.setenv("NETSENTRY_CONFIG", str(settings))
    path = learning.location(load_settings())
    learning.initialize(path)
    memory.initialize(path)
    with connect(path) as db:
        learning.begin(db, T, "test", 19, 1, "settings")
    return path


def test_requires_reviews_quality_and_diversity(ledger):
    assert anomaly.report(ledger)["status"] == "inactive"
    append(ledger, 0, 82)
    with connect(ledger) as db:
        db.execute("UPDATE learning_minutes SET suspect=1 WHERE minute=?", (T,))
        db.execute("UPDATE learning_minutes SET issue='capture_loss' WHERE minute=?", (T+M,))
        db.execute("UPDATE memory_minutes SET status='missing_raw' WHERE minute=?", (T+2*M,))
    with pytest.raises(ValueError, match="80 trusted"):
        anomaly.train(ledger)
    append(ledger, 82, 83)
    with connect(ledger) as db:
        db.execute("UPDATE memory_activity SET flows=1,packets=3,upload=0,download=5,connections=0")
    with pytest.raises(ValueError, match="varied"):
        anomaly.train(ledger)
    assert not anomaly.versions(ledger)["versions"]


def test_training_separation_live_checkpoint_and_revocation(ledger):
    """Live analysis must score only later minutes and stop after review revocation."""
    append(ledger, 0, 100)
    append(ledger, 100, 121, "pending", True)
    assert cli.main(["train"]) == 0
    candidate = anomaly.versions(ledger)
    assert not candidate["active"]
    summary = candidate["versions"][0]
    assert summary["partitions"] == [60, 20, 20] and summary["reviewed"] == 100
    version = summary["version"]
    assert cli.main(["activate", version]) == 0
    with connect(ledger) as db:
        db.execute("INSERT INTO memory_activity VALUES(?,'process','alias2',1,2,10,5,1)", (T+120*M,))
    learn.finalize(ledger, T+121*M, 5)
    result = anomaly.report(ledger)
    assert result["covered"] == 21 and result["minute"] == result["worker_minute"] == T+120*M
    assert len(result["drift"]) == 3
    assert {r["scope"] for r in result["flags"]} == set(anomaly.SCOPES)
    assert result["flags"][0]["minute_ms"] == T+100*M
    new = next(r for r in result["current"] if r["subject"] == "alias2")
    assert new["status"] == "unknown" and new["score"] is None
    assert all(len(row["context"]) == 2 for row in result["flags"])
    assert all("reviewed" not in item for item in result["evaluation"].values())
    learning.review(ledger, T+100*M, T+101*M, "normal")
    assert anomaly.report(ledger)["evaluation"]["network"]["false_flags"] == 1
    learning.review(ledger, T+120*M, T+121*M, "exclude")
    assert anomaly.report(ledger)["status"] == "incomplete"
    learning.review(ledger, T, T+M, "pending")
    assert anomaly.report(ledger) == {"status":"invalid_reference"}
    with pytest.raises(ValueError):
        anomaly.select(ledger, "activate", version)


def test_holdout_isolation_and_shadow_gate(ledger):
    """Holdout changes must leave fitted trees and thresholds unchanged."""
    append(ledger, 0, 100)
    first = anomaly.train(ledger)["version"]
    with connect(ledger) as db:
        a = anomaly._load(db, first)["models"]["network"]["all"]
        db.execute("""UPDATE memory_activity SET flows=500,packets=4000,upload=50000,download=90000,
                   connections=300 WHERE minute>=?""", (T+80*M,))
    second = anomaly.train(ledger)["version"]
    with connect(ledger, read_only=True) as db:
        b = anomaly._load(db, second)["models"]["network"]["all"]
    assert first != second and a["trees"] == b["trees"] and a["threshold"] == b["threshold"]
    assert b["test_flagged"] == 20 and anomaly._shadow(b)
    anomaly.select(ledger, "activate", second)
    assert anomaly.report(ledger)["status"] == "waiting_for_new_data"
    append(ledger, 100, 101, "pending", True)
    result = anomaly.report(ledger)
    assert not result["flags"] and all(r["diagnostic"] for r in result["current"])
    assert result["evaluation"]["network"]["flagged"] == 1


def test_rollback_retraining_and_integrity(ledger):
    append(ledger, 0, 100)
    first = anomaly.train(ledger)["version"]
    anomaly.select(ledger, "activate", first)
    append(ledger, 100, 120)
    second = anomaly.train(ledger)["version"]
    assert second != first and anomaly.versions(ledger)["active"] == first
    assert cli.main(["activate", second]) == 0
    assert anomaly.select(ledger, "rollback")["active"] == first
    assert cli.main(["disable"]) == 0
    assert anomaly.report(ledger)["status"] == "inactive"
    with connect(ledger) as db:
        db.execute("UPDATE anomaly_models SET document='{}' WHERE version=?", (first,))
        assert db.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0
    assert cli.main(["activate", first]) == 1
    assert not anomaly.versions(ledger)["active"]


def test_resource_budget_and_dashboard(ledger):
    """Cold imports excluded. Three identities over a full hour should fit a worker interval."""
    from streamlit.testing.v1 import AppTest

    app = AppTest.from_string("from netsentry import dashboard as d\nd.anomaly_view(d.load_settings())",
                              default_timeout=30).run()
    assert app.info and not app.exception
    append(ledger, 0, 100)
    version = anomaly.train(ledger)["version"]
    anomaly.select(ledger, "activate", version)
    append(ledger, 100, 160, "pending")
    start = perf_counter()
    result = anomaly.report(ledger, publish=True)
    assert perf_counter()-start < 30 and result["covered"] == 60
    with connect(ledger, read_only=True) as db:
        saved = db.execute("SELECT document FROM anomaly_live").fetchone()[0]
        assert json.loads(saved)["minute"] == result["minute"]
        assert db.execute("SELECT length(document) FROM anomaly_models").fetchone()[0] < 2_000_000
    app.run()
    assert not app.exception and len(app.dataframe) >= 2


def test_analysis_survives_ml_failure(ledger, monkeypatch, caplog):
    def fail(*args, **kwargs):
        raise ValueError("bad model")
    monkeypatch.setattr(anomaly, "report", fail)
    learn.finalize(ledger, T, 5)
    assert "Anomaly scoring deferred" in caplog.text


def test_labelled_replay_is_separate(ledger, capsys):
    """Keep public and reviewed endpoint samples, labels and model versions independent."""
    from netsentry import datasets
    from netsentry.dataset_sources import Batch, Sample

    rows = [Sample(T+d*memory.DAY+i*M, d, i+1, 200+i, 10000+i,
                   dict(benign=int(i != 1), port_scan=int(i == 1), brute_force=0, bot_activity=0))
            for d in range(3) for i in range(60)]
    path = datasets.location(load_settings())
    version = datasets.register(path, "public", Batch("cicids2017", "b"*64, rows))["version"]
    assert cli.main(["benchmark", version]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["train"] == result["calibration"] == result["benign"] == 59
    assert result["attack_label"] == 1
    assert anomaly.versions(ledger) == {"active":None, "versions":[]}


def test_upper_tail_and_contact_pattern(ledger):
    """Evaluate new behaviour even when overall aggregate counts appear ordinary."""
    from netsentry import activity
    from netsentry.storage import Observation, store_observations
    contacts = activity.Contacts()
    for port in range(40):
        contacts.add("peer", "local", port+1, 2)
    contacts.add("other", "local", 10, 1000)
    assert contacts.counts() == (40, 1, 1)
    limits = activity.fit([(1,2,1)]*32, [(2,2,1)]*16)
    assert activity.peak(limits, contacts.counts())[0] > 1
    append(ledger, 0, 100)
    version = anomaly.train(ledger)["version"]
    with connect(ledger) as db:
        model = anomaly._load(db, version)["models"]["network"]["all"]
        model["contacts"] = limits
        quiet = anomaly._evidence(model, (0,0,0,0,0))
        assert quiet["status"] != "flagged" and quiet["contacts_missing"]
        event = anomaly._evidence(model, (12,45,512,711,4), contacts.counts())
        assert event["status"] == "flagged" and event["basis"] == "contact_pattern"
        assert event["context"][0]["metric"] == "short_tcp_ports"
        batch = [Observation(T, "192.0.2.1", 1200, "192.0.2.2", i, "TCP", 80, "inbound", 2)
                 for i in (22, 80, 443)]
        store_observations(db,"host","wifi",batch,replies=[True,False,False])
        assert activity.read(db, T, 3) == (2,1,1)
        assert activity.read(db, T, 4) is None
    append(ledger, 100, 120)
    assert anomaly.train(ledger, reference=version)["version"] == version


def test_repeated_breadth_keeps_direction_and_does_not_extend_on_weak_evidence():
    """No labels enter detection. Context never promotes a singleton to a direct finding."""
    from netsentry import activity
    limits = activity.fit([(1,1,1,0)]*32, [(2,2,2,1)]*16)
    repeated = activity.Contacts()
    for port in (22, 80, 443):
        for _ in range(4):
            repeated.add("a","b",port,2)
    assert repeated.features() == (3,1,4,3)
    assert activity.peak(limits,repeated.features())[1] == "repeated_breadth"
    weak = activity.Contacts()
    weak.add("a","b",443,80)
    weak.add("b","a",443,2)
    state = activity.PairHistory()
    assert state.step(T,1,weak,limits) == []
    assert state.step(T+M,1,repeated,limits) == [(("a","b"),T,T+M,"prior"),
                                               (("a","b"),T+M,T+M,"direct")]
    for i in range(2,32):
        assert state.step(T+i*M,1,weak,limits) == [(("a","b"),T+i*M,T+M,"followup")]
    assert state.step(T+32*M,1,weak,limits) == []
    state.step(T+33*M,1,repeated,limits)
    assert not state.step(T+34*M,2,weak,limits)
    state.step(T+35*M,2,repeated,limits)
    assert not state.step(T+37*M,2,weak,limits)
    other = activity.Contacts()
    other.observe("a", "b", "UDP", 443, 2)
    other.observe("a", "b", "ICMP", None, 4)
    assert other.features() == (0,0,0,0)
    state.step(T+38*M,2,repeated,limits)
    assert state.step(T+39*M,2,other,limits) == [(("a","b"),T+39*M,T+38*M,"followup")]


def test_breadth_does_not_pool_unrelated_peers():
    from netsentry import activity
    group = activity.Contacts()
    for dst in ("one", "two", "three"):
        for _ in range(8):
            group.add("a",dst,443,1)
    assert group.features()[-1] == 0
    limits = activity.fit([(1,1,1,2)]*32, [(9,1,1,5)]*16)
    assert limits["repeated_breadth"] == 5
    assert activity.peak(limits,(1,1,1,5))[0] == 1
    assert activity.peak(limits,(1,1,1,6))[0] > 1


def test_compact_service_evidence_requires_the_same_pair_and_current_minute():
    """Short multi-service exchanges can qualify without a previous alert or future context."""
    from netsentry import activity
    limits = activity.fit([(1,1,1,0,1)]*32, [(2,1,1,1,2)]*16)
    group = activity.Contacts()
    for port in (22,80,443):
        group.observe("a","b","TCP",port,6,512)
    for proto,port,packets,size in (("UDP",123,2,90),("TCP",1024,4,40),("TCP",25,9,500),
                                    ("TCP",21,5,1025),("TCP",8080,1,0),("TCP",445,6,None)):
        group.observe("a","b",proto,port,packets,size)
    group.observe("b","a","TCP",445,5,60)
    group.observe("a","c","TCP",21,5,60)
    assert group.features(include_services=True)[4] == 3
    assert not activity.PairHistory().step(T,1,group,limits)
    group.observe("a","b","TCP",25,8,1024)
    values = group.features(include_services=True)
    assert activity.peak(limits,values)[1] == "compact_services"
    assert activity.PairHistory().step(T,1,group,limits) == [(("a","b"),T,T,"direct")]
    legacy = activity.fit([(1,1,1,0)]*32, [(2,1,1,1)]*16)
    assert activity.peak(legacy,values) == activity.peak(legacy,values[:4])
    assert not activity.PairHistory().step(T,1,group,legacy)
    calibrated = activity.fit([(1,1,1,0,1)]*32, [(2,1,1,1,4)]*16)
    assert not activity.PairHistory().step(T,1,group,calibrated)
