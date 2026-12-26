"""Offline rule, model, evidence and persistence tests using metadata fixtures."""

import hashlib
import json
import logging
import os
import random
import socket
import time
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netsentry import prevention
from netsentry.settings import PreventionSettings
from netsentry.database import connect, initialize_database
from netsentry.detect import DetectionError, run_detection
from netsentry.forecast import MODEL_VERSION
from netsentry.risk import RiskError, calculate_risk, run_risk_scoring, severity_for
from netsentry.storage import DetectionAlert, ProcessEvent, reconcile_detection_alerts, store_host_events


@pytest.fixture
def path(tmp_path):
    db = tmp_path / "events.db"
    initialize_database(db)
    return db


def add(db, stamp, *, host="host", src="10.1.0.2", dst="8.8.8.8", sport=41000, port=443,
        direction="outbound", proto="TCP", flags=16, size=512, packets=3, owner=(40,100),
        network=None, dns=None, names=None, baseline=None):
    """Insert an isolated feature vector and its anchor metadata without network activity."""
    names = names or {}
    flow = db.execute("""INSERT INTO network_events
        (host_id,interface,first_seen_ms,last_seen_ms,src_ip,dst_ip,src_port,dst_port,protocol,
         packet_count,byte_count,direction,tcp_flags,dns_query_count)
        VALUES (?,'wifi',?,?,?,?,?,?,?,?,?,?,?,?)""",
        (host,stamp,stamp,src,dst,sport,port,proto,packets,size,direction,flags,sum(names.values()))).lastrowid
    db.executemany("INSERT INTO flow_dns_domains VALUES (?,?,?)", ((flow,k,v) for k,v in names.items()))
    cid = db.execute("INSERT INTO correlated_events(network_event_id,observed_at_ms) VALUES (?,?)",
                     (flow,stamp)).lastrowid
    net = {"packet_count":100, "byte_count":6000, "unique_destination_count":2,
           "unique_port_count":20, "outbound_packets":40, "inbound_packets":60}
    net.update(network or {})
    vector = {"window_seconds":60, "network":net, "dns":dns or {},
              "process":{"pid":owner[0],"start_ms":owner[1]} if owner else {},
              "baseline":{"byte_count":baseline or {}}}
    return db.execute("""INSERT INTO feature_vectors(correlated_event_id,window_start_ms,window_end_ms,
        schema_version,features_json) VALUES (?,?,?,1,?)""",
        (cid,stamp-60_000,stamp,json.dumps(vector))).lastrowid


def alerts(path):
    with connect(path) as db:
        return [(r["id"],r["feature_vector_id"],r["title"],json.loads(r["evidence_json"]))
                for r in db.execute("SELECT * FROM alerts ORDER BY id")]


@pytest.mark.parametrize("direction", ["inbound", "outbound"])
def test_server_responses_are_not_new_connections(path, direction):
    """Exercise the indexed and reference paths with partial and complete reply evidence."""
    with connect(path) as db:
        for i in range(45):
            add(db, 1000000 + i, direction=direction, sport=443, port=40000+i,
                packets=2, size=120, flags=18)
        db.execute("UPDATE network_events SET reply_count=packet_count")
    assert run_detection(path, anomaly=False).active == 0
    with connect(path) as db:
        db.execute("UPDATE network_events SET reply_count=1")
    assert run_detection(path, anomaly=False).active >= 1
    assert any(record[3][0]["detector"] == "port_scan" for record in alerts(path))


def populate(db, kind):
    start = 1_000_000
    if kind == "port_scan":
        for i in range(14):
            add(db,start+i*1000,port=300+i,flags=2,size=60,packets=1)
    elif kind == "c2_beaconing":
        for i in range(8):
            add(db,start+i*20_000,sport=41000+i,flags=18)
    elif kind == "dns_tunneling":
        names = {hashlib.sha256(str(i).encode()).hexdigest()[:32]+".fixture.test":1 for i in range(16)}
        add(db,start,proto="UDP",port=53,names=names,dns={"query_count":16})
    elif kind == "data_exfiltration":
        add(db,start,size=12*1024**2,baseline={"mean":100_000,"std":1000,"samples":20})
    elif kind == "lateral_movement":
        for i in range(4):
            peer = f"10.1.0.{20+i}"
            add(db,start+i*1000,dst=peer,sport=41000+i,port=445)
            add(db,start+i*1000+100,src=peer,dst="10.1.0.2",sport=445,port=41000+i,direction="inbound",owner=None)


@pytest.mark.parametrize("kind",["port_scan","c2_beaconing","dns_tunneling","data_exfiltration","lateral_movement"])
def test_rule_evidence_and_idempotent_storage(path, kind):
    with connect(path) as db:
        populate(db,kind)
    result = run_detection(path,anomaly=False)
    assert (result.active,result.inserted) == (1,1)
    record = alerts(path)[0]
    header,*measurements = record[3]
    assert header["state"] == "active" and header["detector"] == kind
    assert header["feature_vector_id"] == record[1] and header["supporting_flow_ids"]
    assert header["supporting_flow_count"] >= len(header["supporting_flow_ids"])
    assert len(measurements) >= 2 and all("value" in e and "metric" in e for e in measurements)
    assert ".fixture.test" not in json.dumps(record[3])
    assert run_detection(path,anomaly=False).unchanged == 1
    assert alerts(path) == [record]


def test_port_scan_escalation_refreshes_risk_explanation_and_logs(path, caplog):
    with connect(path) as db:
        for i in range(20):
            add(db, 1_000_000 + i * 10, src="10.1.0.2", dst="8.8.8.8", port=1000 + i,
                direction="inbound", flags=2, size=60, packets=1, owner=None)
    run_detection(path, anomaly=False)
    run_risk_scoring(path)
    with connect(path) as db:
        old_score = db.execute("SELECT risk_score FROM alerts").fetchone()[0]
        for i in range(20, 1000):
            add(db, 1_000_000 + i * 10, src="10.1.0.2", dst="8.8.8.8", port=1000 + i,
                direction="inbound", flags=2, size=60, packets=1, owner=None)

    with caplog.at_level(logging.INFO, logger="netsentry.detect"):
        assert run_detection(path, anomaly=False).updated == 1
    run_risk_scoring(path)

    with connect(path) as db:
        rows = db.execute("SELECT risk_score,explanation FROM alerts").fetchall()
    assert len(rows) == 1
    assert rows[0]["risk_score"] == 95
    assert "distinct_syn_only_ports=1000" in rows[0]["explanation"]
    assert "distinct_syn_only_ports=20" not in rows[0]["explanation"]
    updates = [record.getMessage() for record in caplog.records
               if record.getMessage().startswith("ALERT UPDATED:")]
    assert updates == [f"ALERT UPDATED: port_scan {old_score:g} -> 95 (ports 20 -> 1000)"]


def test_benign_traffic_and_host_isolation(path):
    with connect(path) as db:
        for i in range(14):
            add(db,1_000_000+i*1000,dst=f"10.0.2.{i+1}",port=300+i,flags=2,size=60,packets=1)
        for i in range(8):
            add(db,2_000_000+i*60_001,flags=18)  # One persistent connection.
        for i in range(14):
            add(db,3_000_000+i*1000,host=f"host-{i%2}",flags=2,port=300+i,size=60,packets=1)
        add(db,4_000_000,size=64*1024**2,direction="inbound")
        add(db,4_100_000,proto="UDP",port=53,names={"updates.fixture.test":30},dns={"query_count":30})
        for i in range(6):
            peer = f"10.2.0.{i+1}"
            add(db,5_000_000+i*1000,dst=peer,port=445,owner=(40,200+i))
            add(db,5_000_100+i*1000,src=peer,dst="10.1.0.2",sport=445,port=41000,direction="inbound")
    assert run_detection(path,anomaly=False).active == 0
    assert alerts(path) == []


def test_withdrawal_and_reactivation_preserve_audit_identity(path):
    with connect(path) as db:
        populate(db,"data_exfiltration")
    run_detection(path,anomaly=False)
    original = alerts(path)[0]
    with connect(path) as db:
        db.execute("""INSERT INTO alerts(feature_vector_id,created_at_ms,severity,risk_score,title,
                   explanation,evidence_json) VALUES (?,0,'medium',50,'Manual','Analyst','[]')""",(original[1],))
        db.execute("UPDATE network_events SET byte_count=256")
    assert run_detection(path,anomaly=False).withdrawn == 1
    withdrawn,manual = alerts(path)
    assert withdrawn[3][0]["state"] == "withdrawn" and manual[2:] == ("Manual",[])
    with connect(path) as db:
        db.execute("UPDATE network_events SET byte_count=?",(12*1024**2,))
    assert run_detection(path,anomaly=False).updated == 1
    assert alerts(path)[0] == original


def normal_metrics(rng):
    return {"packet_count":rng.randint(80,170), "byte_count":rng.randint(4096,100_000),
            "unique_destination_count":rng.randint(2,9), "unique_port_count":rng.randint(3,14),
            "outbound_packets":rng.randint(30,75), "inbound_packets":rng.randint(35,95)}


def test_forest_batch_matches_scalar_across_refits(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Batch prediction must preserve every causal score, rule exclusion and refit."""
    from sklearn.ensemble import IsolationForest
    from netsentry.detect import DetectionStats, _events, _Forest

    rng = random.Random(195)
    with connect(path) as db:
        for i in range(260):
            values = normal_metrics(rng)
            if i in (100, 101, 200, 201):
                values = {key: n * 1000 for key, n in values.items()}
            if i == 125:
                values["byte_count"] = None
            add(db, 100_000 + i * 70_000, network=values)
        events = _events(db)
    calls = []
    original = IsolationForest.score_samples

    def counted(model, samples):
        calls.append(len(samples))
        return original(model, samples)

    monkeypatch.setattr(IsolationForest, "score_samples", counted)
    scalar, batch = _Forest(), _Forest()
    left, right = DetectionStats(), DetectionStats()
    expected = [scalar.assess(e, i % 7 == 0, left) for i, e in enumerate(events)]
    scalar_calls = len(calls)
    calls.clear()
    actual = [batch.assess(e, i % 7 == 0, right, events, i) for i, e in enumerate(events)]
    assert any(expected) and actual == expected and left == right
    assert batch.reference == scalar.reference and batch.pending == scalar.pending
    assert len(calls) < scalar_calls // 3


def test_risk_replay_does_not_lock_unchanged_rows(path: Path) -> None:
    """Scoring an unchanged snapshot should not require a second writer slot."""
    with connect(path) as db:
        populate(db, "data_exfiltration")
    run_detection(path, anomaly=False)
    assert run_risk_scoring(path).updated == 1
    before = alerts(path)
    with connect(path) as writer:
        writer.execute("BEGIN IMMEDIATE")
        assert run_risk_scoring(path).unchanged == 1
    assert alerts(path) == before


def test_actual_forest_scores_normal_holdout_and_corroborated_outliers(path):
    rng = random.Random(1981)
    start = 1_000_000
    with connect(path) as db:
        for i in range(140):
            add(db,start+i*70_000,network=normal_metrics(rng))
    normal = run_detection(path,rules=False)
    assert normal.model_scored > 60 and normal.active == 0
    high = {key:value*1000 for key,value in normal_metrics(rng).items()}
    with connect(path) as db:
        add(db,start+140*70_000,network=high)
        add(db,start+140*70_000+2000,sport=41001,network=high)
    assert run_detection(path,rules=False).active == 0
    with connect(path) as db:
        last = add(db,start+141*70_000,network=high)
    assert run_detection(path,rules=False).inserted == 1
    record = alerts(path)[0]
    assert record[1] == last and record[3][0]["detector"] == "isolation_forest"
    metrics = {e["metric"]:e["value"] for e in record[3][1:]}
    assert metrics["isolation_score"] > metrics["calibrated_cutoff"]
    assert metrics["reference_end_ms"] < start+141*70_000-60_000
    assert run_detection(path,rules=False).unchanged == 1
    assert run_detection(path,anomaly=False).withdrawn == 0
    assert alerts(path)[0] == record


def test_missing_measurements_and_invalid_configuration(path):
    with connect(path) as db:
        for i in range(100):
            add(db,1_000_000+i*70_000,network={"byte_count":None},owner=None)
    result = run_detection(path)
    assert result.model_scored == result.active == 0
    with pytest.raises(DetectionError):
        run_detection(path,rules=False,anomaly=False)


def test_bad_input_is_atomic_and_logs_are_sanitized(path,caplog):
    with connect(path) as db:
        populate(db,"data_exfiltration")
        add(db,1_080_000)
        db.execute("""UPDATE feature_vectors SET features_json='{"network":"private-test-marker"}' WHERE id=2""")
    with pytest.raises(DetectionError):
        run_detection(path,anomaly=False)
    assert alerts(path) == [] and "private-test-marker" not in caplog.text


@pytest.mark.parametrize(("score", "band"), [(0, "low"), (39.999, "low"), (40, "medium"),
    (69.999, "medium"), (70, "high"), (89.999, "high"), (90, "critical"), (100, "critical")])
def test_risk_severity_boundaries(score, band):
    assert severity_for(score) == band


def test_risk_weighting_and_missing_inputs():
    assert calculate_risk(80, .70, .90) == pytest.approx(80)
    assert calculate_risk(72, None, None) == 72
    assert calculate_risk(0, None, .70) == 30
    assert calculate_risk(100, 0, 0, {"rule": 10, "anomaly": 90, "forecast": 0}) == pytest.approx(10)
    assert calculate_risk(100, 1, 0, {"rule": 0, "anomaly": 100, "forecast": 0}) == pytest.approx(100)
    assert calculate_risk(None, None, None) is None
    for value in (float("nan"), float("inf"), -1, 1.01):
        with pytest.raises(ValueError):
            calculate_risk(None, value, None)


def save_risk_forecast(db, fid, *, kind="horizon_risk", state="active", primary=True, probability=.8):
    """Persist a forecast contract fixture in the isolated risk test database."""
    stamp = db.execute("SELECT window_end_ms FROM feature_vectors WHERE id=?", (fid,)).fetchone()[0]
    details = {"is_primary": primary, "as_of_ms": stamp, "signals": ["many_ports", "rapid_connections"]}
    return db.execute("""INSERT INTO forecasts(feature_vector_id,issued_at_ms,kind,horizon_seconds,
        class_name,probability,status,model_version,details_json) VALUES(?,?,?,?,?,?,?,?,?)""",
        (fid,stamp,kind,600 if kind == "horizon_risk" else None,"port_scan",probability,
         state,MODEL_VERSION,json.dumps(details))).lastrowid


def test_risk_updates_detection_in_place_and_keeps_sources_on_replay(path):
    with connect(path) as db:
        populate(db, "port_scan")
    run_detection(path, anomaly=False)
    aid, fid, _, evidence = alerts(path)[0]
    with connect(path) as db:
        rule_score = db.execute("SELECT risk_score FROM alerts WHERE id=?", (aid,)).fetchone()[0]
    with connect(path) as db:
        head = dict(evidence[0], detector="isolation_forest")
        anomaly = DetectionAlert(fid, "isolation_forest", "Sustained traffic anomaly", 55,
                                 "Two anomalous windows.", [head, {"metric":"isolation_score","value":.65}])
        reconcile_detection_alerts(db, {(fid, "isolation_forest"): anomaly}, {"isolation_forest"})
        forecast_id = save_risk_forecast(db, fid)
    stats = run_risk_scoring(path)
    assert (stats.anchors, stats.updated, stats.inserted) == (1, 2, 0)
    with connect(path) as db:
        row = db.execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone()
        assert row["risk_score"] == pytest.approx(.4*rule_score + .3*65 + .3*80)
        assert row["severity"] == "high" and row["primary_forecast_id"] == forecast_id
        assert "distinct_syn_only_ports" in row["explanation"] and "80.00%" in row["explanation"]
        assert "0.6500" in row["explanation"]
        meta = json.loads(row["evidence_json"])[-1]
        assert meta["components"]["rule"]["id"] == aid and meta["detector_input"]["score"] == rule_score
    assert run_detection(path, anomaly=False).unchanged == 1
    assert run_risk_scoring(path).unchanged == 2
    with connect(path) as db:
        db.execute("UPDATE forecasts SET status='watchlist' WHERE id=?", (forecast_id,))
    assert run_risk_scoring(path).updated == 2
    with connect(path) as db:
        row = db.execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone()
        assert row["primary_forecast_id"] is None
        assert row["risk_score"] == pytest.approx((rule_score*40 + 65*30)/70, abs=1e-6)


def test_risk_forecast_only_withdrawal_host_isolation_and_audit_id(path):
    with connect(path) as db:
        a = add(db, 1_000_000)
        b = add(db, 1_000_000, host="other")
        save_risk_forecast(db, b, kind="next_event", state="predicted")
        save_risk_forecast(db, b, state="watchlist")
        save_risk_forecast(db, b, state="below-threshold")
        save_risk_forecast(db, b, primary=False)
        primary = save_risk_forecast(db, a)
    stats = run_risk_scoring(path)
    assert (stats.anchors, stats.inserted, stats.updated) == (1, 1, 0)
    with connect(path) as db:
        row, = db.execute("SELECT * FROM alerts").fetchall()
        assert (row["feature_vector_id"], row["risk_score"], row["primary_forecast_id"]) == (a, 80, primary)
        db.execute("UPDATE forecasts SET status='withdrawn' WHERE id=?", (primary,))
    assert run_risk_scoring(path).withdrawn == 1
    assert run_risk_scoring(path).withdrawn == 0
    with connect(path) as db:
        db.execute("UPDATE forecasts SET status='active' WHERE id=?", (primary,))
    assert run_risk_scoring(path).updated == 1
    assert alerts(path)[0][0] == row["id"]


def test_risk_invalid_input_rolls_back_without_logging_data(path, caplog):
    with connect(path) as db:
        populate(db, "port_scan")
        later = add(db, 1_100_000)
    run_detection(path, anomaly=False)
    with connect(path) as db:
        bad = save_risk_forecast(db, later)
        db.execute("UPDATE forecasts SET details_json=json_set(details_json,'$.signals','private-marker') WHERE id=?",
                   (bad,))
    before = alerts(path)
    with pytest.raises(RiskError, match="primary forecast"):
        run_risk_scoring(path)
    assert alerts(path) == before and "private-marker" not in caplog.text


def prevention_alert(path, *, host=None):
    """Run the detector and risk scorer on isolated, recent transfer metadata."""
    stamp = time.time_ns() // 1_000_000
    with connect(path) as db:
        add(db, stamp, host=host or socket.gethostname(), size=12*1024**2,
            baseline={"samples":20,"mean":100_000,"std":1000})
    assert run_detection(path, anomaly=False).active == 1
    assert run_risk_scoring(path).anchors == 1
    return stamp


def test_prevention_monitor_and_unattributed_host(path, monkeypatch):
    prevention_alert(path, host="another-host")
    monkeypatch.setattr(prevention, "enforce", lambda *a, **k: pytest.fail("Unexpected native I/O"))
    for mode in ("monitor-only", "hard"):
        policy = PreventionSettings(mode, False)
        request, = prevention.plan(path, policy)
        row, = prevention.audit(path, request)
        assert (row["status"],row["action_type"],row["target"]) == ("observed","observe",f"alert/{row['alert_id']}")
        assert prevention.plan(path, policy) == []
        assert prevention.reconcile(path, policy) == {}


@pytest.mark.parametrize("mode,action", [("soft","restrict_connection"),("hard","block")])
def test_prevention_approval_execution_and_rollback(path, monkeypatch, mode, action):
    prevention_alert(path)
    policy = PreventionSettings(mode, False)
    request, = prevention.plan(path, policy)
    installed = set()
    def native(kind, details, *, remove):
        assert kind == action and details["peer"] == "8.8.8.8" and details["port"] == 443
        if kind == "restrict_connection":
            assert (details["local_ip"], details["local_port"]) == ("10.1.0.2",41000)
        if remove:
            installed.remove(details["token"])
        else:
            installed.add(details["token"])
    monkeypatch.setattr(prevention,"enforce",native)
    with pytest.raises(prevention.PreventionError):
        prevention.execute(path,request,policy)
    assert prevention.review(path,request,policy,approve=True) == "approved"
    assert prevention.execute(path,request,policy) == "applied" and len(installed) == 1
    assert prevention.execute(path,request,policy) == "applied"
    assert prevention.rollback(path,request,PreventionSettings("monitor-only",True)) == "rolled_back"
    assert prevention.rollback(path,request,policy) == "rolled_back" and not installed
    rows = prevention.audit(path,request)
    assert [r["status"] for r in rows] == ["pending","approved","applying","applied","reverting","rolled_back"]
    assert [r["previous_action_id"] for r in rows[1:]] == [r["id"] for r in rows[:-1]]
    assert all(r["actor"] for r in rows)
    assert prevention.plan(path,policy) == []


def test_prevention_native_io_does_not_hold_database_write_lock(path, monkeypatch):
    from threading import Event, Thread

    prevention_alert(path)
    policy = PreventionSettings("hard", True)
    request, = prevention.plan(path, policy)
    assert prevention.review(path, request, policy, approve=True) == "approved"
    native_started, release_native, writer_done, execution_done = Event(), Event(), Event(), Event()
    errors = []

    def slow_native(*_args, **_kwargs):
        native_started.set()
        if not release_native.wait(5):
            raise AssertionError("Native operation was not released")

    def execute():
        try:
            prevention.execute(path, request, policy)
        except Exception as exc:
            errors.append(exc)
        finally:
            execution_done.set()

    def write_host_sample():
        with connect(path) as db:
            store_host_events(db, "host", [ProcessEvent(1, 1, 1, process_name="writer")])
        writer_done.set()

    monkeypatch.setattr(prevention, "enforce", slow_native)
    executor = Thread(target=execute)
    executor.start()
    assert native_started.wait(2)
    writer = Thread(target=write_host_sample)
    writer.start()
    assert writer_done.wait(2), "Host telemetry waited for the external Firewall operation"
    release_native.set()
    assert execution_done.wait(5)
    executor.join()
    writer.join()
    assert not errors


def test_prevention_denial_and_changed_risk(path, monkeypatch):
    prevention_alert(path)
    monkeypatch.setattr(prevention, "enforce", lambda *a, **k: pytest.fail("Unexpected native operation"))
    hard = PreventionSettings("hard",True)
    denied, = prevention.plan(path,hard)
    assert prevention.review(path,denied,hard,approve=False) == "denied"
    with pytest.raises(prevention.PreventionError):
        prevention.execute(path,denied,hard)
    soft = PreventionSettings("soft",True)
    request, = prevention.plan(path,soft)
    assert prevention.review(path,request,soft,approve=True) == "approved"
    with connect(path) as db:
        db.execute("UPDATE alerts SET evidence_json=json_set(evidence_json,'$[#-1].state','withdrawn')")
    assert prevention.execute(path,request,soft) == "cancelled"


def test_prevention_expiration_and_uncertain_native_state(path, monkeypatch):
    stamp = prevention_alert(path)
    policy = PreventionSettings("hard",True)
    request, = prevention.plan(path,policy)
    prevention.review(path,request,policy,approve=True)
    operations = []
    def partial(kind, details, *, remove):
        operations.append(remove)
        if not remove:
            raise prevention.PreventionError("OS state unconfirmed")
    monkeypatch.setattr(prevention,"enforce",partial)
    with pytest.raises(prevention.PreventionError):
        prevention.execute(path,request,policy)
    assert prevention.audit(path,request)[-1]["status"] == "apply_failed"
    assert prevention.reconcile(path,policy) == {request:"rolled_back"}
    assert operations == [False,True]

    soft = PreventionSettings("soft",True)
    request, = prevention.plan(path,soft)
    prevention.review(path,request,soft,approve=True)
    monkeypatch.setattr(prevention,"enforce",lambda k,d,*,remove: operations.append(remove))
    assert prevention.reconcile(path,soft) == {request:"applied"}
    monkeypatch.setattr(prevention,"_now",lambda: stamp + prevention.MAX_AGE_MS + 1)
    assert prevention.reconcile(path,soft) == {request:"rolled_back"}
    assert operations[-2:] == [False, True]


def test_prevention_auto_approval_only_for_scoped_soft_policy(path, monkeypatch):
    stamp = prevention_alert(path)
    with connect(path) as db:
        alert = db.execute("SELECT * FROM alerts").fetchone()
        fid = alert["feature_vector_id"]
        forecast = save_risk_forecast(db,fid,probability=.92)
        detail = {"is_primary":True,"as_of_ms":stamp,"signals":["a","b","c"]}
        db.execute("UPDATE forecasts SET class_name='data_exfiltration',details_json=? WHERE id=?",
                   (json.dumps(detail),forecast))
    run_risk_scoring(path)
    for mode, require, peers, expected in [
        ("soft",False,[],"pending"), ("soft",True,["8.8.8.8"],"pending"),
        ("hard",False,["8.8.8.8"],"pending"), ("soft",False,["8.8.8.8"],"approved")
    ]:
        policy = PreventionSettings(mode,require,peers)
        request, = prevention.plan(path,policy)
        assert prevention.audit(path,request)[-1]["status"] == expected


@pytest.mark.skipif(os.name != "nt" or os.environ.get("NETSENTRY_NATIVE_TEST") != "1",
                    reason="Opt-in administrator test of real Windows network policies")
@pytest.mark.parametrize("action", ["restrict_connection","block"])
def test_prevention_native_windows_rollback(action):
    """Apply and verify removal of a unique policy for a documentation-only address."""
    from uuid import uuid4
    details = {"peer":"192.0.2.250", "port":65431, "local_ip":"192.0.2.249", "local_port":65430,
               "protocol":"TCP", "token":uuid4().hex}
    try:
        prevention.enforce(action,details,remove=False)
        prevention.enforce(action,details,remove=False)
    finally:
        prevention.enforce(action,details,remove=True)
    prevention.enforce(action,details,remove=True)


def test_indexed_tcp_matches_reference_with_unrelated_and_exact_reverse_traffic(path):
    """An unrelated reverse peer must not force a full history scan or mask a reply."""
    from collections import deque
    from netsentry import detect

    with connect(path) as db:
        add(db, 100000, src="192.0.2.1", dst="192.0.2.2", sport=9000, port=42000, flags=2)
        for i in range(14):
            add(db, 100001+i, src="192.0.2.2", dst="192.0.2.1", sport=41000+i, port=8000+i,
                direction="inbound", flags=18)
        add(db, 100020, src="192.0.2.2", dst="192.0.2.1", sport=42000, port=9000,
            direction="inbound", flags=18)
        add(db, 160001, src="192.0.2.2", dst="192.0.2.1", sport=42010, port=9100,
            direction="inbound", flags=2)
        events = detect._events(db)
    probes = detect._ProbeWindow()
    history = deque()
    reviews = []
    for e in events:
        probes.advance(e)
        history.append(e)
        if e.direction == "inbound":
            reviews.append(probes.needs_tcp_review(probes.tcp[probes._key(e)], e))
        assert detect._rules(e, history, probes) == detect._rules_reference(e, history)
    assert reviews == [False] * 14 + [True, False]
