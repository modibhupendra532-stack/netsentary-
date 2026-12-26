"""Integration checks for causal, identity-scoped incident review."""

import json
from types import SimpleNamespace

import pytest
import yaml

from netsentry import endpoint, endpoint_poll, incidents as cases, learning, memory, tuning
from netsentry.database import connect
from netsentry.incidents import Signal
from netsentry.settings import DEFAULT_CONFIG, load_settings
from netsentry.storage import Observation, store_observations
from scripts import learn

M, H, D = cases.MINUTE, cases.HOUR, cases.DAY
T = 1800000000000
USER, PARENT, CHILD, PEER = (c*32 for c in "abcd")


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    """Temporary databases for each collector, including CLI and Streamlit views."""
    config = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8-sig"))
    config["database"]["path"] = str(tmp_path/"primary.db")
    settings = tmp_path/"settings.yaml"
    settings.write_text(yaml.safe_dump(config), encoding="utf-8")
    monkeypatch.setenv("NETSENTRY_CONFIG", str(settings))
    cfg = load_settings()
    path = learning.location(cfg)
    learning.initialize(path)
    memory.initialize(path)
    tuning.configure(cfg.detection.thresholds)
    with connect(path) as db:
        learning.begin(db,T,"test",42,12,"test")
    return path


def test_chain_progression_parent_user_destination_and_retention(ledger):
    evidence = [
        Signal("endpoint","1",T,"repeated_failures",40,account=USER),
        Signal("endpoint","2",T+M,"unusual_image_location",40,PARENT,account=USER),
        Signal("endpoint","3",T+D,"office_child_interpreter",40,CHILD,PARENT,USER),
        Signal("endpoint","4",T+D+M,"sensitive_write",50,CHILD,account=USER),
        Signal("rule","5",T+2*D,"c2_beaconing",65,CHILD,peer=PEER),
        Signal("rule","6",T+2*D+M,"data_exfiltration",70,peer=PEER)]
    assert cases.ingest(ledger, evidence[:2], T+H) == 2
    original, = cases.report(ledger)["cases"]
    assert original["score"] == 50
    end = T+2*D+H
    assert cases.ingest(ledger, evidence[::-1], end) == 4
    assert cases.ingest(ledger, evidence, end) == 0
    case, = cases.report(ledger)["cases"]
    assert case["id"] == original["id"]
    assert case["confidence"] == "high" and case["severity"] == "critical"
    detail = cases.report(ledger,case["id"])
    assert detail["progression"] == ["access","process","resource","communication","transfer"]
    assert [e["relation"] for e in detail["timeline"]] == [
        "initial","account","parent_child","process_lifetime","process_lifetime","peer"]
    assert detail["timeline"][0]["technique"] == "T1110"
    assert detail["timeline"][-1]["prior_id"] == detail["timeline"][-2]["id"]
    cases.ingest(ledger, [], end+3*D)
    assert not cases.report(ledger)["cases"]
    assert cases.report(ledger, history=True)["cases"][0]["resolution"] == "idle"
    cases.ingest(ledger, [], end+34*D)
    assert not cases.report(ledger, history=True)["cases"]
    with connect(ledger, read_only=True) as db:
        assert not db.execute("PRAGMA foreign_key_check").fetchall()
        assert db.execute("SELECT COUNT(*) FROM incident_events").fetchone()[0] == 0


def test_no_time_only_join_no_future_or_cross_user(ledger):
    events = [Signal("rule","1",T,"port_scan",45,actor=PARENT,account=USER,peer=PEER),
              Signal("rule","2",T,"brute_force",50,actor=CHILD,account=USER,peer=PEER),
              Signal("endpoint","3",T+1,"sensitive_change",50,actor=PARENT,account=CHILD,peer=PEER),
              Signal("endpoint","4",T+2,"metadata_changed",35),
              Signal("endpoint","future",T+H,"admin_group_change",50)]
    assert cases.ingest(ledger,events,T+H) == 4
    assert len(cases.report(ledger)["cases"]) == 4
    assert cases.ingest(ledger, [Signal("rule","5",T+3*D,"slow_scan",50,actor=PARENT)], T+4*D) == 1
    assert len(cases.report(ledger,history=True)["cases"]) == 4
    with pytest.raises(ValueError):
        cases.ingest(ledger, events,T+H)


def test_rollback_invalid_evidence_and_no_duplicate_escalation(ledger):
    signals = [Signal("rule",str(i),T+i,"port_scan",45,peer=PEER) for i in range(20)]
    with pytest.raises(ValueError):
        cases.ingest(ledger,signals+[Signal("ml","bad",T+99,"process_anomaly",20,actor="private")],T+H)
    assert cases.report(ledger)["status"] == "waiting"
    assert cases.ingest(ledger,signals,T+H) == 20
    row, = cases.report(ledger)["cases"]
    assert row["score"] == 45 and row["stages"] == 1 and row["confidence"] == "low"


def test_real_learning_rule_to_case_and_idempotent_closure(ledger, capsys):
    """Use local metadata fixtures only, including the existing detector and analyzer."""
    with connect(ledger) as db:
        sid = learning.state(db)["session"]
        for at in range(T+5000,T+M+1,5000):
            learning.record(db,sid,at,11000,None)
        db.execute("UPDATE learning_minutes SET observed_ms=60000,issue=NULL")
        items = [Observation(T+1000,"192.0.2.2",40000+i,"192.0.2.1",8000+i,
                             "TCP",60,"inbound",2) for i in range(12)]
        store_observations(db,"test","wifi",items)
    learn.finalize(ledger,T+M,5)
    row, = cases.report(ledger)["cases"]
    assert cases.report(ledger,row["id"])["timeline"][0]["peer"]
    assert learn.main(["incidents","--incident-id",str(row["id"])]) == 0
    output = capsys.readouterr().out
    assert "192.0.2." not in output and "port_scan" in output
    assert learn.main(["close-incident","--incident-id",str(row["id"]),"--resolution","benign"]) == 0
    assert learn.main(["close-incident","--incident-id",str(row["id"]),"--resolution","benign"]) == 1
    assert not cases.refresh(ledger,None,None,{},dict(end_ms=T+M,findings=[]))
    assert not cases.report(ledger)["cases"]
    assert cases.report(ledger,history=True)["cases"][0]["resolution"] == "benign"
    with connect(ledger) as db:
        assert db.execute("SELECT COUNT(*) FROM actions").fetchone()[0] == 0


def test_background_parent_capture_and_ml_bridge(ledger,monkeypatch):
    """Same PID with a new birth time cannot inherit the earlier process linkage."""
    host = endpoint.location(load_settings())
    endpoint.initialize(host)
    parent = SimpleNamespace(pid=55,create_time=lambda:T/1000,name=lambda:"winword.exe",
        parent=lambda:None,exe=lambda:r"C:\Temp\private.exe",username=lambda:"private",is_running=lambda:True)
    child = SimpleNamespace(pid=60,create_time=lambda:(T+M)/1000,name=lambda:"cmd.exe",
        parent=lambda:parent,exe=lambda:r"C:\Windows\cmd.exe",username=lambda:"private",is_running=lambda:True)
    monkeypatch.setattr(endpoint_poll.psutil,"pids",lambda:[55,60])
    monkeypatch.setattr(endpoint_poll.psutil,"Process",lambda pid:parent if pid==55 else child)
    monkeypatch.setattr(endpoint_poll,"_desktop",lambda pid:5)
    with connect(host) as db:
        endpoint_poll.processes(db,set(),T+2*M)
        assert db.execute("SELECT COUNT(*) FROM endpoint_parents").fetchone()[0] == 1
    with connect(ledger) as db:
        salt=db.execute("SELECT salt FROM memory_settings").fetchone()[0]
        old=memory._key(salt,"process",60,T+M)
        new=memory._key(salt,"process",60,T+2*M)
    ml = {"flags":[{"scope":"process","subject":key,"minute_ms":T+3*M} for key in (old,new)]}
    assert cases.refresh(ledger,host,None,ml,dict(end_ms=T+H,findings=[])) == 4
    rows = cases.report(ledger)["cases"]
    assert len(rows) == 2
    details = [cases.report(ledger,r["id"]) for r in rows]
    assert "private" not in json.dumps(details)
    timeline = max((r["timeline"] for r in details),key=len)
    assert [r["relation"] for r in timeline] == ["initial","parent_child","process_lifetime"]


def test_session_adapter_and_pair_link(ledger):
    primary = load_settings().database.path
    with connect(primary) as db:
        db.execute("CREATE TABLE alerts(id INTEGER PRIMARY KEY)")
    assert cases.refresh(ledger,None,primary,{},dict(end_ms=T+M,findings=[])) == 0
    assert cases.report(ledger)["basic_status"] == "legacy_schema"
    with connect(primary) as db:
        db.execute("CREATE TABLE session_events(session_key,ts,event_type,risk,alert_id,src_ip)")
        db.executemany("INSERT INTO session_events VALUES(?,?,?,?,?,?)",
                       [("private",T+i,kind,46,i,"192.0.2.7") for i,kind in enumerate(("port_scan","brute_force"))])
    assert cases.refresh(ledger,None,primary,{},dict(end_ms=T+H,findings=[])) == 2
    assert cases.report(ledger,1)["timeline"][1]["relation"] == "session"
    signals = [Signal("ml","anchor",T+H,"contact_pattern",45,session=PEER),
               Signal("rule","hit",T+H+M,"brute_force",50,session=PEER)]
    cases.ingest(ledger,signals,T+2*H)
    assert cases.report(ledger,2)["timeline"][1]["relation"] == "directed_pair"


@pytest.mark.parametrize("scope", ["account","peer"])
def test_slow_login_scope_and_reused_record(ledger,scope):
    host = endpoint.location(load_settings())
    endpoint.initialize(host)
    with connect(host) as db:
        for i in range(8):
            db.execute(f"""INSERT INTO endpoint_events(source,record,at_ms,code,category,{scope})
                VALUES('security',?,?,4625,'failed_logon',?)""", (i+1,T+i*H,USER))
    from netsentry import slow
    _, findings = slow._windows(host,T,T+8*H)
    assert findings[0]["evidence"]["identity_scope"] == scope
    extended = dict(end_ms=T+8*H,findings=findings)
    assert cases.refresh(ledger,host,None,{},extended) == 1
    events = [Signal("endpoint","42",T+7*H+i,"sensitive_write",40,**{scope:USER}) for i in (1,2)]
    assert cases.ingest(ledger,events,T+8*H) == 2
    assert cases.ingest(ledger,events,T+8*H) == 0
    assert cases.report(ledger,1)["timeline"][1]["relation"] == scope


def test_dashboard_case_history_and_failure_isolation(ledger,monkeypatch,caplog):
    from streamlit.testing.v1 import AppTest
    app = AppTest.from_string("from netsentry import dashboard as d\nd.incident_view(d.load_settings())",
                              default_timeout=30).run()
    assert not app.exception and app.info
    cases.ingest(ledger,[Signal("endpoint","1",T,"sensitive_write",40,account=USER)],T+M)
    app.run()
    assert not app.exception and len(app.dataframe) == 2
    cases.close(ledger,1,"resolved")
    app.radio[0].set_value("Closed").run()
    assert not app.exception and len(app.dataframe) == 2
    def fail(*args):
        raise ValueError("fixture")
    monkeypatch.setattr(learn.slow,"run",lambda *args: {"end_ms":T+M,"findings":[]})
    monkeypatch.setattr(cases,"refresh",fail)
    learn.finalize(ledger,T,5)
    assert "Incident correlation deferred" in caplog.text
