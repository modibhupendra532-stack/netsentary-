"""End-to-end tests isolated from the user's model registry and live ledgers."""

import hashlib
import json
from dataclasses import replace

import pytest
import yaml

from netsentry import datasets, forecast, forecast_v2 as v2, incidents, learning, model_registry, truth
from netsentry.database import connect
from netsentry.settings import DEFAULT_CONFIG, load_settings
from netsentry.storage import Observation, store_observations
from training import session_forecast as pipeline

M = learning.MINUTE
T = 1800000000000


@pytest.fixture
def local(tmp_path,monkeypatch):
    config = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8-sig"))
    config["database"]["path"] = str(tmp_path/"local.db")
    settings = tmp_path/"settings.yaml"
    settings.write_text(yaml.safe_dump(config),encoding="utf-8")
    monkeypatch.setenv("NETSENTRY_CONFIG",str(settings))
    monkeypatch.setenv(model_registry.MODEL_DIRECTORY_ENV,str(tmp_path/"models"))
    path = learning.location(load_settings())
    learning.initialize(path)
    with connect(path) as db:
        learning.begin(db,T,"test",42,12,"test")
    return path


def event(at,positive=True):
    return dict(ts=at,event_type="port_scan" if positive else "metadata_changed",
                risk=70 if positive else 35)


def test_prefix_clock_bounds_and_next_risk():
    session = [event(T),event(T+M,False),event(T+2*M)]
    x,first = v2.vector(session,T+M)
    assert first==T and x[:7]==[60,60,2,2,70,35,1]
    assert v2.vector(session,T+M)==v2.vector(session[:2],T+M)
    assert not v2.vector(session,T+40*M)[0]
    assert v2.predict([dict(event(T),session_key="1"),dict(event(T),session_key="2")],{}).status=="abstain"
    doc = {"observed_risks":["port_scan","brute_force"],"events":[
        dict(risk="port_scan",lab_ms=T+M,escalation=False),
        dict(risk="brute_force",lab_ms=T+2*M,escalation=True)]}
    assert pipeline._outcomes(doc,T,(0,0))=={
        "port_scan":(1,M),"brute_force":(0,0),"escalation":(1,2*M)}
    assert pipeline._outcomes(doc,T+M,(0,0))["brute_force"]==(1,M)
    assert "brute_force" not in pipeline._outcomes(doc,T+M,(-100,100))
    assert "escalation" not in pipeline._outcomes(doc,T+2*M,(-100,100))
    assert pipeline.train([],"empty")["status"]=="insufficient_data"


@pytest.mark.parametrize("direction",["inbound","outbound"])
def test_brute_evidence_requires_distinct_initiating_connections(direction):
    data = dict(network={},dns={},baseline={})
    rows = [forecast.Flow(T+i*100,"tcp",direction,"peer","internal",
                          *([40000+i,22] if direction=="inbound" else [22,40000+i]),
                          "TCP",60,True) for i in range(16)]
    observed = forecast._evidence(rows,data)["brute_force"]
    assert "distinct_login_openings" in observed and len(observed)>=3
    assert not forecast._evidence([rows[0]]*16,data)["brute_force"]
    assert not forecast._evidence([replace(r,ack=True) for r in rows],data)["brute_force"]
    assert not forecast._evidence(rows[:-1]+[replace(rows[-1],peer="second")],data)["brute_force"]


def test_live_issuance_is_idempotent_without_backdating(local,monkeypatch):
    monkeypatch.setattr(learning,"now_ms",lambda:T+M)
    signals = [incidents.Signal("rule","old",T-10*M,"port_scan",70),
               incidents.Signal("endpoint","recent",T,"metadata_changed",35)]
    incidents.ingest(local,signals,T+1)
    assert v2.refresh(local)==1 and v2.refresh(local)==0
    assert v2.report(local,2)["issued_ms"]==T+M
    assert v2.report(local,2)["forecast"]["status"]=="not_trained"
    assert "forecast" not in v2.report(local,1)
    monkeypatch.setattr(learning,"now_ms",lambda:T+11*M)
    assert v2.report(local,2)["expired"]
    with connect(local,read_only=True) as db:
        assert not db.execute("SELECT count(*) FROM actions").fetchone()[0]


@pytest.fixture
def session_evidence(local,tmp_path,monkeypatch):
    """Known separable metadata fixtures exercise all stages. They are never deployment evidence."""
    plan = dict(schema=1,authorized=True,environment="isolated_lab",host_id="test",sessions=[])
    manifest = tmp_path/"plan.json"
    for i,split in enumerate(["train"]*2+["validation"]*2+["test"]*3):
        start = T+i*60*M
        end = start+40*M
        sid = f"{i:032x}"
        doc = dict(id=sid,outcome="escalated",observed_risks=["brute_force","port_scan"],
                   events=[dict(risk="brute_force",lab_ms=start+12*M,escalation=True)])
        outcome = tmp_path/(sid+".json")
        outcome.write_text(json.dumps(doc),encoding="utf-8")
        plan["sessions"].append(dict(id=sid,campaign=f"{i+100:032x}",split=split,start_ms=start,
            end_ms=end,clock=[[start,start],[end,end]],sha256=hashlib.sha256(outcome.read_bytes()).hexdigest(),
            reserved=split=="test"))
        with connect(local) as db:
            db.executemany("""INSERT INTO learning_minutes(minute,session,observed_ms,analyzed,flows,packets,bytes)
                            VALUES(?,?,60000,1,1,1,60)""",((t,i+1) for t in range(start,end,M)))
            store_observations(db,"test","wifi",[Observation(t+100,"192.0.2.1",1234,
                               "192.0.2.2",80,"TCP",60,"outbound",2) for t in range(start,end,M)])
        signals = []
        for n in [*range(2,12),*range(14,24)]:
            e = event(start+n*M,n<12)
            signals.append(incidents.Signal("rule",str(e["ts"]),e["ts"],e["event_type"],e["risk"]))
        incidents.ingest(local,signals,end)
        with connect(local) as db:
            if i==0:
                monkeypatch.setattr(learning,"now_ms",lambda:end)
                v2.refresh(local)
            for signal in signals:
                eid = db.execute("SELECT id FROM incident_events WHERE at_ms=?",(signal.at,)).fetchone()[0]
                x,_ = v2.vector([event(signal.at,signal.weight==70)],signal.at)
                db.execute("INSERT INTO session_forecasts VALUES(?,?,?,?,?)",
                           (eid,signal.at,signal.at,json.dumps(x),"{}"))
    manifest.write_text(json.dumps(plan),encoding="utf-8")
    registry = datasets.location(load_settings())
    batch = truth.read_sessions(local,manifest,tmp_path)
    dataset = datasets.register(registry,"test-sessions",batch)["version"]
    return registry,dataset,manifest


def test_session_pipeline(local,tmp_path,capsys,session_evidence):
    registry,dataset,manifest = session_evidence
    args = [dataset,str(manifest),str(tmp_path)]
    assert len(pipeline.examples(local,registry,dataset,manifest,tmp_path,test=False))==80
    assert pipeline.main(["train",*args])==0
    candidate = json.loads(capsys.readouterr().out)
    assert candidate["status"]=="staged"
    assert "port_scan" in candidate["missing"]
    assert v2.predict([event(T)],{}).status=="not_trained"
    assert pipeline.main(["activate",candidate["version"]])==1
    assert pipeline.main(["evaluate",*args,candidate["version"]])==0
    result = json.loads(capsys.readouterr().out)
    assert set(result["approved"])=={"escalation","brute_force"}
    metrics = result["evaluation"]["escalation"]
    assert metrics["events_with_opportunity"]==metrics["warned_events"]==3
    assert metrics["median_lead_seconds"]==600 and metrics["fp"]==0
    assert metrics["brier"]<metrics["timing"]["brier"]
    version = result["version"]
    assert pipeline.main(["activate",version])==0
    prediction = v2.predict([event(T)],{})
    assert prediction.status=="ok" and prediction.escalation_probability>=0.75
    assert prediction.next_steps[0][0]=="brute_force" and prediction.confidence>0
    assert prediction.reasons and v2.predict([],{}).status=="abstain"
    assert v2.predict([event(T,False)],{}).escalation_probability<0.25
    development = pipeline.examples(local,registry,dataset,manifest,tmp_path,test=False)
    holdout = pipeline.examples(local,registry,dataset,manifest,tmp_path,test=True)
    with pytest.raises(ValueError):
        pipeline.evaluate(candidate["version"],dataset,development,development)
    with pytest.raises(ValueError):
        pipeline.evaluate(candidate["version"],dataset,development[:-1],holdout)
    with pytest.raises(model_registry.ModelRegistryError):
        model_registry.reserve_evaluation(dataset,"different-candidate")
    with connect(local) as db:
        db.execute("UPDATE learning_minutes SET review='exclude' WHERE minute=?",(T,))
    assert pipeline.main(["activate",version])==1
    model_registry._session_path(version,None).write_text("{}",encoding="utf-8")
    assert v2.predict([event(T)],{}).status=="abstain"
    assert pipeline.main(["disable"])==0
    assert v2.predict([event(T)],{}).status=="not_trained"


def test_no_skill_cannot_activate(local):
    """Constant evidence cannot beat a calibrated timing-only comparator."""
    x,_ = v2.vector([event(T)],T)
    rows = [(part,str(i),T+i*60*M+n*M,x,{"escalation":(n%2,(n%2)*M)})
            for i,part in enumerate(["train"]*2+["validation"]*2+["test"]*3) for n in range(20)]
    development,holdout = rows[:80],rows[80:]
    dataset = "a"*64
    version = pipeline.train(development,dataset)["version"]
    report = pipeline.evaluate(version,dataset,development,holdout)
    assert report["approved"]==[] and report["evaluation"]["escalation"]["status"]=="reject"
    with pytest.raises(model_registry.ModelRegistryError):
        model_registry.activate_session(report["version"])
