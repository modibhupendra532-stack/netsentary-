"""Test review priorities against deterministic clocks, local SQLite evidence and model expiry."""

import json

import pytest
import yaml

from netsentry import advanced_risk as ar, incidents, learning, memory, risk_review
from netsentry.database import connect
from netsentry.risk import DEFAULT_WEIGHTS as W
from netsentry.settings import DEFAULT_CONFIG, load_settings
from netsentry.storage import ProcessEvent, store_host_events
from scripts import learn

T = 1800000000000
M = learning.MINUTE


def event(at=T, **extra):
    return dict(source="rule",stage="discovery",kind="port_scan",weight=60,at_ms=at,
                id=1,case_id=1) | extra


def test_history_decay_and_corroboration():
    original = ar._score([event()], T, W, {})
    assert original["score"] == 60
    copies = [event(),event(id=2,source="session"),event(T+1)]
    assert ar._score(copies, T, W, {}) == original
    assert ar._score([event()],T+ar.HALF_LIFE,W,{})["score"] == 30
    assert ar._score([event(T+1)],T,W,{},1)["score"] == 0
    history = ar._score([event(T-M,id=2),event()],T,W,{})
    assert history["score"] > 60 and history["components"]["chain"] == 0
    access = event(id=2,stage="access",kind="brute_force",prior_id=1,relation="process_lifetime")
    chain = ar._score([event(T-M),access],T,W,{"brute_force":100})
    assert chain["score"] > history["score"] and chain["components"]["asset"] == 12
    assert chain["transitions"] == ["discovery → access"]
    weak = ar._score([event(T-M),dict(access,relation="peer")],T,W,{})
    assert 0 < weak["components"]["chain"] < chain["components"]["chain"]
    assert ar._score([event(T-M),dict(access,case_id=2)],T,W,{})["components"]["chain"] == 0
    assert ar._score([event(weight=100)],T,W,{"port_scan":100},1)["score"] == 100
    assert ar._score([event(quality=.5)],T,W,{})["score"] == 30


def test_statistical_and_ml_shared_channel():
    ml = event(source="ml",weight=35)
    statistical = event(source="statistical",weight=35,quality=.5)
    assert ar._score([ml],T,W,{}) == ar._score([ml,statistical],T,W,{})
    scored = ar._score([ml,event()],T,W,{})
    assert scored["components"]["support"] > 0 and scored["components"]["history"] == 0
    assert ar._score([ml],T,dict(W,anomaly=0),{})["score"] == 0


def test_forecast_integrity_and_expiration():
    good = dict(model_version="current",status="ok",escalation_probability=.9,confidence=.8)
    assert ar._forecast(json.dumps(good),"current") == pytest.approx(.72)
    for override in [dict(model_version="old"),dict(status="abstain"),dict(confidence=True),
                     dict(confidence=1.2),dict(escalation_probability=.6),dict(escalation_probability=None)]:
        assert ar._forecast(json.dumps(good|override),"current") == 0
    assert ar._forecast("{","current") == 0
    assert ar._score([event()],T,W,{},.72)["components"]["forecast"] == 10.8
    with connect(":memory:") as db:
        db.executescript("""CREATE TABLE incident_events(id,case_id,at_ms);
           CREATE TABLE session_forecasts(event,issued_ms,result);
           INSERT INTO incident_events VALUES(1,1,0),(2,1,0),(3,2,0),(4,3,0);""")
        db.executemany("INSERT INTO session_forecasts VALUES(?,?,?)",[
            (1,T-1,json.dumps(good)),(2,T,json.dumps(dict(good,status="abstain"))),
            (3,T-10*M,json.dumps(good)),(4,T+1,json.dumps(good))])
        assert ar._forecasts(db,T,"current") == {1:0}
        assert ar._forecasts(db,T-1,"current")[1] == pytest.approx(.72)


def test_cli_attribution_stats_and_closure(tmp_path, monkeypatch, capsys):
    config = yaml.safe_load(DEFAULT_CONFIG.read_text(encoding="utf-8-sig"))
    config["database"]["path"] = str(tmp_path/"primary.db")
    settings = tmp_path/"settings.yaml"
    settings.write_text(yaml.safe_dump(config),encoding="utf-8")
    monkeypatch.setenv("NETSENTRY_CONFIG",str(settings))
    monkeypatch.setattr(learning,"now_ms",lambda:T+2*M)
    cfg = load_settings()
    path = learning.location(cfg)
    assert ar.report(cfg)["status"] == "waiting"
    learning.initialize(path)
    memory.initialize(path)
    with connect(path) as db:
        learning.begin(db,T,"test",42,12,"test")
        salt = db.execute("SELECT salt FROM memory_settings").fetchone()[0]
        actor = memory._key(salt,"process",10,T-1)
        store_host_events(db,"local-test",[ProcessEvent(T,10,T-1,process_name="private.exe")])
        db.execute("INSERT INTO memory_owners VALUES(?,?,?)",(actor,"a"*32,T))
    incidents.ingest(path,[incidents.Signal("rule","1",T,"port_scan",70,actor)],T+M)
    def stats(_):
        flag = dict(scope="process",subject=actor,minute_ms=T,change="gradual_up",metric="flows",confidence="high")
        return dict(status="ok",signals=[flag,dict(flag,metric="packets"),
                    dict(flag,subject="other",change="sudden_down"),dict(flag,subject="other",minute_ms=T+2*M)])
    monkeypatch.setattr(ar.statistical,"scan",stats)
    assert learn.main(["risk"]) == 0
    raw = capsys.readouterr().out
    assert "private.exe" not in raw and actor not in raw and "a"*32 not in raw
    rows = json.loads(raw)["rows"]
    assert len(rows) == 4 and {r["scope"] for r in rows} == {"incident","process","application","user"}
    row, = ar.report(cfg,1)["rows"]
    assert row["observations"] == 2 and row["components"]["support"] > 0
    def unavailable(_):
        raise OSError("Unavailable statistics")
    monkeypatch.setattr(ar.statistical,"scan",unavailable)
    degraded = ar.report(cfg,1)
    assert degraded["statistics"] == "unavailable" and degraded["rows"][0]["observations"] == 1
    monkeypatch.setattr(ar.statistical,"scan",stats)
    incidents.close(path,1,"benign")
    assert ar.report(cfg,1)["rows"] == []
    assert all(r["score"]<=35 for r in ar.report(cfg)["rows"])


def test_calibration_thresholds_support_and_chronology():
    rows = [(1,[(40,None,None)]),(1,[(70,None,None)]),(0,[(90,None,None)]),(1,[])]
    result = risk_review.calibrate(rows,rows,W)
    assert result["decision"] == "insufficient_evidence" and not result["holdout_scored"]
    assert [r["tp"] for r in result["validation"]["thresholds"].values()] == [2,1,0]
    assert result["validation"]["thresholds"][90]["fp"] == 1
    assert risk_review.calibrate(rows,rows,{"rule":1})["validation"] == result["validation"]
    train = [(1,[(100,.3,.3)]),(0,[(0,.7,.7)])]*10
    reverse = [(0,[(100,.3,.3)]),(1,[(0,.7,.7)])]*10
    best = risk_review.calibrate(train,train,W)
    rejected = risk_review.calibrate(train,reverse,W)
    assert best["candidate"] == rejected["candidate"] and best["decision"] == "review_only"
    assert rejected["decision"] == "retain" and rejected["weights"] == W
